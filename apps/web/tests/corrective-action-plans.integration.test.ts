import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  OrgMemberRoleSchema,
  TargetType,
  type OrgMemberRole,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { POST as createAuditeeRoute } from '../src/app/api/v1/auditees/route';
import { GET as listAuditActionsRoute } from '../src/app/api/v1/audits/[id]/actions/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as setAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { GET as listAuditCapsRoute } from '../src/app/api/v1/audits/[id]/corrective-action-plans/route';
import { POST as createFindingRoute } from '../src/app/api/v1/audits/[id]/findings/route';
import { POST as inviteResponderRoute } from '../src/app/api/v1/audits/[id]/responders/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { PATCH as decideCapRoute } from '../src/app/api/v1/corrective-action-plans/[id]/route';
import {
  GET as listFindingCapsRoute,
  POST as createFindingCapRoute,
} from '../src/app/api/v1/findings/[id]/corrective-action-plans/route';
import { PATCH as updateFindingRoute } from '../src/app/api/v1/findings/[id]/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteOrgMemberRoute } from '../src/app/api/v1/org/members/route';
import { GET as getResponderAuditRoute } from '../src/app/api/v1/responder/audits/[id]/route';
import { POST as createTargetRoute } from '../src/app/api/v1/targets/route';
import { GET as getTemplateRoute } from '../src/app/api/v1/templates/[id]/route';
import { GET as listTemplatesRoute } from '../src/app/api/v1/templates/route';
import { extractTotpSecret } from '../src/lib/auth-client';
import { resetAuthForTesting } from '../src/server/auth';
import {
  setEmailSenderForTesting,
  type EmailSender,
  type TransactionalEmail,
} from '../src/server/email';
import { resetAuthRateLimitersForTesting } from '../src/server/rate-limit';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const canRun = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

class TestCookieJar {
  private readonly cookies = new Map<string, string>();

  public ingest(response: Response): void {
    for (const rawSetCookie of response.headers.getSetCookie()) {
      const segments = rawSetCookie.split(';').map((part) => part.trim());
      const nameValue = segments[0];
      if (!nameValue) {
        continue;
      }
      const eqIndex = nameValue.indexOf('=');
      if (eqIndex <= 0) {
        continue;
      }
      const name = nameValue.slice(0, eqIndex);
      const value = nameValue.slice(eqIndex + 1);
      const isExpired =
        value.length === 0 ||
        segments.some(
          (seg) => seg.toLowerCase() === 'max-age=0' || seg.toLowerCase().startsWith('max-age=-'),
        );
      if (isExpired) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, value);
      }
    }
  }

  public toHeader(): string {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
}

function buildRequest(
  path: string,
  options?: {
    readonly method?: string;
    readonly body?: unknown;
    readonly jar?: TestCookieJar;
    readonly ip?: string;
  },
): Request {
  const method = options?.method ?? 'GET';
  const headers = new Headers({
    Origin: BASE_ORIGIN,
    'X-Forwarded-For': options?.ip ?? '198.51.100.215',
  });

  if (options?.jar) {
    const cookieStr = options.jar.toHeader();
    if (cookieStr.length > 0) {
      headers.set('Cookie', cookieStr);
    }
  }

  if (options?.body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }

  return new Request(`${BASE_ORIGIN}${path}`, {
    method,
    headers,
    ...(options?.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

function extractInviteTokenFromEmail(emailText: string): string {
  const match = /[?&]token=([^&\s"]+)/.exec(emailText);
  if (!match?.[1]) {
    throw new Error(`No invitation token found in email text:\n${emailText}`);
  }
  return decodeURIComponent(match[1]);
}

describe.skipIf(!canRun)(
  'Task 5.7 Second-party corrective action plans (FR-94, SPEC §10 & §11 #11 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 55;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 55 : nextIpOctet + 1;
      return `203.0.113.${octet}`;
    }

    beforeAll(() => {
      process.env.APP_NAME ??= 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
      process.env.S3_REGION ??= 'us-east-1';
      process.env.S3_BUCKET ??= 'evidence';
      process.env.S3_ACCESS_KEY_ID ??= 'int_t57_s3_access';
      process.env.S3_SECRET_ACCESS_KEY ??= 'int_t57_s3_secret_value';
      process.env.S3_FORCE_PATH_STYLE ??= 'true';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';

      resetAuthForTesting();
      setEmailSenderForTesting(memoryEmailSender);
    });

    beforeEach(() => {
      sentEmails.length = 0;
      resetAuthRateLimitersForTesting();
    });

    afterAll(async () => {
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();
      await disconnectDatabase();
    });

    async function createOwnerWithMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-t57-${tag}-${suffix}@example.test`;
      const password = `StrongPass!${suffix}#2026`;
      const jar = new TestCookieJar();

      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            name: `Owner ${tag}`,
            email,
            password,
            organizationName: `Org ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      const enableRes = await authPost(
        buildRequest('/api/auth/two-factor/enable', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: { password },
        }),
      );
      expect(enableRes.status).toBe(200);
      jar.ingest(enableRes);
      const enableJson = (await enableRes.json()) as { totpURI: string };
      const secret = extractTotpSecret(enableJson.totpURI)!;

      const code = await generateTotp({ secret });
      const verifyRes = await authPost(
        buildRequest('/api/auth/two-factor/verify-totp', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: { code },
        }),
      );
      expect(verifyRes.status).toBe(200);
      jar.ingest(verifyRes);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; email: string };
        organization: { id: string; name: string };
      };
      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return { jar, email, password, me: { ...meJson, selfAuditeeId: selfAuditee.id } };
    }

    async function inviteAndSignUpMember(options: {
      readonly ownerJar: TestCookieJar;
      readonly role: OrgMemberRole;
      readonly name: string;
    }) {
      OrgMemberRoleSchema.parse(options.role);
      const suffix = randomUUID().slice(0, 8);
      const email = `member-t57-${options.role.toLowerCase()}-${suffix}@example.test`;
      const password = `MemberPass!${suffix}#2026`;

      const inviteRes = await inviteOrgMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: options.ownerJar,
          ip: nextTestIp(),
          body: { email, role: options.role },
        }),
      );
      expect(inviteRes.status).toBe(201);

      const inviteEmail = [...sentEmails].reverse().find((m) => m.to === email)!;
      const inviteToken = extractInviteTokenFromEmail(inviteEmail.text);

      const jar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            name: options.name,
            email,
            password,
            inviteToken,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      if (options.role === 'LEAD_AUDITOR' || options.role === 'AUDITOR') {
        const enableRes = await authPost(
          buildRequest('/api/auth/two-factor/enable', {
            method: 'POST',
            jar,
            ip: nextTestIp(),
            body: { password },
          }),
        );
        expect(enableRes.status).toBe(200);
        jar.ingest(enableRes);
        const secret = extractTotpSecret(
          ((await enableRes.json()) as { totpURI: string }).totpURI,
        )!;
        const code = await generateTotp({ secret });
        const verifyRes = await authPost(
          buildRequest('/api/auth/two-factor/verify-totp', {
            method: 'POST',
            jar,
            ip: nextTestIp(),
            body: { code },
          }),
        );
        expect(verifyRes.status).toBe(200);
        jar.ingest(verifyRes);
      }

      const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as { user: { id: string } };
      return { jar, userId: meJson.user.id, email };
    }

    async function signUpResponderViaInvite(options: {
      readonly email: string;
      readonly name: string;
      readonly inviteToken: string;
    }) {
      const jar = new TestCookieJar();
      const password = `ResponderPass!${randomUUID().slice(0, 8)}#2026`;
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            name: options.name,
            email: options.email,
            password,
            inviteToken: options.inviteToken,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string };
        membership: { role: string };
      };
      expect(meJson.membership.role).toBe('AUDITEE_RESPONDER');
      return { jar, userId: meJson.user.id, email: options.email };
    }

    it('enforces Share-with-auditee RBAC, responder 404 isolation, CAP reject -> resubmit -> accept -> atomic Next Steps action owned by auditee, and cross-org 404', async () => {
      const ownerA = await createOwnerWithMfa('capA');
      const ownerB = await createOwnerWithMfa('capB');

      const leadA = await inviteAndSignUpMember({
        ownerJar: ownerA.jar,
        role: 'LEAD_AUDITOR',
        name: 'Claire Lead',
      });
      const auditorA = await inviteAndSignUpMember({
        ownerJar: ownerA.jar,
        role: 'AUDITOR',
        name: 'Marc Auditor',
      });
      const viewerA = await inviteAndSignUpMember({
        ownerJar: ownerA.jar,
        role: 'VIEWER',
        name: 'Vera Viewer',
      });

      // Resolve system web-app-security-audit template version
      const listTplRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: ownerA.jar, ip: nextTestIp() }),
      );
      expect(listTplRes.status).toBe(200);
      const webTplSummary = (
        (await listTplRes.json()) as { templates: Array<{ id: string; key: string }> }
      ).templates.find((t) => t.key === 'web-app-security-audit')!;
      const tplDetailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${webTplSummary.id}`, {
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: webTplSummary.id }) },
      );
      const tplDetail = (await tplDetailRes.json()) as {
        activeVersion: { id: string; content: { areas: Array<{ key: string }> } };
      };
      const webTemplateVersionId = tplDetail.activeVersion.id;
      const firstAreaKey = tplDetail.activeVersion.content.areas[0]!.key;

      // Create Supplier Auditee + Target in Org A
      const auditeeRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            name: 'Acme Supplier Ltd',
            isSelf: false,
          },
        }),
      );
      expect(auditeeRes.status).toBe(201);
      const supplierAuditeeId = ((await auditeeRes.json()) as { auditee: { id: string } }).auditee
        .id;

      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            auditeeId: supplierAuditeeId,
            name: 'Acme Supplier Gateway',
            type: TargetType.WEB_API,
            environment: 'production',
            identifiers: { apiBaseUrls: ['https://api.supplier.example'] },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const supplierTargetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      const selfTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            auditeeId: ownerA.me.selfAuditeeId,
            name: 'Internal Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://internal.example'] },
          },
        }),
      );
      expect(selfTargetRes.status).toBe(201);
      const selfTargetId = ((await selfTargetRes.json()) as { target: { id: string } }).target.id;

      // Create Second-Party Audit A1 (responder invited), Second-Party Audit A2 (responder NOT invited), and Internal Audit A3
      const createSecondPartyBody = (title: string) => ({
        title,
        auditeeId: supplierAuditeeId,
        targetIds: [supplierTargetId],
        party: AuditParty.SECOND_PARTY,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        partyDetails: {
          contractReference: 'DPA-2026-88',
          dataShared: ['Payment metadata'],
          contractualRequirements: ['HMAC webhook verification', 'TLS 1.3'],
          correctiveActionDeadlineDays: 21,
        },
        objectiveDetails: {},
        templateVersionIds: [webTemplateVersionId],
        scope: { inScope: ['https://api.supplier.example'], outOfScope: [] },
        authorization: { name: 'VP Vendor Risk', role: 'VP', date: '2026-07-01' },
      });

      const auditA1Res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: createSecondPartyBody('Supplier Gateway Assessment A1'),
        }),
      );
      expect(auditA1Res.status).toBe(201);
      const auditA1Id = ((await auditA1Res.json()) as { audit: { id: string } }).audit.id;

      // Assign auditorA to auditA1 and move to IN_PROGRESS
      const assignRes = await setAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/assignees`, {
          method: 'PUT',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: { assigneeIds: [leadA.userId, auditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(assignRes.status).toBe(200);

      const startA1Res = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/transition`, {
          method: 'POST',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: { status: 'IN_PROGRESS' },
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(startA1Res.status).toBe(200);

      const auditA2Res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: createSecondPartyBody('Supplier Gateway Assessment A2 (Other Supplier Audit)'),
        }),
      );
      expect(auditA2Res.status).toBe(201);
      const auditA2Id = ((await auditA2Res.json()) as { audit: { id: string } }).audit.id;

      const auditInternalRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: {
            title: 'Internal Portal Check',
            auditeeId: ownerA.me.selfAuditeeId,
            targetIds: [selfTargetId],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent security team',
            },
            objectiveDetails: {},
            templateVersionIds: [webTemplateVersionId],
            scope: { inScope: ['https://internal.example'], outOfScope: [] },
            authorization: { name: 'CISO', role: 'CISO', date: '2026-07-01' },
          },
        }),
      );
      expect(auditInternalRes.status).toBe(201);
      const auditInternalId = ((await auditInternalRes.json()) as { audit: { id: string } }).audit
        .id;

      // 1. RBAC on "Share with auditee": assigned AUDITOR cannot create or PATCH sharedWithAuditee: true (403)
      const auditorShareCreateRes = await createFindingRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/findings`, {
          method: 'POST',
          jar: auditorA.jar,
          ip: nextTestIp(),
          body: {
            title: 'Webhook lacks HMAC signature verification',
            description: 'Inbound webhook accepts unsigned requests.',
            areaKey: firstAreaKey,
            likelihood: 4,
            impact: 4,
            sharedWithAuditee: true,
          },
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(auditorShareCreateRes.status).toBe(403);

      // Auditor creates finding unshared (201)
      const findingSharedCreateRes = await createFindingRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/findings`, {
          method: 'POST',
          jar: auditorA.jar,
          ip: nextTestIp(),
          body: {
            title: 'Webhook lacks HMAC signature verification',
            description: 'Inbound webhook accepts unsigned requests.',
            areaKey: firstAreaKey,
            likelihood: 4,
            impact: 4,
            remediation: 'Enforce HMAC-SHA256 verification.',
          },
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(findingSharedCreateRes.status).toBe(201);
      const findingSharedId = ((await findingSharedCreateRes.json()) as { finding: { id: string } })
        .finding.id;

      // Assigned AUDITOR still gets 403 when trying to toggle sharedWithAuditee via PATCH
      const auditorPatchShareRes = await updateFindingRoute(
        buildRequest(`/api/v1/findings/${findingSharedId}`, {
          method: 'PATCH',
          jar: auditorA.jar,
          ip: nextTestIp(),
          body: { sharedWithAuditee: true },
        }),
        { params: Promise.resolve({ id: findingSharedId }) },
      );
      expect(auditorPatchShareRes.status).toBe(403);

      // Lead Auditor toggles sharedWithAuditee: true (200)
      const leadPatchShareRes = await updateFindingRoute(
        buildRequest(`/api/v1/findings/${findingSharedId}`, {
          method: 'PATCH',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: { sharedWithAuditee: true },
        }),
        { params: Promise.resolve({ id: findingSharedId }) },
      );
      expect(leadPatchShareRes.status).toBe(200);

      // Also create an unshared finding, an internalOnly finding on A1, a shared finding on A2, and a finding on Internal Audit
      const findingUnsharedId = (
        (await (
          await createFindingRoute(
            buildRequest(`/api/v1/audits/${auditA1Id}/findings`, {
              method: 'POST',
              jar: leadA.jar,
              ip: nextTestIp(),
              body: {
                title: 'Unshared draft finding',
                description: 'Not yet shared with supplier.',
                areaKey: firstAreaKey,
                likelihood: 2,
                impact: 2,
                sharedWithAuditee: false,
              },
            }),
            { params: Promise.resolve({ id: auditA1Id }) },
          )
        ).json()) as { finding: { id: string } }
      ).finding.id;

      const findingInternalId = (
        (await (
          await createFindingRoute(
            buildRequest(`/api/v1/audits/${auditA1Id}/findings`, {
              method: 'POST',
              jar: leadA.jar,
              ip: nextTestIp(),
              body: {
                title: 'Internal auditor note',
                description: 'Never expose to supplier.',
                areaKey: firstAreaKey,
                likelihood: 3,
                impact: 3,
                sharedWithAuditee: true,
                internalOnly: true,
              },
            }),
            { params: Promise.resolve({ id: auditA1Id }) },
          )
        ).json()) as { finding: { id: string } }
      ).finding.id;

      const findingOtherAuditId = (
        (await (
          await createFindingRoute(
            buildRequest(`/api/v1/audits/${auditA2Id}/findings`, {
              method: 'POST',
              jar: leadA.jar,
              ip: nextTestIp(),
              body: {
                title: 'Finding on uninvited audit A2',
                description: 'Other audit.',
                areaKey: firstAreaKey,
                likelihood: 3,
                impact: 3,
                sharedWithAuditee: true,
              },
            }),
            { params: Promise.resolve({ id: auditA2Id }) },
          )
        ).json()) as { finding: { id: string } }
      ).finding.id;

      const findingInternalAuditId = (
        (await (
          await createFindingRoute(
            buildRequest(`/api/v1/audits/${auditInternalId}/findings`, {
              method: 'POST',
              jar: ownerA.jar,
              ip: nextTestIp(),
              body: {
                title: 'Finding on internal first-party audit',
                description: 'Internal profile has no auditee_responses module.',
                areaKey: firstAreaKey,
                likelihood: 3,
                impact: 3,
                sharedWithAuditee: true,
              },
            }),
            { params: Promise.resolve({ id: auditInternalId }) },
          )
        ).json()) as { finding: { id: string } }
      ).finding.id;

      // 2. Profile module guard: CAP submission on INTERNAL audit (no auditee_responses) -> 422
      const internalAuditCapRes = await createFindingCapRoute(
        buildRequest(`/api/v1/findings/${findingInternalAuditId}/corrective-action-plans`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            plannedAction: 'Fix internal portal',
            ownerName: 'Internal Owner',
            targetDate: '2026-08-15',
          },
        }),
        { params: Promise.resolve({ id: findingInternalAuditId }) },
      );
      expect(internalAuditCapRes.status).toBe(422);

      // 3. Invite supplier responder to Audit A1 ONLY
      const responderEmail = `nadia-${randomUUID().slice(0, 8)}@supplier.example`;
      const inviteRespRes = await inviteResponderRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/responders`, {
          method: 'POST',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: { email: responderEmail },
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(inviteRespRes.status).toBe(201);
      const respEmailMsg = [...sentEmails].reverse().find((m) => m.to === responderEmail)!;
      const responderA = await signUpResponderViaInvite({
        email: responderEmail,
        name: 'Nadia Khelifi',
        inviteToken: extractInviteTokenFromEmail(respEmailMsg.text),
      });

      // 4. Responder least-privilege & 404 isolation (SPEC §9.13 & §11 #11)
      for (const hiddenFindingId of [findingUnsharedId, findingInternalId, findingOtherAuditId]) {
        const getHiddenRes = await listFindingCapsRoute(
          buildRequest(`/api/v1/findings/${hiddenFindingId}/corrective-action-plans`, {
            jar: responderA.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: hiddenFindingId }) },
        );
        expect(getHiddenRes.status).toBe(404);

        const postHiddenRes = await createFindingCapRoute(
          buildRequest(`/api/v1/findings/${hiddenFindingId}/corrective-action-plans`, {
            method: 'POST',
            jar: responderA.jar,
            ip: nextTestIp(),
            body: {
              plannedAction: 'Should not be permitted',
              ownerName: 'Nadia Khelifi',
              targetDate: '2026-08-20',
            },
          }),
          { params: Promise.resolve({ id: hiddenFindingId }) },
        );
        expect(postHiddenRes.status).toBe(404);
      }

      const responderOtherAuditCapsRes = await listAuditCapsRoute(
        buildRequest(`/api/v1/audits/${auditA2Id}/corrective-action-plans`, {
          jar: responderA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA2Id }) },
      );
      expect(responderOtherAuditCapsRes.status).toBe(404);

      // Viewer cannot view or create CAPs (403)
      const viewerCapsRes = await listAuditCapsRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/corrective-action-plans`, {
          jar: viewerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(viewerCapsRes.status).toBe(403);

      // Responder portal detail returns canSubmitCaps: true, capDeadline (21 days), and only findingShared
      const portalDetailBeforeRes = await getResponderAuditRoute(
        buildRequest(`/api/v1/responder/audits/${auditA1Id}`, {
          jar: responderA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(portalDetailBeforeRes.status).toBe(200);
      const portalBefore = (await portalDetailBeforeRes.json()) as {
        audit: { canSubmitCaps: boolean; capDeadline: { deadlineDays: number; dueDate: null } };
        sharedFindings: Array<{ id: string; correctiveActionPlans: unknown[] }>;
      };
      expect(portalBefore.audit.canSubmitCaps).toBe(true);
      expect(portalBefore.audit.capDeadline).toMatchObject({ deadlineDays: 21, dueDate: null });
      expect(portalBefore.sharedFindings.map((f) => f.id)).toEqual([findingSharedId]);

      // 5. Responder submits CAP #1 -> Lead rejects -> Responder resubmits CAP #2 -> Lead accepts -> Next Steps Action created!
      const createCap1Res = await createFindingCapRoute(
        buildRequest(`/api/v1/findings/${findingSharedId}/corrective-action-plans`, {
          method: 'POST',
          jar: responderA.jar,
          ip: nextTestIp(),
          body: {
            plannedAction: 'Add HMAC verification in Q4 maintenance window.',
            ownerName: 'Nadia Khelifi',
            targetDate: '2026-11-30',
            comment: 'Initial schedule proposal.',
          },
        }),
        { params: Promise.resolve({ id: findingSharedId }) },
      );
      expect(createCap1Res.status).toBe(201);
      const cap1 = (
        (await createCap1Res.json()) as {
          correctiveActionPlan: { id: string; decision: string; findingCode: string };
        }
      ).correctiveActionPlan;
      expect(cap1.decision).toBe('PENDING');
      expect(cap1.findingCode).toBe('F-001');

      // Duplicate submission while CAP #1 is PENDING -> 409 CONFLICT
      const duplicatePendingRes = await createFindingCapRoute(
        buildRequest(`/api/v1/findings/${findingSharedId}/corrective-action-plans`, {
          method: 'POST',
          jar: responderA.jar,
          ip: nextTestIp(),
          body: {
            plannedAction: 'Duplicate pending plan',
            ownerName: 'Nadia Khelifi',
            targetDate: '2026-10-01',
          },
        }),
        { params: Promise.resolve({ id: findingSharedId }) },
      );
      expect(duplicatePendingRes.status).toBe(409);

      // Responder and assigned Auditor cannot decide CAPs (403 FORBIDDEN)
      for (const nonLeadJar of [responderA.jar, auditorA.jar]) {
        const forbiddenDecideRes = await decideCapRoute(
          buildRequest(`/api/v1/corrective-action-plans/${cap1.id}`, {
            method: 'PATCH',
            jar: nonLeadJar,
            ip: nextTestIp(),
            body: { decision: 'ACCEPTED' },
          }),
          { params: Promise.resolve({ id: cap1.id }) },
        );
        expect(forbiddenDecideRes.status).toBe(403);
      }

      // Cross-tenant Org B gets 404 on every CAP endpoint for Org A's resources (NFR-2)
      const orgBListAuditCaps = await listAuditCapsRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/corrective-action-plans`, {
          jar: ownerB.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(orgBListAuditCaps.status).toBe(404);

      const orgBListFindingCaps = await listFindingCapsRoute(
        buildRequest(`/api/v1/findings/${findingSharedId}/corrective-action-plans`, {
          jar: ownerB.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: findingSharedId }) },
      );
      expect(orgBListFindingCaps.status).toBe(404);

      const orgBCreateFindingCap = await createFindingCapRoute(
        buildRequest(`/api/v1/findings/${findingSharedId}/corrective-action-plans`, {
          method: 'POST',
          jar: ownerB.jar,
          ip: nextTestIp(),
          body: {
            plannedAction: 'Cross-tenant attempt',
            ownerName: 'Intruder',
            targetDate: '2026-09-01',
          },
        }),
        { params: Promise.resolve({ id: findingSharedId }) },
      );
      expect(orgBCreateFindingCap.status).toBe(404);

      const orgBDecideCap = await decideCapRoute(
        buildRequest(`/api/v1/corrective-action-plans/${cap1.id}`, {
          method: 'PATCH',
          jar: ownerB.jar,
          ip: nextTestIp(),
          body: { decision: 'ACCEPTED' },
        }),
        { params: Promise.resolve({ id: cap1.id }) },
      );
      expect(orgBDecideCap.status).toBe(404);

      // Lead rejects CAP #1 with comment (no Next Steps action created)
      const rejectRes = await decideCapRoute(
        buildRequest(`/api/v1/corrective-action-plans/${cap1.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: {
            decision: 'REJECTED',
            decisionComment: 'November exceeds contractual 30-day High-risk remediation SLA.',
          },
        }),
        { params: Promise.resolve({ id: cap1.id }) },
      );
      expect(rejectRes.status).toBe(200);
      const rejectedPayload = (await rejectRes.json()) as {
        correctiveActionPlan: { decision: string; decisionComment: string | null };
        createdAction: unknown;
      };
      expect(rejectedPayload.correctiveActionPlan.decision).toBe('REJECTED');
      expect(rejectedPayload.correctiveActionPlan.decisionComment).toContain(
        'contractual 30-day High-risk remediation SLA',
      );
      expect(rejectedPayload.createdAction).toBeNull();

      // Responder resubmits revised CAP #2 with accelerated target date
      const createCap2Res = await createFindingCapRoute(
        buildRequest(`/api/v1/findings/${findingSharedId}/corrective-action-plans`, {
          method: 'POST',
          jar: responderA.jar,
          ip: nextTestIp(),
          body: {
            plannedAction: 'Deploy HMAC-SHA256 verification and rotate webhook signing secrets.',
            ownerName: 'Nadia Khelifi',
            targetDate: '2026-08-20',
            comment: 'Expedited hotfix SUP-882.',
          },
        }),
        { params: Promise.resolve({ id: findingSharedId }) },
      );
      expect(createCap2Res.status).toBe(201);
      const cap2 = ((await createCap2Res.json()) as { correctiveActionPlan: { id: string } })
        .correctiveActionPlan;

      // Lead accepts CAP #2 -> atomically creates Next Steps Action owned by auditee with CAP date!
      const acceptRes = await decideCapRoute(
        buildRequest(`/api/v1/corrective-action-plans/${cap2.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: {
            decision: 'ACCEPTED',
            decisionComment: 'Approved — meets contractual 30-day SLA.',
          },
        }),
        { params: Promise.resolve({ id: cap2.id }) },
      );
      expect(acceptRes.status).toBe(200);
      const acceptedPayload = (await acceptRes.json()) as {
        correctiveActionPlan: {
          id: string;
          decision: string;
          decisionComment: string | null;
          decidedBy: { id: string; name: string } | null;
        };
        createdAction: {
          id: string;
          title: string;
          description: string | null;
          ownerUserId: string | null;
          ownerExternal: { name: string } | null;
          ownerName: string | null;
          dueDate: string;
          status: string;
          linkedFindingIds: string[];
          linkedFindingCodes: string[];
        } | null;
      };

      expect(acceptedPayload.correctiveActionPlan.decision).toBe('ACCEPTED');
      expect(acceptedPayload.correctiveActionPlan.decidedBy?.id).toBe(leadA.userId);
      expect(acceptedPayload.createdAction).not.toBeNull();
      expect(acceptedPayload.createdAction!.title).toBe(
        '[F-001] Deploy HMAC-SHA256 verification and rotate webhook signing secrets.',
      );
      expect(acceptedPayload.createdAction!.description).toContain('Expedited hotfix SUP-882.');
      expect(acceptedPayload.createdAction!.ownerUserId).toBeNull();
      expect(acceptedPayload.createdAction!.ownerExternal).toEqual({
        name: 'Nadia Khelifi (Acme Supplier Ltd)',
      });
      expect(acceptedPayload.createdAction!.ownerName).toBe('Nadia Khelifi (Acme Supplier Ltd)');
      expect(acceptedPayload.createdAction!.dueDate.slice(0, 10)).toBe('2026-08-20');
      expect(acceptedPayload.createdAction!.status).toBe('TODO');
      expect(acceptedPayload.createdAction!.linkedFindingIds).toEqual([findingSharedId]);
      expect(acceptedPayload.createdAction!.linkedFindingCodes).toEqual(['F-001']);

      // Re-deciding an already-accepted CAP returns 409 CONFLICT and does NOT duplicate actions
      const reDecideRes = await decideCapRoute(
        buildRequest(`/api/v1/corrective-action-plans/${cap2.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          ip: nextTestIp(),
          body: { decision: 'ACCEPTED' },
        }),
        { params: Promise.resolve({ id: cap2.id }) },
      );
      expect(reDecideRes.status).toBe(409);

      // Submitting another CAP on an already-accepted finding returns 409 CONFLICT
      const postAfterAcceptRes = await createFindingCapRoute(
        buildRequest(`/api/v1/findings/${findingSharedId}/corrective-action-plans`, {
          method: 'POST',
          jar: responderA.jar,
          ip: nextTestIp(),
          body: {
            plannedAction: 'Unnecessary third CAP',
            ownerName: 'Nadia Khelifi',
            targetDate: '2026-08-25',
          },
        }),
        { params: Promise.resolve({ id: findingSharedId }) },
      );
      expect(postAfterAcceptRes.status).toBe(409);

      // Verify Next Steps list contains exactly 1 created action
      const actionsRes = await listAuditActionsRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/actions`, {
          jar: auditorA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(actionsRes.status).toBe(200);
      const actionsBody = (await actionsRes.json()) as {
        actions: Array<{ id: string; ownerName: string | null; dueDate: string }>;
      };
      expect(actionsBody.actions).toHaveLength(1);
      expect(actionsBody.actions[0]!.id).toBe(acceptedPayload.createdAction!.id);
      expect(actionsBody.actions[0]!.ownerName).toBe('Nadia Khelifi (Acme Supplier Ltd)');
      expect(actionsBody.actions[0]!.dueDate.slice(0, 10)).toBe('2026-08-20');

      // Verify Activity Feed recorded CAP_SUBMITTED, CAP_DECIDED, and ACTION_CREATED with no ipHash leaks
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditA1Id}/activity`, {
          jar: leadA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA1Id }) },
      );
      expect(activityRes.status).toBe(200);
      const activityText = await activityRes.text();
      expect(activityText.toLowerCase()).not.toContain('iphash');
      const activityBody = JSON.parse(activityText) as {
        entries: Array<{ action: string }>;
      };
      const recordedActions = new Set(activityBody.entries.map((e) => e.action));
      expect(recordedActions.has(ActivityAction.CAP_SUBMITTED)).toBe(true);
      expect(recordedActions.has(ActivityAction.CAP_DECIDED)).toBe(true);
      expect(recordedActions.has(ActivityAction.ACTION_CREATED)).toBe(true);

      // 6. Hiding a previously shared finding (internalOnly: true OR sharedWithAuditee: false)
      // immediately hides both the finding and its historical CAPs from the responder (404 / empty)
      for (const hidePatch of [
        { internalOnly: true },
        { internalOnly: false, sharedWithAuditee: false },
      ]) {
        const hideRes = await updateFindingRoute(
          buildRequest(`/api/v1/findings/${findingSharedId}`, {
            method: 'PATCH',
            jar: leadA.jar,
            ip: nextTestIp(),
            body: hidePatch,
          }),
          { params: Promise.resolve({ id: findingSharedId }) },
        );
        expect(hideRes.status).toBe(200);

        const auditCapsAfterHideRes = await listAuditCapsRoute(
          buildRequest(`/api/v1/audits/${auditA1Id}/corrective-action-plans`, {
            jar: responderA.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditA1Id }) },
        );
        expect(auditCapsAfterHideRes.status).toBe(200);
        const auditCapsAfterHide = (await auditCapsAfterHideRes.json()) as {
          correctiveActionPlans: unknown[];
        };
        expect(auditCapsAfterHide.correctiveActionPlans).toEqual([]);

        const findingCapsAfterHideRes = await listFindingCapsRoute(
          buildRequest(`/api/v1/findings/${findingSharedId}/corrective-action-plans`, {
            jar: responderA.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: findingSharedId }) },
        );
        expect(findingCapsAfterHideRes.status).toBe(404);

        const responderAuditAfterHideRes = await getResponderAuditRoute(
          buildRequest(`/api/v1/responder/audits/${auditA1Id}`, {
            jar: responderA.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditA1Id }) },
        );
        expect(responderAuditAfterHideRes.status).toBe(200);
        const responderAuditAfterHide = (await responderAuditAfterHideRes.json()) as {
          sharedFindings: unknown[];
        };
        expect(responderAuditAfterHide.sharedFindings).toEqual([]);

        const postCapAfterHideRes = await createFindingCapRoute(
          buildRequest(`/api/v1/findings/${findingSharedId}/corrective-action-plans`, {
            method: 'POST',
            jar: responderA.jar,
            ip: nextTestIp(),
            body: {
              plannedAction: 'Should return 404 once finding is hidden',
              ownerName: 'Nadia Khelifi',
              targetDate: '2026-09-10',
            },
          }),
          { params: Promise.resolve({ id: findingSharedId }) },
        );
        expect(postCapAfterHideRes.status).toBe(404);
      }
    });
  },
);
