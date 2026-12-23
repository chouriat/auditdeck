import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditOpinion,
  AuditParty,
  AuditStatus,
  FindingClassification,
  FindingStatus,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { POST as createAuditeeRoute } from '../src/app/api/v1/auditees/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { POST as createAuditFindingRoute } from '../src/app/api/v1/audits/[id]/findings/route';
import { PUT as putAuditOpinionRoute } from '../src/app/api/v1/audits/[id]/opinion/route';
import { POST as publishAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import {
  GET as getAuditDetailRoute,
  PATCH as patchAuditRoute,
} from '../src/app/api/v1/audits/[id]/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { PATCH as patchFindingRoute } from '../src/app/api/v1/findings/[id]/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { GET as getReportHtmlRoute } from '../src/app/api/v1/reports/[id]/html/route';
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
import { waitForAllInFlightReportPdfJobsForTesting } from '../src/server/services/reports';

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
    'X-Forwarded-For': options?.ip ?? '198.51.100.184',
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
  'Task 5.4 External audit conformity classification, opinion & DRAFT independence gate integration tests (FR-95 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 30;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 235 ? 30 : nextIpOctet + 1;
      return `198.51.100.${octet}`;
    }

    beforeAll(() => {
      process.env.APP_NAME = 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
      process.env.S3_REGION ??= 'us-east-1';
      process.env.S3_BUCKET ??= 'evidence';
      process.env.S3_ACCESS_KEY_ID ??= 'k'.repeat(16);
      process.env.S3_SECRET_ACCESS_KEY ??= 'p'.repeat(24);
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
      await waitForAllInFlightReportPdfJobsForTesting();
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();
      await disconnectDatabase();
    });

    async function enableMfaOnJar(jar: TestCookieJar, password: string): Promise<void> {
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
    }

    async function createOwnerWithoutMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-nomfa-t54-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T54 ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      return { jar, email, password, suffix };
    }

    async function createOwnerWithMfa(tag: string) {
      const base = await createOwnerWithoutMfa(tag);
      await enableMfaOnJar(base.jar, base.password);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: base.jar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; name: string; email: string };
        organization: { id: string; name: string };
      };

      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return {
        jar: base.jar,
        userId: meJson.user.id,
        userName: meJson.user.name,
        orgId: meJson.organization.id,
        selfAuditeeId: selfAuditee.id,
      };
    }

    async function inviteAndJoinMember(
      ownerJar: TestCookieJar,
      role: 'LEAD_AUDITOR' | 'AUDITOR' | 'VIEWER',
      tag: string,
    ) {
      sentEmails.length = 0;
      const suffix = randomUUID().slice(0, 8);
      const email = `${role.toLowerCase()}-t54-${tag}-${suffix}@example.test`;
      const password = `MemberPass!${suffix}#2026`;

      const inviteRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerJar,
          body: { email, role },
        }),
      );
      expect(inviteRes.status).toBe(201);
      const token = extractInviteTokenFromEmail(sentEmails[0]!.text);

      const memberJar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: memberJar,
          ip: nextTestIp(),
          body: {
            name: `${role} ${tag}`,
            email,
            password,
            inviteToken: token,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      memberJar.ingest(signUpRes);

      if (role === 'LEAD_AUDITOR') {
        await enableMfaOnJar(memberJar, password);
      }

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: memberJar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as { user: { id: string; name: string } };

      return {
        jar: memberJar,
        userId: meJson.user.id,
        userName: meJson.user.name,
      };
    }

    async function getSystemTemplateVersionId(jar: TestCookieJar, templateKey: string) {
      const listTplRes = await listTemplatesRoute(buildRequest('/api/v1/templates', { jar }));
      expect(listTplRes.status).toBe(200);
      const summaries = (
        (await listTplRes.json()) as {
          templates: Array<{ id: string; key: string; isSystem: boolean }>;
        }
      ).templates;
      const summary = summaries.find((t) => t.key === templateKey && t.isSystem)!;

      const detailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${summary.id}`, { jar }),
        { params: Promise.resolve({ id: summary.id }) },
      );
      expect(detailRes.status).toBe(200);
      const detail = (await detailRes.json()) as {
        template: { versions: Array<{ id: string }> };
      };
      return detail.template.versions[0]!.id;
    }

    it('enforces 401/403 MFA/403 RBAC/404 cross-org/422 validation on PUT /audits/:id/opinion and rejects conformity classification on RISK_LEVEL audits', async () => {
      const ownerA = await createOwnerWithMfa('rbac-a');
      const ownerANoMfa = await createOwnerWithoutMfa('rbac-nomfa');
      const ownerB = await createOwnerWithMfa('rbac-b');

      const auditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'aud');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'view');

      const webVersionId = await getSystemTemplateVersionId(ownerA.jar, 'web-app-security-audit');

      // Create client auditee + target for EXTERNAL audit AND self target for INTERNAL audit
      const clientRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: ownerA.jar,
          body: { name: 'Helios Payments SAS', isSelf: false },
        }),
      );
      expect(clientRes.status).toBe(201);
      const clientAuditeeId = ((await clientRes.json()) as { auditee: { id: string } }).auditee.id;

      const extTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: clientAuditeeId,
            name: 'Helios Checkout Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://checkout.helios.example'] },
          },
        }),
      );
      expect(extTargetRes.status).toBe(201);
      const extTargetId = ((await extTargetRes.json()) as { target: { id: string } }).target.id;

      const intTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            name: 'Internal Ops Dashboard',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://ops.internal.example'] },
          },
        }),
      );
      expect(intTargetRes.status).toBe(201);
      const intTargetId = ((await intTargetRes.json()) as { target: { id: string } }).target.id;

      const extAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: clientAuditeeId,
            targetIds: [extTargetId],
            party: AuditParty.EXTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              assessorFirm: 'Kestrel Assurance LLP',
              accreditation: 'CPA_FIRM_AICPA',
              engagementType: 'SOC2_TYPE2',
              independenceDeclaration: 'Independent CPA firm.',
              periodUnderReview: { start: '2026-01-01', end: '2026-11-30' },
            },
            objectiveDetails: {},
            templateVersionIds: [webVersionId],
            scope: { inScope: ['https://checkout.helios.example'], outOfScope: [] },
            authorization: { name: 'Marc Laurent', role: 'CTO', date: '2026-12-01' },
          },
        }),
      );
      expect(extAuditRes.status).toBe(201);
      const extAuditId = ((await extAuditRes.json()) as { audit: { id: string } }).audit.id;

      const intAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [intTargetId],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent security team.',
            },
            objectiveDetails: {},
            templateVersionIds: [webVersionId],
            scope: { inScope: ['https://ops.internal.example'], outOfScope: [] },
            authorization: { name: 'Nadia Owner', role: 'CISO', date: '2026-12-01' },
          },
        }),
      );
      expect(intAuditRes.status).toBe(201);
      const intAuditId = ((await intAuditRes.json()) as { audit: { id: string } }).audit.id;

      // Assign AUDITOR to external audit — still must receive 403 on PUT /audits/:id/opinion
      await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${extAuditId}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [auditorA.userId] },
        }),
        { params: Promise.resolve({ id: extAuditId }) },
      );

      const validOpinionPayload = {
        value: AuditOpinion.CONFORMS,
        statement: 'Controls operated effectively in all material respects.',
      };

      // 1. 401 when unauthenticated
      expect(
        (
          await putAuditOpinionRoute(
            buildRequest(`/api/v1/audits/${extAuditId}/opinion`, {
              method: 'PUT',
              body: validOpinionPayload,
            }),
            { params: Promise.resolve({ id: extAuditId }) },
          )
        ).status,
      ).toBe(401);

      // 2. 403 MFA_REQUIRED when Owner lacks TOTP MFA
      const noMfaRes = await putAuditOpinionRoute(
        buildRequest(`/api/v1/audits/${extAuditId}/opinion`, {
          method: 'PUT',
          jar: ownerANoMfa.jar,
          body: validOpinionPayload,
        }),
        { params: Promise.resolve({ id: extAuditId }) },
      );
      expect(noMfaRes.status).toBe(403);
      expect(((await noMfaRes.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. 403 FORBIDDEN for assigned AUDITOR and VIEWER (`audit.opinion` is LEAD_ONLY_ROW)
      expect(
        (
          await putAuditOpinionRoute(
            buildRequest(`/api/v1/audits/${extAuditId}/opinion`, {
              method: 'PUT',
              jar: auditorA.jar,
              body: validOpinionPayload,
            }),
            { params: Promise.resolve({ id: extAuditId }) },
          )
        ).status,
      ).toBe(403);

      expect(
        (
          await putAuditOpinionRoute(
            buildRequest(`/api/v1/audits/${extAuditId}/opinion`, {
              method: 'PUT',
              jar: viewerA.jar,
              body: validOpinionPayload,
            }),
            { params: Promise.resolve({ id: extAuditId }) },
          )
        ).status,
      ).toBe(403);

      // 4. 404 NOT_FOUND for cross-org Owner B targeting Org A's auditId (NFR-2)
      expect(
        (
          await putAuditOpinionRoute(
            buildRequest(`/api/v1/audits/${extAuditId}/opinion`, {
              method: 'PUT',
              jar: ownerB.jar,
              body: validOpinionPayload,
            }),
            { params: Promise.resolve({ id: extAuditId }) },
          )
        ).status,
      ).toBe(404);

      // 5. 422 VALIDATION_ERROR on whitespace statement or invalid opinion enum
      expect(
        (
          await putAuditOpinionRoute(
            buildRequest(`/api/v1/audits/${extAuditId}/opinion`, {
              method: 'PUT',
              jar: ownerA.jar,
              body: { value: AuditOpinion.CONFORMS, statement: '   ' },
            }),
            { params: Promise.resolve({ id: extAuditId }) },
          )
        ).status,
      ).toBe(422);

      // 6. 422 VALIDATION_ERROR when recording opinion or conformity classification on an INTERNAL (RISK_LEVEL) audit
      const opinionOnInternal = await putAuditOpinionRoute(
        buildRequest(`/api/v1/audits/${intAuditId}/opinion`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: validOpinionPayload,
        }),
        { params: Promise.resolve({ id: intAuditId }) },
      );
      expect(opinionOnInternal.status).toBe(422);

      const classifiedOnInternal = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${intAuditId}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Missing CSP header',
            description: 'Response lacks Content-Security-Policy.',
            areaKey: 'SC',
            likelihood: 2,
            impact: 2,
            classification: FindingClassification.OBSERVATION,
          },
        }),
        { params: Promise.resolve({ id: intAuditId }) },
      );
      expect(classifiedOnInternal.status).toBe(422);
    });

    it('enforces independence declaration at DRAFT -> IN_PROGRESS, blocks publish until all findings are classified and opinion is recorded, renders opinion + periodUnderReview in published report, and freezes opinion edits at 409 once PUBLISHED (PLAN 5.4 Verify)', async () => {
      const owner = await createOwnerWithMfa('gates');
      const lead = await inviteAndJoinMember(owner.jar, 'LEAD_AUDITOR', 'lead');
      const auditor = await inviteAndJoinMember(owner.jar, 'AUDITOR', 'auditor');

      const webVersionId = await getSystemTemplateVersionId(owner.jar, 'web-app-security-audit');

      const clientRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: owner.jar,
          body: { name: 'Boreal Fintech SAS', isSelf: false },
        }),
      );
      expect(clientRes.status).toBe(201);
      const clientAuditeeId = ((await clientRes.json()) as { auditee: { id: string } }).auditee.id;

      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: clientAuditeeId,
            name: 'Boreal Customer Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://portal.boreal.example'] },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      // 1. Create EXTERNAL audit in DRAFT with independenceDeclaration deferred (omitted)
      const createRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: clientAuditeeId,
            targetIds: [targetId],
            party: AuditParty.EXTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              assessorFirm: 'Veritas Assurance LLP',
              accreditation: 'CPA_FIRM_AICPA',
              engagementType: 'SOC2_TYPE2',
              periodUnderReview: { start: '2026-01-01', end: '2026-11-30' },
            },
            objectiveDetails: {},
            templateVersionIds: [webVersionId],
            scope: { inScope: ['https://portal.boreal.example'], outOfScope: [] },
            authorization: {
              name: 'Claire Moreau',
              role: 'Chief Executive Officer',
              date: '2026-12-01',
            },
          },
        }),
      );
      expect(createRes.status).toBe(201);
      const createdEnvelope = (await createRes.json()) as {
        audit: { id: string; status: string; partyDetails: Record<string, unknown> };
        readiness: { canPublish: boolean; blockers: Array<{ code: string }> };
      };
      const auditId = createdEnvelope.audit.id;
      expect(createdEnvelope.audit.status).toBe(AuditStatus.DRAFT);
      expect(createdEnvelope.audit.partyDetails.independenceDeclaration).toBeUndefined();
      expect(createdEnvelope.readiness.blockers.map((b) => b.code)).toEqual(
        expect.arrayContaining(['independence_declaration_present', 'opinion_recorded']),
      );

      // Assign LEAD_AUDITOR and AUDITOR
      const assignRes = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: owner.jar,
          body: { assigneeIds: [lead.userId, auditor.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignRes.status).toBe(200);

      // 2. DRAFT -> IN_PROGRESS is blocked (422) until independenceDeclaration is recorded (FR-95)
      const blockedStartRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: lead.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(blockedStartRes.status).toBe(422);
      const blockedStartJson = (await blockedStartRes.json()) as {
        error: { code: string; fields?: Record<string, string> };
      };
      expect(blockedStartJson.error.code).toBe('VALIDATION_ERROR');
      expect(blockedStartJson.error.fields?.['independence_declaration_present']).toMatch(
        /Independence/i,
      );

      // 3. Lead records independenceDeclaration via PATCH /api/v1/audits/:id (preserving existing partyDetails)
      const recordIndepRes = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: {
            partyDetails: {
              independenceDeclaration:
                'Veritas Assurance LLP confirms independence from Boreal Fintech SAS under AICPA ET §1.200.',
            },
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(recordIndepRes.status).toBe(200);
      const afterIndepJson = (await recordIndepRes.json()) as {
        audit: { partyDetails: Record<string, unknown> };
        readiness: { blockers: Array<{ code: string }> };
      };
      expect(afterIndepJson.audit.partyDetails.assessorFirm).toBe('Veritas Assurance LLP');
      expect(afterIndepJson.audit.partyDetails.independenceDeclaration).toContain('AICPA');
      expect(afterIndepJson.readiness.blockers.map((b) => b.code)).not.toContain(
        'independence_declaration_present',
      );

      // 4. DRAFT -> IN_PROGRESS now succeeds; clearing independenceDeclaration past DRAFT is rejected (422)
      const startRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditor.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(startRes.status).toBe(200);

      const clearIndepPastDraft = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: { partyDetails: { independenceDeclaration: null } },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(clearIndepPastDraft.status).toBe(422);

      // 5. Assigned AUDITOR creates two unclassified findings (F-001 Medium, F-002 Low) and moves to IN_REVIEW
      const f1Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditId}/findings`, {
          method: 'POST',
          jar: auditor.jar,
          body: {
            title: 'Session idle timeout exceeds 30-minute policy',
            description: 'Authenticated customer sessions remain active for 4 hours of inactivity.',
            areaKey: 'SM',
            likelihood: 2,
            impact: 3,
            remediation: 'Enforce a 30-minute idle session timeout.',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(f1Res.status).toBe(201);
      const finding1 = ((await f1Res.json()) as { finding: { id: string; code: string } }).finding;
      expect(finding1.code).toBe('F-001');

      const f2Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditId}/findings`, {
          method: 'POST',
          jar: auditor.jar,
          body: {
            title: 'Suspected legacy TLS cipher on staging CDN',
            description: 'Initial scanner banner flagged TLS 1.1 on non-in-scope edge.',
            areaKey: 'SC',
            likelihood: 2,
            impact: 2,
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(f2Res.status).toBe(201);
      const finding2 = ((await f2Res.json()) as { finding: { id: string; code: string } }).finding;
      expect(finding2.code).toBe('F-002');

      const toReviewRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditor.jar,
          body: { status: AuditStatus.IN_REVIEW },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(toReviewRes.status).toBe(200);

      // 6. Publish blocked (both transition -> PUBLISHED and POST /report/publish) on all_findings_classified + opinion_recorded
      const blockedTransitionPublish = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: lead.jar,
          body: { status: AuditStatus.PUBLISHED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(blockedTransitionPublish.status).toBe(422);
      const blockedTransJson = (await blockedTransitionPublish.json()) as {
        error: { fields?: Record<string, string> };
      };
      expect(blockedTransJson.error.fields?.['all_findings_classified']).toContain('F-001');
      expect(blockedTransJson.error.fields?.['all_findings_classified']).toContain('F-002');
      expect(blockedTransJson.error.fields?.['opinion_recorded']).toMatch(/opinion/i);

      const blockedReportPublish = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: lead.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(blockedReportPublish.status).toBe(422);

      // 7. Classify F-001 as MINOR_NONCONFORMITY and mark F-002 FALSE_POSITIVE -> clears all_findings_classified, still blocked on opinion_recorded
      const classifyF1Res = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${finding1.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { classification: FindingClassification.MINOR_NONCONFORMITY },
        }),
        { params: Promise.resolve({ id: finding1.id }) },
      );
      expect(classifyF1Res.status).toBe(200);

      const markF2FalsePositiveRes = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${finding2.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { status: FindingStatus.FALSE_POSITIVE },
        }),
        { params: Promise.resolve({ id: finding2.id }) },
      );
      expect(markF2FalsePositiveRes.status).toBe(200);

      const stillBlockedNoOpinion = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: lead.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(stillBlockedNoOpinion.status).toBe(422);
      const stillBlockedJson = (await stillBlockedNoOpinion.json()) as {
        error: { fields?: Record<string, string> };
      };
      expect(stillBlockedJson.error.fields?.['all_findings_classified']).toBeUndefined();
      expect(stillBlockedJson.error.fields?.['opinion_recorded']).toMatch(/opinion/i);

      // 8. LEAD_AUDITOR records formal opinion via PUT /api/v1/audits/:id/opinion -> readiness.canPublish becomes true
      const recordOpinionRes = await putAuditOpinionRoute(
        buildRequest(`/api/v1/audits/${auditId}/opinion`, {
          method: 'PUT',
          jar: lead.jar,
          body: {
            value: AuditOpinion.CONFORMS_WITH_EXCEPTIONS,
            statement:
              'In our opinion, Boreal Customer Portal controls operated effectively from 2026-01-01 to 2026-11-30 except for minor nonconformity F-001 regarding idle session timeout.',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(recordOpinionRes.status).toBe(200);
      const opinionEnvelope = (await recordOpinionRes.json()) as {
        audit: {
          opinion: {
            value: string;
            statement: string;
            decidedById?: string;
            decidedAt?: string;
          } | null;
          opinionDecidedBy: { id: string; name: string } | null;
        };
        readiness: { canPublish: boolean; blockers: unknown[] };
      };
      expect(opinionEnvelope.audit.opinion?.value).toBe(AuditOpinion.CONFORMS_WITH_EXCEPTIONS);
      expect(opinionEnvelope.audit.opinion?.decidedById).toBe(lead.userId);
      expect(opinionEnvelope.audit.opinion?.decidedAt).toBeTruthy();
      expect(opinionEnvelope.audit.opinionDecidedBy).toEqual({
        id: lead.userId,
        name: lead.userName,
      });
      expect(opinionEnvelope.readiness.canPublish).toBe(true);
      expect(opinionEnvelope.readiness.blockers).toEqual([]);

      // Verify GET /audits/:id also hydrates opinionDecidedBy
      const detailAfterOpinion = await getAuditDetailRoute(
        buildRequest(`/api/v1/audits/${auditId}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(detailAfterOpinion.status).toBe(200);
      expect(
        (
          (await detailAfterOpinion.json()) as {
            audit: { opinionDecidedBy: { name: string } | null };
          }
        ).audit.opinionDecidedBy?.name,
      ).toBe(lead.userName);

      // 9. Publish succeeds and rendered Markdown + HTML include opinion, classification, and periodUnderReview on cover (FR-95)
      const publishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: lead.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishRes.status).toBe(200);
      const publishedJson = (await publishRes.json()) as {
        snapshot: { id: string };
        auditStatus: string;
        markdown: string;
      };
      expect(publishedJson.auditStatus).toBe(AuditStatus.PUBLISHED);
      expect(publishedJson.markdown).toContain('1 January 2026 to 30 November 2026');
      expect(publishedJson.markdown).toContain('## Audit Opinion & Conformity Summary');
      expect(publishedJson.markdown).toContain(
        '- **Overall Opinion:** **Conforms with Exceptions**',
      );
      expect(publishedJson.markdown).not.toContain('CONFORMS_WITH_EXCEPTIONS');
      expect(publishedJson.markdown).toContain('minor nonconformity F-001');
      expect(publishedJson.markdown).toContain(lead.userName);

      const htmlRes = await getReportHtmlRoute(
        buildRequest(`/api/v1/reports/${publishedJson.snapshot.id}/html`, { jar: lead.jar }),
        { params: Promise.resolve({ id: publishedJson.snapshot.id }) },
      );
      expect(htmlRes.status).toBe(200);
      const htmlBody = await htmlRes.text();
      expect(htmlBody).toContain('data-section="opinion"');
      expect(htmlBody).toContain('1 January 2026 to 30 November 2026');
      expect(htmlBody).toContain('Conforms with Exceptions');
      expect(htmlBody).not.toContain('CONFORMS_WITH_EXCEPTIONS');

      // 10. Modifying opinion once PUBLISHED is rejected with 409 CONFLICT
      const mutateAfterPublish = await putAuditOpinionRoute(
        buildRequest(`/api/v1/audits/${auditId}/opinion`, {
          method: 'PUT',
          jar: owner.jar,
          body: {
            value: AuditOpinion.CONFORMS,
            statement: 'Attempted post-publish change.',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(mutateAfterPublish.status).toBe(409);

      // 11. Activity feed records audit.opinion_recorded without leaking ipHash
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditId}/activity`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(activityRes.status).toBe(200);
      const activityEntries = (
        (await activityRes.json()) as {
          entries: Array<{ action: string; meta: Record<string, unknown> }>;
        }
      ).entries;
      const opinionActivity = activityEntries.find(
        (e) => e.action === ActivityAction.AUDIT_OPINION_RECORDED,
      );
      expect(opinionActivity).toBeDefined();
      expect(opinionActivity?.meta.opinion).toBe(AuditOpinion.CONFORMS_WITH_EXCEPTIONS);
      expect(opinionActivity?.meta.ipHash).toBeUndefined();
    });
  },
);
