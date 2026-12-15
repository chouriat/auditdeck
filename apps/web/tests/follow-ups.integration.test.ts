import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { addUtcMonths, AuditObjective, AuditParty, TargetType } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { PATCH as patchActionRoute } from '../src/app/api/v1/actions/[id]/route';
import { POST as generateAuditActionsRoute } from '../src/app/api/v1/audits/[id]/actions/generate/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { POST as createAuditFindingRoute } from '../src/app/api/v1/audits/[id]/findings/route';
import { GET as listAuditFollowUpsRoute } from '../src/app/api/v1/audits/[id]/follow-ups/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { POST as publishAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { POST as verifyFindingRoute } from '../src/app/api/v1/findings/[id]/verify/route';
import {
  GET as getFollowUpRoute,
  PATCH as patchFollowUpRoute,
} from '../src/app/api/v1/follow-ups/[id]/route';
import { GET as listFollowUpsRoute } from '../src/app/api/v1/follow-ups/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { PATCH as patchOrgSettingsRoute } from '../src/app/api/v1/org/settings/route';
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
  urlPath: string,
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.245',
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

  return new Request(`${BASE_ORIGIN}${urlPath}`, {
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
  'Task 6.3 Follow-ups & ScheduledAudit integration tests (FR-52, NFR-1, NFR-2 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 50;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 235 ? 50 : nextIpOctet + 1;
      return `198.51.100.${octet}`;
    }

    beforeAll(() => {
      process.env.APP_NAME ??= 'AuditDeck';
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

    async function createOwnerWithMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-t63-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T63 ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      await enableMfaOnJar(jar, password);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; name: string; email: string };
        organization: { id: string; name: string };
      };

      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return {
        jar,
        email,
        password,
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
      const email = `${role.toLowerCase()}-t63-${tag}-${suffix}@example.test`;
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

    async function resolveWebAppTemplateVersionId(jar: TestCookieJar): Promise<string> {
      const listTplRes = await listTemplatesRoute(buildRequest('/api/v1/templates', { jar }));
      expect(listTplRes.status).toBe(200);
      const tplList = (
        (await listTplRes.json()) as {
          templates: Array<{ id: string; key: string }>;
        }
      ).templates;
      const webTpl = tplList.find((t) => t.key === 'web-app-security-audit')!;
      const tplDetailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${webTpl.id}`, { jar }),
        { params: Promise.resolve({ id: webTpl.id }) },
      );
      expect(tplDetailRes.status).toBe(200);
      const tplDetail = (await tplDetailRes.json()) as {
        template: { versions: Array<{ id: string }> };
      };
      return tplDetail.template.versions[0]!.id;
    }

    async function createWebsiteTarget(
      jar: TestCookieJar,
      auditeeId: string,
      namePrefix: string,
    ): Promise<{ id: string; name: string }> {
      const res = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar,
          body: {
            auditeeId,
            name: `${namePrefix} ${randomUUID().slice(0, 6)}`,
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://portal.example.test'] },
          },
        }),
      );
      expect(res.status).toBe(201);
      return ((await res.json()) as { target: { id: string; name: string } }).target;
    }

    async function createAuthorizedInternalAudit(
      jar: TestCookieJar,
      auditeeId: string,
      targetId: string,
      templateVersionId: string,
    ): Promise<string> {
      const createRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar,
          body: {
            auditeeId,
            targetIds: [targetId],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent internal security team.',
            },
            objectiveDetails: {},
            templateVersionIds: [templateVersionId],
            scope: {
              inScope: ['https://portal.example.test'],
              outOfScope: [],
            },
            authorization: {
              name: 'Alex Owner',
              role: 'CISO',
              date: '2026-12-15',
            },
          },
        }),
      );
      expect(createRes.status).toBe(201);
      return ((await createRes.json()) as { audit: { id: string } }).audit.id;
    }

    it('creates RETEST (+7d after latest Critical/High dueDate) and PERIODIC ScheduledAudit rows on publish, allows Lead date edits, preserves edits on republish, and links follow-up audit creation (PLAN 6.3 Verify)', async () => {
      const ownerA = await createOwnerWithMfa('A');
      const leadA = await inviteAndJoinMember(ownerA.jar, 'LEAD_AUDITOR', 'LeadA');
      const assignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'AssignedA');
      const unassignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'UnassignedA');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'ViewerA');

      const ownerB = await createOwnerWithMfa('B');
      const leadB = await inviteAndJoinMember(ownerB.jar, 'LEAD_AUDITOR', 'LeadB');
      const auditorB = await inviteAndJoinMember(ownerB.jar, 'AUDITOR', 'AudB');
      const viewerB = await inviteAndJoinMember(ownerB.jar, 'VIEWER', 'ViewerB');

      const templateVersionIdA = await resolveWebAppTemplateVersionId(ownerA.jar);
      const targetA = await createWebsiteTarget(
        ownerA.jar,
        ownerA.selfAuditeeId,
        'Customer Portal',
      );
      const otherTargetA = await createWebsiteTarget(
        ownerA.jar,
        ownerA.selfAuditeeId,
        'Backoffice Portal',
      );
      const auditId = await createAuthorizedInternalAudit(
        ownerA.jar,
        ownerA.selfAuditeeId,
        targetA.id,
        templateVersionIdA,
      );

      const assignRes = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [assignedAuditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignRes.status).toBe(200);

      // Mark AC-03 as FAIL and IG-01 as PASS so wizard prefill highlights only AC-03
      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditId}/items`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(itemsRes.status).toBe(200);
      const items = (
        (await itemsRes.json()) as {
          items: Array<{ id: string; itemKey: string }>;
        }
      ).items;
      const ac03 = items.find((i) => i.itemKey === 'AC-03')!;
      const ig01 = items.find((i) => i.itemKey === 'IG-01')!;

      const failRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${ac03.id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { result: 'FAIL', notes: 'Cross-org invoice IDs returned 200 OK.' },
        }),
        { params: Promise.resolve({ id: auditId, itemId: ac03.id }) },
      );
      expect(failRes.status).toBe(200);

      const passRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${ig01.id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { result: 'PASS' },
        }),
        { params: Promise.resolve({ id: auditId, itemId: ig01.id }) },
      );
      expect(passRes.status).toBe(200);

      // Create & manually verify an open HIGH finding linked to AC-03
      const findingRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditId}/findings`, {
          method: 'POST',
          jar: assignedAuditorA.jar,
          body: {
            title: 'Missing orgId filter on invoice download endpoint',
            description: 'Authenticated user can fetch cross-tenant invoices.',
            areaKey: 'AC',
            linkedItemIds: [ac03.id],
            likelihood: 4,
            impact: 4,
            remediation: 'Filter all invoice lookups by session organization ID.',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(findingRes.status).toBe(201);
      const findingId = ((await findingRes.json()) as { finding: { id: string } }).finding.id;

      const verifyRes = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${findingId}/verify`, {
          method: 'POST',
          jar: leadA.jar,
          body: { note: 'Confirmed with two isolated tenant accounts.' },
        }),
        { params: Promise.resolve({ id: findingId }) },
      );
      expect(verifyRes.status).toBe(200);

      // Generate remediation action and override its due date to 2027-02-15
      const genRes = await generateAuditActionsRoute(
        buildRequest(`/api/v1/audits/${auditId}/actions/generate`, {
          method: 'POST',
          jar: leadA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(genRes.status).toBe(200);
      const generatedAction = ((await genRes.json()) as { actions: Array<{ id: string }> })
        .actions[0]!;

      const overrideActionRes = await patchActionRoute(
        buildRequest(`/api/v1/actions/${generatedAction.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: { dueDate: '2027-02-15' },
        }),
        { params: Promise.resolve({ id: generatedAction.id }) },
      );
      expect(overrideActionRes.status).toBe(200);

      // Transition DRAFT -> IN_PROGRESS -> IN_REVIEW
      for (const nextStatus of ['IN_PROGRESS', 'IN_REVIEW'] as const) {
        const trRes = await transitionAuditRoute(
          buildRequest(`/api/v1/audits/${auditId}/transition`, {
            method: 'POST',
            jar: leadA.jar,
            body: { status: nextStatus },
          }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(trRes.status).toBe(200);
      }

      // Before publish: 0 persisted ScheduledAudit rows
      const prePublishList = await listAuditFollowUpsRoute(
        buildRequest(`/api/v1/audits/${auditId}/follow-ups`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(prePublishList.status).toBe(200);
      expect(((await prePublishList.json()) as { followUps: unknown[] }).followUps).toHaveLength(0);

      // Publish report -> creates RETEST (2027-02-15 + 7d = 2027-02-22) + PERIODIC (+12m)
      const publishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishRes.status).toBe(200);
      const publishedBody = (await publishRes.json()) as {
        publishedAt: string;
        followUps: Array<{
          id: string;
          kind: 'RETEST' | 'PERIODIC';
          dueDate: string;
          targetId: string;
          sourceAuditId: string | null;
          createdAuditId: string | null;
        }>;
      };

      expect(publishedBody.followUps).toHaveLength(2);
      const retestRow = publishedBody.followUps.find((f) => f.kind === 'RETEST')!;
      const periodicRow = publishedBody.followUps.find((f) => f.kind === 'PERIODIC')!;
      expect(retestRow.dueDate).toBe('2027-02-22T00:00:00.000Z');
      expect(retestRow.targetId).toBe(targetA.id);
      expect(retestRow.sourceAuditId).toBe(auditId);
      expect(retestRow.createdAuditId).toBeNull();
      expect(periodicRow.dueDate).toBe(
        addUtcMonths(new Date(publishedBody.publishedAt), 12).toISOString(),
      );

      // 401 unauthenticated checks on all follow-up endpoints
      expect((await listFollowUpsRoute(buildRequest('/api/v1/follow-ups'))).status).toBe(401);
      expect(
        (
          await listAuditFollowUpsRoute(buildRequest(`/api/v1/audits/${auditId}/follow-ups`), {
            params: Promise.resolve({ id: auditId }),
          })
        ).status,
      ).toBe(401);
      expect(
        (
          await getFollowUpRoute(buildRequest(`/api/v1/follow-ups/${retestRow.id}`), {
            params: Promise.resolve({ id: retestRow.id }),
          })
        ).status,
      ).toBe(401);
      expect(
        (
          await patchFollowUpRoute(
            buildRequest(`/api/v1/follow-ups/${retestRow.id}`, {
              method: 'PATCH',
              body: { dueDate: '2027-03-01' },
            }),
            { params: Promise.resolve({ id: retestRow.id }) },
          )
        ).status,
      ).toBe(401);

      // 404 cross-org isolation across ALL roles (OWNER, LEAD_AUDITOR, AUDITOR, VIEWER) (NFR-2)
      for (const foreignActor of [ownerB, leadB, auditorB, viewerB]) {
        const crossAuditRes = await listAuditFollowUpsRoute(
          buildRequest(`/api/v1/audits/${auditId}/follow-ups`, { jar: foreignActor.jar }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(crossAuditRes.status).toBe(404);

        const crossGetRes = await getFollowUpRoute(
          buildRequest(`/api/v1/follow-ups/${retestRow.id}`, { jar: foreignActor.jar }),
          { params: Promise.resolve({ id: retestRow.id }) },
        );
        expect(crossGetRes.status).toBe(404);

        const crossPatchRes = await patchFollowUpRoute(
          buildRequest(`/api/v1/follow-ups/${retestRow.id}`, {
            method: 'PATCH',
            jar: foreignActor.jar,
            body: { dueDate: '2027-03-01' },
          }),
          { params: Promise.resolve({ id: retestRow.id }) },
        );
        expect(crossPatchRes.status).toBe(404);
      }

      // Cross-org scheduledAuditId on POST /api/v1/audits returns 404
      const tplB = await resolveWebAppTemplateVersionId(ownerB.jar);
      const targetB = await createWebsiteTarget(ownerB.jar, ownerB.selfAuditeeId, 'Org B Site');
      const crossCreateAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerB.jar,
          body: {
            auditeeId: ownerB.selfAuditeeId,
            targetIds: [targetB.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent.',
            },
            objectiveDetails: {},
            templateVersionIds: [tplB],
            scope: { inScope: ['https://portal.example.test'], outOfScope: [] },
            scheduledAuditId: retestRow.id,
          },
        }),
      );
      expect(crossCreateAuditRes.status).toBe(404);

      // 403 RBAC checks inside Org A
      // Assigned auditor can view follow-ups, unassigned auditor gets 403 and sees 0 on dashboard list
      const assignedListRes = await listFollowUpsRoute(
        buildRequest('/api/v1/follow-ups', { jar: assignedAuditorA.jar }),
      );
      expect(assignedListRes.status).toBe(200);
      expect(((await assignedListRes.json()) as { followUps: unknown[] }).followUps).toHaveLength(
        2,
      );

      const unassignedListRes = await listFollowUpsRoute(
        buildRequest('/api/v1/follow-ups', { jar: unassignedAuditorA.jar }),
      );
      expect(unassignedListRes.status).toBe(200);
      expect(((await unassignedListRes.json()) as { followUps: unknown[] }).followUps).toHaveLength(
        0,
      );

      expect(
        (
          await listAuditFollowUpsRoute(
            buildRequest(`/api/v1/audits/${auditId}/follow-ups`, { jar: unassignedAuditorA.jar }),
            { params: Promise.resolve({ id: auditId }) },
          )
        ).status,
      ).toBe(403);

      expect(
        (
          await getFollowUpRoute(
            buildRequest(`/api/v1/follow-ups/${retestRow.id}`, { jar: unassignedAuditorA.jar }),
            { params: Promise.resolve({ id: retestRow.id }) },
          )
        ).status,
      ).toBe(403);

      // Assigned AUDITOR and VIEWER cannot edit follow-up dates (403)
      for (const nonLead of [assignedAuditorA, viewerA]) {
        const forbiddenPatch = await patchFollowUpRoute(
          buildRequest(`/api/v1/follow-ups/${retestRow.id}`, {
            method: 'PATCH',
            jar: nonLead.jar,
            body: { dueDate: '2027-03-01' },
          }),
          { params: Promise.resolve({ id: retestRow.id }) },
        );
        expect(forbiddenPatch.status).toBe(403);
      }

      // 422 invalid input on PATCH /api/v1/follow-ups/:id
      const invalidPatch = await patchFollowUpRoute(
        buildRequest(`/api/v1/follow-ups/${retestRow.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: { dueDate: 'not-a-real-date' },
        }),
        { params: Promise.resolve({ id: retestRow.id }) },
      );
      expect(invalidPatch.status).toBe(422);

      // Lead Auditor edits RETEST due date -> 200 & logs ipHash-free activity
      const editRes = await patchFollowUpRoute(
        buildRequest(`/api/v1/follow-ups/${retestRow.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: { dueDate: '2027-03-05' },
        }),
        { params: Promise.resolve({ id: retestRow.id }) },
      );
      expect(editRes.status).toBe(200);
      const editedBody = (await editRes.json()) as {
        followUp: { id: string; dueDate: string };
      };
      expect(editedBody.followUp.dueDate).toBe('2027-03-05T00:00:00.000Z');

      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditId}/activity`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(activityRes.status).toBe(200);
      const activityEntries = (
        (await activityRes.json()) as {
          entries: Array<{ action: string; meta: Record<string, unknown> }>;
        }
      ).entries;
      const followUpActivity = activityEntries.find((e) => e.action === 'follow_up.updated');
      expect(followUpActivity).toBeDefined();
      expect(followUpActivity?.meta['ipHash']).toBeUndefined();

      // Republish report (v2) -> preserves Lead-edited dueDate & does NOT duplicate ScheduledAudit rows
      const republishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(republishRes.status).toBe(200);
      const republishBody = (await republishRes.json()) as {
        snapshot: { version: number };
        followUps: Array<{ id: string; kind: string; dueDate: string }>;
        model: { nextSteps: { followUps: Array<{ kind: string; dueDate: string }> } };
      };
      expect(republishBody.snapshot.version).toBe(2);
      expect(republishBody.followUps).toHaveLength(2);
      expect(republishBody.followUps.find((f) => f.kind === 'RETEST')?.dueDate).toBe(
        '2027-03-05T00:00:00.000Z',
      );
      expect(
        republishBody.model.nextSteps.followUps.find((f) => f.kind === 'RETEST')?.dueDate,
      ).toBe('2027-03-05T00:00:00.000Z');

      // GET /api/v1/follow-ups/:id returns wizard prefill with same target & only AC-03 highlighted
      const detailRes = await getFollowUpRoute(
        buildRequest(`/api/v1/follow-ups/${retestRow.id}`, { jar: leadA.jar }),
        { params: Promise.resolve({ id: retestRow.id }) },
      );
      expect(detailRes.status).toBe(200);
      const detailBody = (await detailRes.json()) as {
        prefill: {
          targetIds: string[];
          failedItemKeys: string[];
          templateVersionIds: string[];
        };
      };
      expect(detailBody.prefill.targetIds).toEqual([targetA.id]);
      expect(detailBody.prefill.failedItemKeys).toEqual(['AC-03']);

      // 422 if follow-up audit omits the scheduled target
      const wrongTargetFollowUpRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: leadA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [otherTargetA.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent.',
            },
            objectiveDetails: {},
            templateVersionIds: detailBody.prefill.templateVersionIds,
            scope: { inScope: ['https://portal.example.test'], outOfScope: [] },
            scheduledAuditId: retestRow.id,
          },
        }),
      );
      expect(wrongTargetFollowUpRes.status).toBe(422);

      // Create follow-up audit with scheduledAuditId -> 201, links createdAuditId & followUpOrigin
      const createFollowUpAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: leadA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: detailBody.prefill.targetIds,
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent.',
            },
            objectiveDetails: {},
            templateVersionIds: detailBody.prefill.templateVersionIds,
            scope: { inScope: ['https://portal.example.test'], outOfScope: [] },
            authorization: {
              name: 'Alex Owner',
              role: 'CISO',
              date: '2026-12-16',
            },
            scheduledAuditId: retestRow.id,
          },
        }),
      );
      expect(createFollowUpAuditRes.status).toBe(201);
      const createdFollowUpAudit = (
        (await createFollowUpAuditRes.json()) as {
          audit: {
            id: string;
            followUpOrigin: {
              followUpId: string;
              kind: string;
              sourceAuditId: string;
              priorFailedItemKeys: string[];
            } | null;
          };
        }
      ).audit;

      expect(createdFollowUpAudit.followUpOrigin).toEqual({
        followUpId: retestRow.id,
        kind: 'RETEST',
        sourceAuditId: auditId,
        sourceAuditTitle: expect.any(String),
        priorFailedItemKeys: ['AC-03'],
      });

      // Duplicate creation on same scheduledAuditId -> 409 CONFLICT
      const duplicateCreateRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: leadA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: detailBody.prefill.targetIds,
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent.',
            },
            objectiveDetails: {},
            templateVersionIds: detailBody.prefill.templateVersionIds,
            scope: { inScope: ['https://portal.example.test'], outOfScope: [] },
            scheduledAuditId: retestRow.id,
          },
        }),
      );
      expect(duplicateCreateRes.status).toBe(409);

      // Editing dueDate after follow-up audit is started -> 409 CONFLICT
      const editAfterStartRes = await patchFollowUpRoute(
        buildRequest(`/api/v1/follow-ups/${retestRow.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: { dueDate: '2027-04-01' },
        }),
        { params: Promise.resolve({ id: retestRow.id }) },
      );
      expect(editAfterStartRes.status).toBe(409);

      // pendingOnly=true now returns only the remaining PERIODIC row
      const pendingRes = await listFollowUpsRoute(
        buildRequest('/api/v1/follow-ups?pendingOnly=true', { jar: ownerA.jar }),
      );
      expect(pendingRes.status).toBe(200);
      const pendingRows = (
        (await pendingRes.json()) as { followUps: Array<{ id: string; kind: string }> }
      ).followUps;
      expect(pendingRows).toHaveLength(1);
      expect(pendingRows[0]?.id).toBe(periodicRow.id);
    });

    it('creates only a quarterly PERIODIC ScheduledAudit row when publishing via transition with no open High/Critical findings (FR-52)', async () => {
      const owner = await createOwnerWithMfa('Quarterly');

      const settingsRes = await patchOrgSettingsRoute(
        buildRequest('/api/v1/org/settings', {
          method: 'PATCH',
          jar: owner.jar,
          body: { reauditMonths: 3 },
        }),
      );
      expect(settingsRes.status).toBe(200);

      const templateVersionId = await resolveWebAppTemplateVersionId(owner.jar);
      const target = await createWebsiteTarget(owner.jar, owner.selfAuditeeId, 'API Gateway');
      const auditId = await createAuthorizedInternalAudit(
        owner.jar,
        owner.selfAuditeeId,
        target.id,
        templateVersionId,
      );

      for (const nextStatus of ['IN_PROGRESS', 'IN_REVIEW', 'PUBLISHED'] as const) {
        const trRes = await transitionAuditRoute(
          buildRequest(`/api/v1/audits/${auditId}/transition`, {
            method: 'POST',
            jar: owner.jar,
            body: { status: nextStatus },
          }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(trRes.status).toBe(200);
      }

      const listRes = await listAuditFollowUpsRoute(
        buildRequest(`/api/v1/audits/${auditId}/follow-ups`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(listRes.status).toBe(200);
      const followUps = (
        (await listRes.json()) as {
          followUps: Array<{ kind: string; dueDate: string; targetId: string }>;
        }
      ).followUps;

      expect(followUps).toHaveLength(1);
      expect(followUps[0]?.kind).toBe('PERIODIC');
      expect(followUps[0]?.targetId).toBe(target.id);
    });
  },
);
