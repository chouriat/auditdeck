import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  AuditStatus,
  ItemResult,
  RiskLevel,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import {
  GET as getAuditDetailRoute,
  PATCH as patchAuditRoute,
} from '../src/app/api/v1/audits/[id]/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.210',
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

interface RawPgClient {
  connect(): Promise<void>;
  query<TRow = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ): Promise<{ readonly rows: readonly TRow[] }>;
  end(): Promise<void>;
}

const dbPackageJsonPath = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../packages/db/package.json',
);
const requireFromDb = createRequire(dbPackageJsonPath);

async function openRawPgClient(): Promise<RawPgClient> {
  const rawUrl = process.env.DATABASE_URL;
  if (!rawUrl) {
    throw new Error('DATABASE_URL is required to open a raw PostgreSQL client');
  }
  const parsedUrl = new URL(rawUrl);
  const schema = parsedUrl.searchParams.get('schema') ?? 'public';
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(schema)) {
    throw new Error(`Invalid PostgreSQL schema name: ${schema}`);
  }
  parsedUrl.searchParams.delete('schema');

  const pgModule = requireFromDb('pg') as {
    readonly Client: new (config: { readonly connectionString: string }) => RawPgClient;
  };
  const client = new pgModule.Client({ connectionString: parsedUrl.toString() });
  await client.connect();
  await client.query(`SET search_path TO "${schema}"`);
  return client;
}

async function waitForLockWaiters(
  monitorClient: RawPgClient,
  minWaitingCount: number,
  timeoutMs = 3_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const { rows } = await monitorClient.query<{ readonly waiting: number }>(
      `
        SELECT COUNT(*)::int AS waiting
        FROM pg_stat_activity
        WHERE datname = current_database()
          AND state = 'active'
          AND wait_event_type = 'Lock'
      `,
    );
    if ((rows[0]?.waiting ?? 0) >= minWaitingCount) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`Timed out waiting for >= ${minWaitingCount} lock-waiting PostgreSQL backends`);
}

describe.skipIf(!canRun)(
  'Task 4.5 Assignment and audit status flow integration tests (FR-31, FR-11, FR-43 / PostgreSQL 16)',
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
      nextIpOctet = nextIpOctet >= 240 ? 30 : nextIpOctet + 1;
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

    async function createOwnerWithoutMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-nomfa-t45-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T45 ${tag} ${suffix}`,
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
        email: base.email,
        password: base.password,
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
      const email = `${role.toLowerCase()}-t45-${tag}-${suffix}@example.test`;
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

    async function createDraftInternalWebsiteAudit(owner: {
      readonly jar: TestCookieJar;
      readonly selfAuditeeId: string;
    }) {
      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: owner.selfAuditeeId,
            name: `Web App ${randomUUID().slice(0, 6)}`,
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://app.example.test'] },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const target = ((await targetRes.json()) as { target: { id: string } }).target;

      const listTplRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: owner.jar }),
      );
      expect(listTplRes.status).toBe(200);
      const tplList = (
        (await listTplRes.json()) as {
          templates: Array<{ id: string; key: string }>;
        }
      ).templates;
      const webSummary = tplList.find((t) => t.key === 'web-app-security-audit')!;

      const tplDetailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${webSummary.id}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: webSummary.id }) },
      );
      expect(tplDetailRes.status).toBe(200);
      const tplDetail = (await tplDetailRes.json()) as {
        template: { versions: Array<{ id: string; version: number }> };
      };
      const versionId = tplDetail.template.versions[0]!.id;

      const createRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: owner.selfAuditeeId,
            targetIds: [target.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Audit function reports independently to Audit Committee.',
            },
            objectiveDetails: {},
            templateVersionIds: [versionId],
            scope: {
              inScope: ['https://app.example.test'],
              outOfScope: [],
            },
            authorization: null,
          },
        }),
      );
      expect(createRes.status).toBe(201);
      const createdJson = (await createRes.json()) as {
        audit: { id: string; status: string };
        readiness: { canPublish: boolean; blockers: Array<{ code: string }> };
      };
      expect(createdJson.audit.status).toBe(AuditStatus.DRAFT);
      expect(createdJson.readiness.canPublish).toBe(false);
      expect(createdJson.readiness.blockers.map((b) => b.code)).toContain('missing_authorization');

      return createdJson.audit.id;
    }

    it('enforces 401/403/404/422 on PUT /audits/:id/assignees and PATCH /audits/:id, blocks assigning VIEWER or cross-org users, and grants assigned AUDITOR workspace access', async () => {
      const ownerA = await createOwnerWithMfa('assign-a');
      const ownerANoMfa = await createOwnerWithoutMfa('assign-nomfa');
      const ownerB = await createOwnerWithMfa('assign-b');

      const leadA = await inviteAndJoinMember(ownerA.jar, 'LEAD_AUDITOR', 'lead');
      const auditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'auditor');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'viewer');

      const auditId = await createDraftInternalWebsiteAudit(ownerA);

      // 1. 401 when unauthenticated
      const unauthAssign = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          body: { assigneeIds: [auditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(unauthAssign.status).toBe(401);

      const unauthPatch = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          body: { title: 'Unauthorized Title' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(unauthPatch.status).toBe(401);

      // 2. 403 MFA_REQUIRED when Owner has not enabled TOTP MFA
      const noMfaAssign = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerANoMfa.jar,
          body: { assigneeIds: [] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(noMfaAssign.status).toBe(403);
      expect(((await noMfaAssign.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. 403 FORBIDDEN when AUDITOR or VIEWER tries to assign auditors or PATCH audit details
      const auditorAssignAttempt = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: auditorA.jar,
          body: { assigneeIds: [auditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(auditorAssignAttempt.status).toBe(403);

      const viewerPatchAttempt = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: viewerA.jar,
          body: { title: 'Viewer Title' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(viewerPatchAttempt.status).toBe(403);

      // 4. Cross-org isolation (NFR-2): Org B targeting Org A's auditId gets 404 NOT_FOUND (never 403)
      const crossOrgAssign = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerB.jar,
          body: { assigneeIds: [ownerB.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(crossOrgAssign.status).toBe(404);

      const crossOrgPatch = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: ownerB.jar,
          body: { title: 'Cross-org title' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(crossOrgPatch.status).toBe(404);

      const crossOrgTransition = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerB.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(crossOrgTransition.status).toBe(404);

      // 5. Cross-org userId in assigneeIds returns 404 NOT_FOUND
      const assignForeignUser = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [ownerB.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignForeignUser.status).toBe(404);

      // 6. Assigning a VIEWER fails with 422 VALIDATION_ERROR; setting leadId to an AUDITOR fails with 422
      const assignViewer = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [viewerA.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignViewer.status).toBe(422);

      const demoteLeadToAuditor = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { leadId: auditorA.userId },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(demoteLeadToAuditor.status).toBe(422);

      // 7. Before assignment, AUDITOR gets 403 on GET /audits/:id and POST /audits/:id/transition
      const unassignedAuditorGet = await getAuditDetailRoute(
        buildRequest(`/api/v1/audits/${auditId}`, { jar: auditorA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(unassignedAuditorGet.status).toBe(403);

      const unassignedAuditorTransition = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditorA.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(unassignedAuditorTransition.status).toBe(403);

      // 8. LEAD_AUDITOR assigns AUDITOR; AUDITOR can now read the audit
      const assignOk = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: leadA.jar,
          body: { assigneeIds: [auditorA.userId, leadA.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignOk.status).toBe(200);
      const assignedBody = (await assignOk.json()) as {
        audit: { assignees: Array<{ id: string }> };
      };
      expect(assignedBody.audit.assignees.map((a) => a.id).sort()).toEqual(
        [auditorA.userId, leadA.userId].sort(),
      );

      const assignedAuditorGet = await getAuditDetailRoute(
        buildRequest(`/api/v1/audits/${auditId}`, { jar: auditorA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignedAuditorGet.status).toBe(200);
    });

    it('enforces audit status flow (FR-31), blocks AUDITOR publish with 403, blocks publish with an unverified High finding (422), and freezes edits after PUBLISHED', async () => {
      const owner = await createOwnerWithMfa('flow');
      const lead = await inviteAndJoinMember(owner.jar, 'LEAD_AUDITOR', 'flow-lead');
      const auditor = await inviteAndJoinMember(owner.jar, 'AUDITOR', 'flow-auditor');
      const repos = getRepositories();

      const auditId = await createDraftInternalWebsiteAudit(owner);

      // Assign AUDITOR to the audit
      const assignRes = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: owner.jar,
          body: { assigneeIds: [auditor.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignRes.status).toBe(200);

      // 1. Leaving DRAFT without engagement authorization fails with 422 VALIDATION_ERROR (FR-11)
      const startWithoutAuth = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(startWithoutAuth.status).toBe(422);
      const startWithoutAuthBody = (await startWithoutAuth.json()) as {
        error: { code: string; fields?: Record<string, string> };
      };
      expect(startWithoutAuthBody.error.code).toBe('VALIDATION_ERROR');
      expect(startWithoutAuthBody.error.fields?.['authorization']).toMatch(/authorization/i);

      // 2. PLAN 4.5 Verify: AUDITOR attempting to publish receives 403 FORBIDDEN (even while in DRAFT)
      const auditorPublishFromDraft = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditor.jar,
          body: { status: AuditStatus.PUBLISHED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(auditorPublishFromDraft.status).toBe(403);

      // 3. Record deferred engagement authorization via PATCH /api/v1/audits/:id
      const recordAuthRes = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: {
            authorization: {
              name: 'Claire Moreau',
              role: 'Chief Information Security Officer',
              date: '2026-12-13',
            },
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(recordAuthRes.status).toBe(200);
      const afterAuthJson = (await recordAuthRes.json()) as {
        audit: { authorization: { name: string } | null };
        readiness: { canPublish: boolean; blockers: unknown[] };
      };
      expect(afterAuthJson.audit.authorization?.name).toBe('Claire Moreau');
      expect(afterAuthJson.readiness.canPublish).toBe(true);
      expect(afterAuthJson.readiness.blockers).toHaveLength(0);

      // 4. Assigned AUDITOR starts the audit (DRAFT -> IN_PROGRESS) and sets startedAt
      const toInProgressRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditor.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(toInProgressRes.status).toBe(200);
      const inProgressBody = (await toInProgressRes.json()) as {
        previousStatus: string;
        audit: { status: string; startedAt: string | null };
      };
      expect(inProgressBody.previousStatus).toBe(AuditStatus.DRAFT);
      expect(inProgressBody.audit.status).toBe(AuditStatus.IN_PROGRESS);
      expect(inProgressBody.audit.startedAt).toBeTruthy();
      const initialStartedAt = inProgressBody.audit.startedAt!;

      // Clearing authorization once past DRAFT is rejected (422)
      const clearAuthInProgress = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { authorization: null },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(clearAuthInProgress.status).toBe(422);

      // Disallowed graph edge (IN_PROGRESS -> CLOSED) fails with 409 for OWNER, 403 for AUDITOR
      const invalidEdgeOwner = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.CLOSED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(invalidEdgeOwner.status).toBe(409);

      const auditorCloseAttempt = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditor.jar,
          body: { status: AuditStatus.CLOSED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(auditorCloseAttempt.status).toBe(403);

      // 5. Assigned AUDITOR moves IN_PROGRESS -> IN_REVIEW; LEAD bounces IN_REVIEW -> IN_PROGRESS -> IN_REVIEW
      const toInReview1 = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditor.jar,
          body: { status: AuditStatus.IN_REVIEW },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(toInReview1.status).toBe(200);

      const backToInProgress = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: lead.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(backToInProgress.status).toBe(200);
      const bouncedBody = (await backToInProgress.json()) as {
        audit: { startedAt: string | null };
      };
      expect(bouncedBody.audit.startedAt).toBe(initialStartedAt);

      const toInReview2 = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditor.jar,
          body: { status: AuditStatus.IN_REVIEW },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(toInReview2.status).toBe(200);

      // 6. PLAN 4.5 Verify #1: Assigned AUDITOR cannot publish from IN_REVIEW (403 FORBIDDEN)
      const auditorPublishFromReview = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: auditor.jar,
          body: { status: AuditStatus.PUBLISHED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(auditorPublishFromReview.status).toBe(403);
      expect(
        ((await auditorPublishFromReview.json()) as { error: { code: string } }).error.code,
      ).toBe('FORBIDDEN');

      // 7. PLAN 4.5 Verify #2: Publish is blocked when an unverified High finding exists (FR-43)
      const itemsListRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditId}/items`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(itemsListRes.status).toBe(200);
      const firstItem = (
        (await itemsListRes.json()) as {
          items: Array<{ id: string; areaKey: string }>;
        }
      ).items[0]!;

      const highFinding = await repos.findings.create(owner.orgId, auditId, {
        title: 'Session cookie missing Secure attribute',
        description: 'Authentication cookie is transmitted without Secure attribute.',
        areaKey: firstItem.areaKey,
        linkedItemIds: [firstItem.id],
        likelihood: 4,
        impact: 4,
        remediation: 'Set Secure and HttpOnly attributes on all session cookies.',
      });
      expect(highFinding.code).toBe('F-001');
      expect(highFinding.riskLevel).toBe(RiskLevel.HIGH);
      expect(highFinding.manuallyVerified).toBe(false);

      // GET /api/v1/audits/:id exposes the unverified High finding blocker in readiness & gateSnapshot
      const detailWithUnverified = await getAuditDetailRoute(
        buildRequest(`/api/v1/audits/${auditId}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(detailWithUnverified.status).toBe(200);
      const detailBody = (await detailWithUnverified.json()) as {
        readiness: {
          canPublish: boolean;
          blockers: Array<{ code: string; message: string }>;
        };
        gateSnapshot: {
          findings: Array<{ code: string; manuallyVerified: boolean }>;
        };
      };
      expect(detailBody.readiness.canPublish).toBe(false);
      expect(detailBody.gateSnapshot.findings[0]?.code).toBe('F-001');
      expect(detailBody.gateSnapshot.findings[0]?.manuallyVerified).toBe(false);
      expect(
        detailBody.readiness.blockers.some(
          (b) => b.code === 'high_findings_manually_verified' && b.message.includes('F-001'),
        ),
      ).toBe(true);

      // Owner attempting to publish fails with 422 VALIDATION_ERROR citing F-001
      const blockedPublishRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.PUBLISHED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(blockedPublishRes.status).toBe(422);
      const blockedPublishBody = (await blockedPublishRes.json()) as {
        error: { code: string; message: string; fields?: Record<string, string> };
      };
      expect(blockedPublishBody.error.code).toBe('VALIDATION_ERROR');
      expect(blockedPublishBody.error.message).toContain('F-001');
      expect(blockedPublishBody.error.fields?.['high_findings_manually_verified']).toContain(
        'F-001',
      );

      // Manually verify F-001 -> Owner can now publish (IN_REVIEW -> PUBLISHED)
      await repos.findings.update(owner.orgId, highFinding.id, {
        manuallyVerified: true,
        verifiedById: owner.userId,
      });

      const publishRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.PUBLISHED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishRes.status).toBe(200);
      const publishedBody = (await publishRes.json()) as {
        previousStatus: string;
        audit: { status: string; publishedAt: string | null };
      };
      expect(publishedBody.previousStatus).toBe(AuditStatus.IN_REVIEW);
      expect(publishedBody.audit.status).toBe(AuditStatus.PUBLISHED);
      expect(publishedBody.audit.publishedAt).toBeTruthy();

      // 8. Once PUBLISHED, audit metadata and checklist items are frozen (409 CONFLICT),
      // while assignee updates remain allowed on BOTH PUT /assignees and assignee-only PATCH /audits/:id until CLOSED
      const patchAfterPublish = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { title: 'Mutated After Publish' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(patchAfterPublish.status).toBe(409);

      const patchAssigneesWhilePublished = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { assigneeIds: [auditor.userId, lead.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(patchAssigneesWhilePublished.status).toBe(200);

      const itemEditAfterPublish = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${firstItem.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { result: ItemResult.PASS },
        }),
        { params: Promise.resolve({ id: auditId, itemId: firstItem.id }) },
      );
      expect(itemEditAfterPublish.status).toBe(409);

      // 9. PUBLISHED -> CLOSED -> ARCHIVED lifecycle completion
      const closeRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: lead.jar,
          body: { status: AuditStatus.CLOSED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(closeRes.status).toBe(200);
      const closedBody = (await closeRes.json()) as {
        audit: { status: string; closedAt: string | null };
      };
      expect(closedBody.audit.status).toBe(AuditStatus.CLOSED);
      expect(closedBody.audit.closedAt).toBeTruthy();

      const assignOnClosed = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: owner.jar,
          body: { assigneeIds: [] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignOnClosed.status).toBe(409);

      const patchAssigneesOnClosed = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { assigneeIds: [] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(patchAssigneesOnClosed.status).toBe(409);

      const archiveRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.ARCHIVED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(archiveRes.status).toBe(200);

      // 10. Activity feed records assignment, authorization update, and status transitions without ipHash
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditId}/activity`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(activityRes.status).toBe(200);
      const activityBody = (await activityRes.json()) as {
        entries: Array<{ action: string; meta: Record<string, unknown> }>;
      };
      const actions = activityBody.entries.map((entry) => entry.action);
      expect(actions).toContain(ActivityAction.AUDIT_ASSIGNED);
      expect(actions).toContain(ActivityAction.AUDIT_UPDATED);
      expect(actions).toContain(ActivityAction.AUDIT_STATUS_CHANGED);
      for (const entry of activityBody.entries) {
        expect('ipHash' in entry.meta).toBe(false);
      }
    });

    it('serializes checklist item updates against audit publishing via Audit FOR SHARE row locks so slow item edits cannot land after PUBLISHED', async () => {
      const owner = await createOwnerWithMfa('publish-lock');

      async function preparePublishReadyInReviewAudit() {
        const auditId = await createDraftInternalWebsiteAudit(owner);
        const authRes = await patchAuditRoute(
          buildRequest(`/api/v1/audits/${auditId}`, {
            method: 'PATCH',
            jar: owner.jar,
            body: {
              authorization: {
                name: 'Claire Moreau',
                role: 'CISO',
                date: '2026-12-13',
              },
            },
          }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(authRes.status).toBe(200);

        const startRes = await transitionAuditRoute(
          buildRequest(`/api/v1/audits/${auditId}/transition`, {
            method: 'POST',
            jar: owner.jar,
            body: { status: AuditStatus.IN_PROGRESS },
          }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(startRes.status).toBe(200);

        const itemsRes = await listAuditItemsRoute(
          buildRequest(`/api/v1/audits/${auditId}/items`, { jar: owner.jar }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(itemsRes.status).toBe(200);
        const targetItem = (
          (await itemsRes.json()) as { items: Array<{ id: string; result: string }> }
        ).items[0]!;

        // Establish pre-publish item result = PASS
        const seedPassRes = await patchAuditItemRoute(
          buildRequest(`/api/v1/audits/${auditId}/items/${targetItem.id}`, {
            method: 'PATCH',
            jar: owner.jar,
            body: { result: ItemResult.PASS },
          }),
          { params: Promise.resolve({ id: auditId, itemId: targetItem.id }) },
        );
        expect(seedPassRes.status).toBe(200);

        const reviewRes = await transitionAuditRoute(
          buildRequest(`/api/v1/audits/${auditId}/transition`, {
            method: 'POST',
            jar: owner.jar,
            body: { status: AuditStatus.IN_REVIEW },
          }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(reviewRes.status).toBe(200);

        return { auditId, itemId: targetItem.id };
      }

      const lockerClient = await openRawPgClient();
      const monitorClient = await openRawPgClient();

      try {
        // Scenario A (AuditItem FOR UPDATE held on second pg connection):
        // Start item PATCH (PASS -> FAIL) while IN_REVIEW; start PUBLISH; release AuditItem lock.
        // Because items.updateResult locks Audit FOR SHARE before updating AuditItem, either:
        // - item PATCH returns 409 and item keeps its pre-publish PASS result, OR
        // - publish WAITS on Audit FOR UPDATE until item PATCH commits first (so no item edit
        //   ever lands after publish evaluates the gate and commits).
        const scenarioA = await preparePublishReadyInReviewAudit();

        await lockerClient.query('BEGIN');
        await lockerClient.query('SELECT "id" FROM "AuditItem" WHERE "id" = $1 FOR UPDATE', [
          scenarioA.itemId,
        ]);

        let completionSeq = 0;
        let patchCompletionSeq = 0;
        let publishCompletionSeq = 0;
        let publishSettledWhileItemLocked = false;

        const patchPromiseA = patchAuditItemRoute(
          buildRequest(`/api/v1/audits/${scenarioA.auditId}/items/${scenarioA.itemId}`, {
            method: 'PATCH',
            jar: owner.jar,
            body: { result: ItemResult.FAIL },
          }),
          { params: Promise.resolve({ id: scenarioA.auditId, itemId: scenarioA.itemId }) },
        ).then((res) => {
          patchCompletionSeq = ++completionSeq;
          return res;
        });

        await waitForLockWaiters(monitorClient, 1);

        const publishPromiseA = transitionAuditRoute(
          buildRequest(`/api/v1/audits/${scenarioA.auditId}/transition`, {
            method: 'POST',
            jar: owner.jar,
            body: { status: AuditStatus.PUBLISHED },
          }),
          { params: Promise.resolve({ id: scenarioA.auditId }) },
        ).then((res) => {
          publishCompletionSeq = ++completionSeq;
          publishSettledWhileItemLocked = true;
          return res;
        });

        // Wait until publish is also blocked in PostgreSQL behind itemPatch's Audit FOR SHARE lock
        await waitForLockWaiters(monitorClient, 2);
        expect(publishSettledWhileItemLocked).toBe(false);

        // Release the second connection's AuditItem row lock
        await lockerClient.query('ROLLBACK');

        const [patchResA, publishResA] = await Promise.all([patchPromiseA, publishPromiseA]);
        expect(publishResA.status).toBe(200);

        const afterItemsResA = await listAuditItemsRoute(
          buildRequest(`/api/v1/audits/${scenarioA.auditId}/items`, { jar: owner.jar }),
          { params: Promise.resolve({ id: scenarioA.auditId }) },
        );
        const persistedItemA = (
          (await afterItemsResA.json()) as { items: Array<{ id: string; result: string }> }
        ).items.find((i) => i.id === scenarioA.itemId)!;

        if (patchResA.status === 409) {
          expect(persistedItemA.result).toBe(ItemResult.PASS);
        } else {
          expect(patchResA.status).toBe(200);
          // Publish waited for itemPatch and evaluated the committed pre-publish state
          expect(patchCompletionSeq).toBeLessThan(publishCompletionSeq);
          expect(persistedItemA.result).toBe(ItemResult.FAIL);
        }

        // Scenario B (publish commits after updateAuditItemForOrg's pre-check passes):
        // Hold Audit FOR UPDATE on the second connection while IN_REVIEW; start item PATCH (which
        // passes the service's non-locking IN_REVIEW fast check and blocks on Audit FOR SHARE inside
        // items.updateResult); publish & commit on the second connection; verify item PATCH returns
        // 409 CONFLICT and the item keeps its pre-publish PASS result!
        const scenarioB = await preparePublishReadyInReviewAudit();

        await lockerClient.query('BEGIN');
        await lockerClient.query('SELECT "id" FROM "Audit" WHERE "id" = $1 FOR UPDATE', [
          scenarioB.auditId,
        ]);

        const patchPromiseB = patchAuditItemRoute(
          buildRequest(`/api/v1/audits/${scenarioB.auditId}/items/${scenarioB.itemId}`, {
            method: 'PATCH',
            jar: owner.jar,
            body: { result: ItemResult.FAIL },
          }),
          { params: Promise.resolve({ id: scenarioB.auditId, itemId: scenarioB.itemId }) },
        );

        await waitForLockWaiters(monitorClient, 1);

        await lockerClient.query(
          'UPDATE "Audit" SET "status" = \'PUBLISHED\', "publishedAt" = NOW() WHERE "id" = $1',
          [scenarioB.auditId],
        );
        await lockerClient.query('COMMIT');

        const patchResB = await patchPromiseB;
        expect(patchResB.status).toBe(409);

        const afterItemsResB = await listAuditItemsRoute(
          buildRequest(`/api/v1/audits/${scenarioB.auditId}/items`, { jar: owner.jar }),
          { params: Promise.resolve({ id: scenarioB.auditId }) },
        );
        const persistedItemB = (
          (await afterItemsResB.json()) as { items: Array<{ id: string; result: string }> }
        ).items.find((i) => i.id === scenarioB.itemId)!;
        expect(persistedItemB.result).toBe(ItemResult.PASS);
      } finally {
        await lockerClient.query('ROLLBACK').catch(() => undefined);
        await lockerClient.end();
        await monitorClient.end();
      }
    });
  },
);
