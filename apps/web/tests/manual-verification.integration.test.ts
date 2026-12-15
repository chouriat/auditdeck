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
  FindingStatus,
  ItemResult,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { GET as listAuditCommentsRoute } from '../src/app/api/v1/audits/[id]/comments/route';
import { POST as createAuditFindingRoute } from '../src/app/api/v1/audits/[id]/findings/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { GET as getAuditDetailRoute } from '../src/app/api/v1/audits/[id]/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import {
  GET as getFindingRoute,
  PATCH as patchFindingRoute,
} from '../src/app/api/v1/findings/[id]/route';
import { POST as verifyFindingRoute } from '../src/app/api/v1/findings/[id]/verify/route';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.225',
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
  'Task 5.2 Manual verification integration tests (FR-43, NFR-1, NFR-2 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 60;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 60 : nextIpOctet + 1;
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
      const email = `owner-nomfa-t52-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T52 ${tag} ${suffix}`,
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
      const email = `${role.toLowerCase()}-t52-${tag}-${suffix}@example.test`;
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

    async function createAuthorizedWebsiteAudit(owner: {
      readonly jar: TestCookieJar;
      readonly selfAuditeeId: string;
    }) {
      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: owner.selfAuditeeId,
            name: `Portal ${randomUUID().slice(0, 6)}`,
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://portal.example.test'] },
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
              independenceNote: 'Independent internal security assurance team.',
            },
            objectiveDetails: {},
            templateVersionIds: [versionId],
            scope: {
              inScope: ['https://portal.example.test/*'],
              outOfScope: ['https://status.example.test/*'],
            },
            authorization: {
              name: 'Claire Moreau',
              role: 'CISO',
              date: '2026-12-14',
            },
            title: `Manual Verification Audit ${randomUUID().slice(0, 6)}`,
          },
        }),
      );
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as { audit: { id: string; status: string } };
      return created.audit;
    }

    it('enforces 401/403/404 across roles & orgs, requires a verification note for assigned AUDITOR (403 without note), and allows LEAD_AUDITOR/OWNER without note (PLAN 5.2)', async () => {
      const ownerA = await createOwnerWithMfa('verify-a');
      const ownerANoMfa = await createOwnerWithoutMfa('verify-nomfa');
      const leadA = await inviteAndJoinMember(ownerA.jar, 'LEAD_AUDITOR', 'verify-a');
      const auditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'verify-a');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'verify-a');
      const auditA = await createAuthorizedWebsiteAudit(ownerA);

      const ownerB = await createOwnerWithMfa('verify-b');
      const auditorB = await inviteAndJoinMember(ownerB.jar, 'AUDITOR', 'verify-b');
      const viewerB = await inviteAndJoinMember(ownerB.jar, 'VIEWER', 'verify-b');

      // Create F-001 (shared CRITICAL) and F-002 (internal HIGH)
      const f1Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Vertical privilege escalation on /admin/roles',
            description: 'Non-admin session can assign administrative roles.',
            areaKey: 'AC',
            likelihood: 5,
            impact: 5,
            sharedWithAuditee: true,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f1Res.status).toBe(201);
      const f1 = ((await f1Res.json()) as { finding: { id: string } }).finding;

      const f2Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Session token not rotated after privilege elevation',
            description: 'Session token stays unchanged on step-up elevation.',
            areaKey: 'SM',
            likelihood: 4,
            impact: 4,
            internalOnly: true,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f2Res.status).toBe(201);
      const f2 = ((await f2Res.json()) as { finding: { id: string } }).finding;

      // 1. Unauthenticated -> 401
      const unauthVerify = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}/verify`, {
          method: 'POST',
          body: {},
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(unauthVerify.status).toBe(401);

      // 2. Owner without MFA -> 403 MFA_REQUIRED
      const noMfaVerify = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}/verify`, {
          method: 'POST',
          jar: ownerANoMfa.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(noMfaVerify.status).toBe(403);
      expect(((await noMfaVerify.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. VIEWER and unassigned AUDITOR (even with a note!) -> 403 FORBIDDEN
      const viewerVerify = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}/verify`, {
          method: 'POST',
          jar: viewerA.jar,
          body: { note: 'Viewer cannot verify' },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(viewerVerify.status).toBe(403);

      const unassignedAuditorVerify = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}/verify`, {
          method: 'POST',
          jar: auditorA.jar,
          body: { note: 'Unassigned auditor cannot verify even with note' },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(unassignedAuditorVerify.status).toBe(403);

      // 4. Cross-org isolation: OWNER, AUDITOR, and VIEWER in Org B all receive 404 (never 403)
      for (const foreignJar of [ownerB.jar, auditorB.jar, viewerB.jar]) {
        const crossVerify = await verifyFindingRoute(
          buildRequest(`/api/v1/findings/${f1.id}/verify`, {
            method: 'POST',
            jar: foreignJar,
            body: { note: 'Cross-org attempt' },
          }),
          { params: Promise.resolve({ id: f1.id }) },
        );
        expect(crossVerify.status).toBe(404);
      }

      // 5. AUDITEE_RESPONDER gets 403 on shared F-001 and 404 on internal F-002
      const responder = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'responder-verify');
      const setupPg = await openRawPgClient();
      try {
        await setupPg.query(
          `UPDATE "Membership" SET "role" = 'AUDITEE_RESPONDER' WHERE "orgId" = $1 AND "userId" = $2`,
          [ownerA.orgId, responder.userId],
        );
        await setupPg.query(`INSERT INTO "AuditResponder" ("auditId", "userId") VALUES ($1, $2)`, [
          auditA.id,
          responder.userId,
        ]);
      } finally {
        await setupPg.end();
      }

      const responderVerifyShared = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}/verify`, {
          method: 'POST',
          jar: responder.jar,
          body: { note: 'Responder cannot verify' },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(responderVerifyShared.status).toBe(403);

      const responderVerifyInternal = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f2.id}/verify`, {
          method: 'POST',
          jar: responder.jar,
          body: { note: 'Responder gets 404 on internal finding' },
        }),
        { params: Promise.resolve({ id: f2.id }) },
      );
      expect(responderVerifyInternal.status).toBe(404);

      // 6. Assign auditorA -> without note (empty or whitespace) returns 403; with note returns 200 and records verifiedById + internal comment
      await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [auditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );

      for (const missingNoteBody of [{}, { note: '   ' }]) {
        const noNoteRes = await verifyFindingRoute(
          buildRequest(`/api/v1/findings/${f1.id}/verify`, {
            method: 'POST',
            jar: auditorA.jar,
            body: missingNoteBody,
          }),
          { params: Promise.resolve({ id: f1.id }) },
        );
        expect(noNoteRes.status).toBe(403);
      }

      const auditorVerifyOk = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}/verify`, {
          method: 'POST',
          jar: auditorA.jar,
          body: {
            note: 'Reproduced role escalation on /admin/roles using standard user session.',
          },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(auditorVerifyOk.status).toBe(200);
      const verifiedF1Payload = (await auditorVerifyOk.json()) as {
        finding: {
          id: string;
          manuallyVerified: boolean;
          verifiedBy: { id: string; name: string } | null;
          commentCount: number;
        };
        comment: {
          id: string;
          findingId: string | null;
          author: { id: string };
          body: string;
        } | null;
      };
      expect(verifiedF1Payload.finding.manuallyVerified).toBe(true);
      expect(verifiedF1Payload.finding.verifiedBy).toEqual({
        id: auditorA.userId,
        name: auditorA.userName,
      });
      expect(verifiedF1Payload.finding.commentCount).toBe(1);
      expect(verifiedF1Payload.comment).toMatchObject({
        findingId: f1.id,
        author: { id: auditorA.userId },
        body: '[Manual verification] Reproduced role escalation on /admin/roles using standard user session.',
      });

      // Confirm comment is listed for internal team on GET /audits/:id/comments?findingId=f1.id, while responder still sees verifiedBy: null & commentCount: 0
      const commentsRes = await listAuditCommentsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/comments?findingId=${f1.id}`, {
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(commentsRes.status).toBe(200);
      expect(
        ((await commentsRes.json()) as { comments: Array<{ body: string }> }).comments.map(
          (c) => c.body,
        ),
      ).toEqual([
        '[Manual verification] Reproduced role escalation on /admin/roles using standard user session.',
      ]);

      const responderGetF1 = await getFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, { jar: responder.jar }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(responderGetF1.status).toBe(200);
      expect(
        (
          (await responderGetF1.json()) as {
            finding: { verifiedBy: unknown; commentCount: number };
          }
        ).finding,
      ).toEqual(expect.objectContaining({ verifiedBy: null, commentCount: 0 }));

      // 7. LEAD_AUDITOR can verify F-002 WITHOUT a note -> 200, comment: null, verifiedBy = leadA
      const leadVerifyOk = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f2.id}/verify`, {
          method: 'POST',
          jar: leadA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: f2.id }) },
      );
      expect(leadVerifyOk.status).toBe(200);
      const verifiedF2Payload = (await leadVerifyOk.json()) as {
        finding: {
          manuallyVerified: boolean;
          verifiedBy: { id: string; name: string } | null;
          commentCount: number;
        };
        comment: unknown;
      };
      expect(verifiedF2Payload.finding.manuallyVerified).toBe(true);
      expect(verifiedF2Payload.finding.verifiedBy).toEqual({
        id: leadA.userId,
        name: leadA.userName,
      });
      expect(verifiedF2Payload.finding.commentCount).toBe(0);
      expect(verifiedF2Payload.comment).toBeNull();
    });

    it('unblocks publish once verified, preserves verification on status transitions, invalidates verification on risk/claim changes, and serializes against publish row locks', async () => {
      const owner = await createOwnerWithMfa('gate-lock');
      const audit = await createAuthorizedWebsiteAudit(owner);

      // Mark all checklist items PASS and move DRAFT -> IN_PROGRESS -> IN_REVIEW
      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${audit.id}/items`, { jar: owner.jar }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      const items = ((await itemsRes.json()) as { items: Array<{ id: string }> }).items;
      for (const item of items) {
        const r = await patchAuditItemRoute(
          buildRequest(`/api/v1/audits/${audit.id}/items/${item.id}`, {
            method: 'PATCH',
            jar: owner.jar,
            body: { result: ItemResult.PASS },
          }),
          { params: Promise.resolve({ id: audit.id, itemId: item.id }) },
        );
        expect(r.status).toBe(200);
      }

      const f1Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${audit.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'High-risk CORS wildcard with credentials reflection',
            description: 'Access-Control-Allow-Origin reflects arbitrary Origins with credentials.',
            areaKey: 'SC',
            likelihood: 4,
            impact: 4,
            remediation: 'Strict Origin allowlist.',
          },
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(f1Res.status).toBe(201);
      const f1 = ((await f1Res.json()) as { finding: { id: string } }).finding;

      for (const nextStatus of [AuditStatus.IN_PROGRESS, AuditStatus.IN_REVIEW]) {
        const tr = await transitionAuditRoute(
          buildRequest(`/api/v1/audits/${audit.id}/transition`, {
            method: 'POST',
            jar: owner.jar,
            body: { status: nextStatus },
          }),
          { params: Promise.resolve({ id: audit.id }) },
        );
        expect(tr.status).toBe(200);
      }

      // Publish is blocked (422) while F-001 is unverified
      const blockedBeforeVerify = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${audit.id}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.PUBLISHED },
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(blockedBeforeVerify.status).toBe(422);

      // Owner verifies F-001 -> readiness.canPublish becomes true
      const verifyRes = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}/verify`, {
          method: 'POST',
          jar: owner.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(verifyRes.status).toBe(200);

      // Workflow status transition (OPEN -> IN_REMEDIATION) preserves manuallyVerified: true
      const statusOnlyPatch = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { status: FindingStatus.IN_REMEDIATION },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(statusOnlyPatch.status).toBe(200);
      expect(
        (
          (await statusOnlyPatch.json()) as {
            finding: { manuallyVerified: boolean; verifiedBy: { id: string } | null };
          }
        ).finding,
      ).toMatchObject({
        manuallyVerified: true,
        verifiedBy: { id: owner.userId },
      });

      const readyDetail = await getAuditDetailRoute(
        buildRequest(`/api/v1/audits/${audit.id}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(
        ((await readyDetail.json()) as { readiness: { canPublish: boolean } }).readiness.canPublish,
      ).toBe(true);

      // Escalating risk score (4×4 -> 5×5 CRITICAL) invalidates stale verification and re-blocks publish (422)
      const escalatePatch = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { likelihood: 5, impact: 5 },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(escalatePatch.status).toBe(200);
      expect(
        (
          (await escalatePatch.json()) as {
            finding: { manuallyVerified: boolean; verifiedBy: unknown };
          }
        ).finding,
      ).toMatchObject({
        manuallyVerified: false,
        verifiedBy: null,
      });

      const blockedAfterEscalation = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${audit.id}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.PUBLISHED },
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(blockedAfterEscalation.status).toBe(422);

      // 2-connection pg row-lock test: hold FOR UPDATE on Audit while POST /findings/:id/verify attempts to verify F-001
      const lockClient = await openRawPgClient();
      const monitorClient = await openRawPgClient();
      try {
        await lockClient.query('BEGIN');
        await lockClient.query(
          'SELECT "id" FROM "Audit" WHERE "orgId" = $1 AND "id" = $2 FOR UPDATE',
          [owner.orgId, audit.id],
        );

        const inflightVerify = verifyFindingRoute(
          buildRequest(`/api/v1/findings/${f1.id}/verify`, {
            method: 'POST',
            jar: owner.jar,
            body: { note: 'Concurrent verify during publish commit' },
          }),
          { params: Promise.resolve({ id: f1.id }) },
        );

        await waitForLockWaiters(monitorClient, 1);

        await lockClient.query(
          `UPDATE "Audit" SET "status" = 'PUBLISHED', "publishedAt" = NOW() WHERE "orgId" = $1 AND "id" = $2`,
          [owner.orgId, audit.id],
        );
        await lockClient.query('COMMIT');

        const verifyAfterCommit = await inflightVerify;
        expect(verifyAfterCommit.status).toBe(409);
      } finally {
        await lockClient.query('ROLLBACK').catch(() => undefined);
        await lockClient.end();
        await monitorClient.end();
      }

      // Activity feed includes finding.verified without ipHash
      const actRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${audit.id}/activity`, { jar: owner.jar }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(actRes.status).toBe(200);
      const entries = (
        (await actRes.json()) as {
          entries: Array<Record<string, unknown> & { action: string }>;
        }
      ).entries;
      expect(entries.some((e) => e.action === ActivityAction.FINDING_VERIFIED)).toBe(true);
      for (const entry of entries) {
        expect('ipHash' in entry).toBe(false);
      }
    });
  },
);
