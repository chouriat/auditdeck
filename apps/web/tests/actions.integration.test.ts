import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { AuditObjective, AuditParty, FindingStatus, TargetType } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import {
  DELETE as deleteActionRoute,
  PATCH as patchActionRoute,
} from '../src/app/api/v1/actions/[id]/route';
import { POST as generateAuditActionsRoute } from '../src/app/api/v1/audits/[id]/actions/generate/route';
import {
  GET as listAuditActionsRoute,
  POST as createAuditActionRoute,
} from '../src/app/api/v1/audits/[id]/actions/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { POST as createAuditFindingRoute } from '../src/app/api/v1/audits/[id]/findings/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { PATCH as patchFindingRoute } from '../src/app/api/v1/findings/[id]/route';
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
const MS_PER_DAY = 86_400_000;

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
    'X-Forwarded-For': options?.ip ?? '198.51.100.240',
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

describe.skipIf(!canRun)(
  'Task 6.1 Actions CRUD & Next Steps generation integration tests (FR-44, FR-50, FR-51, NFR-1, NFR-2 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 40;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 235 ? 40 : nextIpOctet + 1;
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

    async function createOwnerWithoutMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-nomfa-t61-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T61 ${tag} ${suffix}`,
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
      const email = `${role.toLowerCase()}-t61-${tag}-${suffix}@example.test`;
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
              outOfScope: [],
            },
            authorization: {
              name: 'Claire Moreau',
              role: 'CISO',
              date: '2026-12-15',
            },
            title: `Actions Audit ${randomUUID().slice(0, 6)}`,
          },
        }),
      );
      expect(createRes.status).toBe(201);
      return ((await createRes.json()) as { audit: { id: string } }).audit;
    }

    it('enforces 401, 403 MFA_REQUIRED, 403 RBAC, 422 Zod validation, and 404 cross-org isolation across all action endpoints (NFR-1, NFR-2)', async () => {
      const ownerA = await createOwnerWithMfa('rbac-a');
      const ownerANoMfa = await createOwnerWithoutMfa('rbac-nomfa');
      const auditorAssigned = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'assigned');
      const auditorUnassigned = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'unassigned');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'viewer-a');
      const responderAsViewer = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'responder-a');

      const auditA = await createAuthorizedWebsiteAudit(ownerA);
      const auditAUninvited = await createAuthorizedWebsiteAudit(ownerA);

      // Assign auditorAssigned to auditA
      const assignRes = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [auditorAssigned.userId] },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(assignRes.status).toBe(200);

      // Promote responderAsViewer to AUDITEE_RESPONDER invited ONLY to auditA
      const pgClient = await openRawPgClient();
      try {
        await pgClient.query(
          `UPDATE "Membership" SET "role" = 'AUDITEE_RESPONDER' WHERE "orgId" = $1 AND "userId" = $2`,
          [ownerA.orgId, responderAsViewer.userId],
        );
        await pgClient.query(`INSERT INTO "AuditResponder" ("auditId", "userId") VALUES ($1, $2)`, [
          auditA.id,
          responderAsViewer.userId,
        ]);
      } finally {
        await pgClient.end();
      }

      // Create one action on auditA as Owner A
      const seedActionRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Seed remediation action',
            dueDate: '2027-01-20',
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(seedActionRes.status).toBe(201);
      const seedAction = ((await seedActionRes.json()) as { action: { id: string } }).action;

      const ownerB = await createOwnerWithMfa('rbac-b');
      const auditorB = await inviteAndJoinMember(ownerB.jar, 'AUDITOR', 'aud-b');
      const viewerB = await inviteAndJoinMember(ownerB.jar, 'VIEWER', 'view-b');

      // 1. Unauthenticated -> 401 across all 5 endpoints
      expect(
        (
          await listAuditActionsRoute(buildRequest(`/api/v1/audits/${auditA.id}/actions`), {
            params: Promise.resolve({ id: auditA.id }),
          })
        ).status,
      ).toBe(401);
      expect(
        (
          await createAuditActionRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions`, {
              method: 'POST',
              body: { title: 'Unauth', dueDate: '2027-01-20' },
            }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await generateAuditActionsRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions/generate`, { method: 'POST' }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${seedAction.id}`, {
              method: 'PATCH',
              body: { status: 'DONE' },
            }),
            { params: Promise.resolve({ id: seedAction.id }) },
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await deleteActionRoute(
            buildRequest(`/api/v1/actions/${seedAction.id}`, { method: 'DELETE' }),
            { params: Promise.resolve({ id: seedAction.id }) },
          )
        ).status,
      ).toBe(401);

      // 2. Owner without MFA -> 403 MFA_REQUIRED
      const noMfaRes = await listAuditActionsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/actions`, { jar: ownerANoMfa.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(noMfaRes.status).toBe(403);
      expect(((await noMfaRes.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. Cross-org access -> 404 NOT_FOUND across all roles (never 403)
      for (const crossOrgJar of [ownerB.jar, auditorB.jar, viewerB.jar]) {
        expect(
          (
            await listAuditActionsRoute(
              buildRequest(`/api/v1/audits/${auditA.id}/actions`, { jar: crossOrgJar }),
              { params: Promise.resolve({ id: auditA.id }) },
            )
          ).status,
        ).toBe(404);
        expect(
          (
            await createAuditActionRoute(
              buildRequest(`/api/v1/audits/${auditA.id}/actions`, {
                method: 'POST',
                jar: crossOrgJar,
                body: { title: 'Cross-org', dueDate: '2027-01-20' },
              }),
              { params: Promise.resolve({ id: auditA.id }) },
            )
          ).status,
        ).toBe(404);
        expect(
          (
            await generateAuditActionsRoute(
              buildRequest(`/api/v1/audits/${auditA.id}/actions/generate`, {
                method: 'POST',
                jar: crossOrgJar,
              }),
              { params: Promise.resolve({ id: auditA.id }) },
            )
          ).status,
        ).toBe(404);
        expect(
          (
            await patchActionRoute(
              buildRequest(`/api/v1/actions/${seedAction.id}`, {
                method: 'PATCH',
                jar: crossOrgJar,
                body: { status: 'DONE' },
              }),
              { params: Promise.resolve({ id: seedAction.id }) },
            )
          ).status,
        ).toBe(404);
        expect(
          (
            await deleteActionRoute(
              buildRequest(`/api/v1/actions/${seedAction.id}`, {
                method: 'DELETE',
                jar: crossOrgJar,
              }),
              { params: Promise.resolve({ id: seedAction.id }) },
            )
          ).status,
        ).toBe(404);
      }

      // 4. Same-org RBAC boundaries:
      // Unassigned AUDITOR and VIEWER -> 403 on same-org actions
      for (const deniedJar of [auditorUnassigned.jar, viewerA.jar]) {
        expect(
          (
            await listAuditActionsRoute(
              buildRequest(`/api/v1/audits/${auditA.id}/actions`, { jar: deniedJar }),
              { params: Promise.resolve({ id: auditA.id }) },
            )
          ).status,
        ).toBe(403);
        expect(
          (
            await patchActionRoute(
              buildRequest(`/api/v1/actions/${seedAction.id}`, {
                method: 'PATCH',
                jar: deniedJar,
                body: { status: 'IN_PROGRESS' },
              }),
              { params: Promise.resolve({ id: seedAction.id }) },
            )
          ).status,
        ).toBe(403);
      }

      // Invited AUDITEE_RESPONDER -> 403 on invited auditA, 404 on uninvited auditAUninvited
      expect(
        (
          await listAuditActionsRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions`, { jar: responderAsViewer.jar }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await listAuditActionsRoute(
            buildRequest(`/api/v1/audits/${auditAUninvited.id}/actions`, {
              jar: responderAsViewer.jar,
            }),
            { params: Promise.resolve({ id: auditAUninvited.id }) },
          )
        ).status,
      ).toBe(404);

      // Assigned AUDITOR -> 200 on GET and status-only PATCH, 403 on create / generate / delete / management PATCH
      expect(
        (
          await listAuditActionsRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions`, { jar: auditorAssigned.jar }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${seedAction.id}`, {
              method: 'PATCH',
              jar: auditorAssigned.jar,
              body: { status: 'IN_PROGRESS' },
            }),
            { params: Promise.resolve({ id: seedAction.id }) },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${seedAction.id}`, {
              method: 'PATCH',
              jar: auditorAssigned.jar,
              body: { title: 'Auditor cannot rename actions' },
            }),
            { params: Promise.resolve({ id: seedAction.id }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await createAuditActionRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions`, {
              method: 'POST',
              jar: auditorAssigned.jar,
              body: { title: 'Auditor create', dueDate: '2027-01-20' },
            }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await generateAuditActionsRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions/generate`, {
              method: 'POST',
              jar: auditorAssigned.jar,
            }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await deleteActionRoute(
            buildRequest(`/api/v1/actions/${seedAction.id}`, {
              method: 'DELETE',
              jar: auditorAssigned.jar,
            }),
            { params: Promise.resolve({ id: seedAction.id }) },
          )
        ).status,
      ).toBe(403);

      // 5. 422 Validation errors (missing dueDate without linkedFindingIds, conflicting owners, responder as ownerUserId, empty PATCH)
      expect(
        (
          await createAuditActionRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { title: 'Missing due date without findings' },
            }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(422);
      expect(
        (
          await createAuditActionRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions`, {
              method: 'POST',
              jar: ownerA.jar,
              body: {
                title: 'Conflicting owners',
                dueDate: '2027-01-20',
                ownerUserId: ownerA.userId,
                ownerExternal: { name: 'External Ops' },
              },
            }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(422);
      expect(
        (
          await createAuditActionRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/actions`, {
              method: 'POST',
              jar: ownerA.jar,
              body: {
                title: 'Responder cannot be internal ownerUserId',
                dueDate: '2027-01-20',
                ownerUserId: responderAsViewer.userId,
              },
            }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(422);
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${seedAction.id}`, {
              method: 'PATCH',
              jar: ownerA.jar,
              body: {},
            }),
            { params: Promise.resolve({ id: seedAction.id }) },
          )
        ).status,
      ).toBe(422);
    });

    it('generates expected draft actions from fixture findings (grouping shared remediations & skipping closed findings), persists inline member/external owner edits, and enforces CLOSED/ARCHIVED lifecycle guards (PLAN 6.1 Verify)', async () => {
      const owner = await createOwnerWithMfa('gen');
      const lead = await inviteAndJoinMember(owner.jar, 'LEAD_AUDITOR', 'gen');
      const viewer = await inviteAndJoinMember(owner.jar, 'VIEWER', 'gen');
      const audit = await createAuthorizedWebsiteAudit(owner);

      async function addFinding(input: {
        readonly title: string;
        readonly areaKey: string;
        readonly likelihood: number;
        readonly impact: number;
        readonly remediation?: string;
        readonly status?: FindingStatus;
      }) {
        const res = await createAuditFindingRoute(
          buildRequest(`/api/v1/audits/${audit.id}/findings`, {
            method: 'POST',
            jar: lead.jar,
            body: {
              title: input.title,
              description: `Description for ${input.title}`,
              areaKey: input.areaKey,
              likelihood: input.likelihood,
              impact: input.impact,
              ...(input.remediation !== undefined ? { remediation: input.remediation } : {}),
            },
          }),
          { params: Promise.resolve({ id: audit.id }) },
        );
        expect(res.status).toBe(201);
        const created = ((await res.json()) as { finding: { id: string; code: string } }).finding;

        if (input.status && input.status !== FindingStatus.OPEN) {
          const patchRes = await patchFindingRoute(
            buildRequest(`/api/v1/findings/${created.id}`, {
              method: 'PATCH',
              jar: lead.jar,
              body: { status: input.status },
            }),
            { params: Promise.resolve({ id: created.id }) },
          );
          expect(patchRes.status).toBe(200);
        }

        return created;
      }

      const sharedHstsRemediation =
        'Enforce Strict-Transport-Security with max-age=63072000; includeSubDomains; preload.';

      // Fixture findings:
      // F-001: CRITICAL (5×5, OPEN, unique remediation) -> 7d SLA
      // F-002: HIGH (4×4, OPEN, shared HSTS remediation) + F-003: LOW (2×2, IN_REMEDIATION, shared HSTS remediation) -> grouped HIGH (30d SLA)
      // F-004: MEDIUM (3×3, OPEN, no remediation) -> 90d SLA
      // F-005: CRITICAL (5×5, FIXED) -> skipped (non-open)
      const f1 = await addFinding({
        title: 'Admin privilege escalation via role parameter',
        areaKey: 'AC',
        likelihood: 5,
        impact: 5,
        remediation: 'Derive role strictly from server-side session membership.',
      });
      const f2 = await addFinding({
        title: 'Missing HSTS on primary portal',
        areaKey: 'SC',
        likelihood: 4,
        impact: 4,
        remediation: sharedHstsRemediation,
      });
      const f3 = await addFinding({
        title: 'Missing HSTS on status subdomain',
        areaKey: 'SC',
        likelihood: 2,
        impact: 2,
        remediation: `  ${sharedHstsRemediation}  `,
        status: FindingStatus.IN_REMEDIATION,
      });
      const f4 = await addFinding({
        title: 'Session cookie omits SameSite attribute',
        areaKey: 'SM',
        likelihood: 3,
        impact: 3,
      });
      const f5Fixed = await addFinding({
        title: 'Already-patched debug endpoint',
        areaKey: 'EH',
        likelihood: 5,
        impact: 5,
        remediation: 'Disable debug route in production.',
        status: FindingStatus.FIXED,
      });

      const beforeGenMs = Date.now();
      const genRes = await generateAuditActionsRoute(
        buildRequest(`/api/v1/audits/${audit.id}/actions/generate`, {
          method: 'POST',
          jar: lead.jar,
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      const afterGenMs = Date.now();
      expect(genRes.status).toBe(200);

      const genJson = (await genRes.json()) as {
        createdCount: number;
        skippedCoveredFindingCount: number;
        actions: Array<{
          id: string;
          title: string;
          description: string | null;
          dueDate: string;
          status: string;
          linkedFindingCodes: string[];
          linkedFindingIds: string[];
        }>;
      };

      expect(genJson.createdCount).toBe(3);
      expect(genJson.skippedCoveredFindingCount).toBe(0);
      expect(genJson.actions).toHaveLength(3);

      // Action 1: Critical F-001 (+7 days)
      expect(genJson.actions[0]?.title).toBe(
        `Remediate ${f1.code}: Admin privilege escalation via role parameter`,
      );
      expect(genJson.actions[0]?.linkedFindingCodes).toEqual([f1.code]);
      const due0 = Date.parse(genJson.actions[0]!.dueDate);
      expect(due0).toBeGreaterThanOrEqual(beforeGenMs + 7 * MS_PER_DAY - 1_000);
      expect(due0).toBeLessThanOrEqual(afterGenMs + 7 * MS_PER_DAY + 1_000);

      // Action 2: Grouped High F-002 + Low F-003 (+30 days)
      expect(genJson.actions[1]?.title).toBe(sharedHstsRemediation);
      expect(genJson.actions[1]?.description).toBe(sharedHstsRemediation);
      expect(genJson.actions[1]?.linkedFindingCodes).toEqual([f2.code, f3.code]);
      const due1 = Date.parse(genJson.actions[1]!.dueDate);
      expect(due1).toBeGreaterThanOrEqual(beforeGenMs + 30 * MS_PER_DAY - 1_000);
      expect(due1).toBeLessThanOrEqual(afterGenMs + 30 * MS_PER_DAY + 1_000);

      // Action 3: Medium F-004 (+90 days), and FIXED F-005 excluded
      expect(genJson.actions[2]?.linkedFindingCodes).toEqual([f4.code]);
      expect(genJson.actions.some((a) => a.linkedFindingIds.includes(f5Fixed.id))).toBe(false);
      const due2 = Date.parse(genJson.actions[2]!.dueDate);
      expect(due2).toBeGreaterThanOrEqual(beforeGenMs + 90 * MS_PER_DAY - 1_000);
      expect(due2).toBeLessThanOrEqual(afterGenMs + 90 * MS_PER_DAY + 1_000);

      // Calling generate a second time creates 0 duplicate actions
      const secondGenRes = await generateAuditActionsRoute(
        buildRequest(`/api/v1/audits/${audit.id}/actions/generate`, {
          method: 'POST',
          jar: lead.jar,
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(secondGenRes.status).toBe(200);
      const secondGenJson = (await secondGenRes.json()) as {
        createdCount: number;
        skippedCoveredFindingCount: number;
        actions: unknown[];
      };
      expect(secondGenJson.createdCount).toBe(0);
      expect(secondGenJson.skippedCoveredFindingCount).toBe(4);
      expect(secondGenJson.actions).toHaveLength(3);

      // Manual create omitting dueDate defaults from SLA of linked HIGH finding (+30d)
      const autoDueCreateRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${audit.id}/actions`, {
          method: 'POST',
          jar: lead.jar,
          body: {
            title: 'Verify HSTS preload submission in hstspreload.org',
            linkedFindingIds: [f2.id],
            ownerUserId: viewer.userId,
            resources: 'Edge SRE (0.5 day)',
          },
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(autoDueCreateRes.status).toBe(201);
      const customAction = (
        (await autoDueCreateRes.json()) as {
          action: {
            id: string;
            ownerUserId: string | null;
            ownerName: string | null;
            dueDate: string;
          };
        }
      ).action;
      expect(customAction.ownerUserId).toBe(viewer.userId);
      expect(customAction.ownerName).toBe(viewer.userName);
      expect(Date.parse(customAction.dueDate)).toBeGreaterThanOrEqual(
        beforeGenMs + 30 * MS_PER_DAY - 1_000,
      );

      // Inline edit Action 1: switch owner from unassigned -> member -> external, update title, resources, dueDate, status
      const action1Id = genJson.actions[0]!.id;
      const memberAssignPatch = await patchActionRoute(
        buildRequest(`/api/v1/actions/${action1Id}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: {
            ownerUserId: lead.userId,
            resources: 'Auth Team (2 days)',
          },
        }),
        { params: Promise.resolve({ id: action1Id }) },
      );
      expect(memberAssignPatch.status).toBe(200);
      expect(
        (
          (await memberAssignPatch.json()) as {
            action: { ownerName: string | null; ownerUserId: string | null };
          }
        ).action,
      ).toMatchObject({
        ownerUserId: lead.userId,
        ownerName: lead.userName,
      });

      const externalSwitchPatch = await patchActionRoute(
        buildRequest(`/api/v1/actions/${action1Id}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: {
            title: 'Enforce server-side role resolution on all admin routes',
            ownerExternal: {
              name: 'External Identity Team',
              email: 'iam@partner.example.test',
            },
            dueDate: '2026-12-21',
            status: 'IN_PROGRESS',
          },
        }),
        { params: Promise.resolve({ id: action1Id }) },
      );
      expect(externalSwitchPatch.status).toBe(200);

      // Verify persistence via GET /audits/:id/actions
      const listAfterEditRes = await listAuditActionsRoute(
        buildRequest(`/api/v1/audits/${audit.id}/actions`, { jar: lead.jar }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(listAfterEditRes.status).toBe(200);
      const listedActions = (
        (await listAfterEditRes.json()) as {
          actions: Array<{
            id: string;
            title: string;
            ownerUserId: string | null;
            ownerExternal: { name: string; email?: string } | null;
            ownerName: string | null;
            resources: string | null;
            status: string;
          }>;
        }
      ).actions;
      const persistedAction1 = listedActions.find((a) => a.id === action1Id)!;
      expect(persistedAction1).toMatchObject({
        title: 'Enforce server-side role resolution on all admin routes',
        ownerUserId: null,
        ownerExternal: {
          name: 'External Identity Team',
          email: 'iam@partner.example.test',
        },
        ownerName: 'External Identity Team',
        resources: 'Auth Team (2 days)',
        status: 'IN_PROGRESS',
      });

      // Delete customAction
      const delRes = await deleteActionRoute(
        buildRequest(`/api/v1/actions/${customAction.id}`, {
          method: 'DELETE',
          jar: lead.jar,
        }),
        { params: Promise.resolve({ id: customAction.id }) },
      );
      expect(delRes.status).toBe(200);

      // Verify all High/Critical findings (F-001, F-002, and FIXED F-005 per FR-43), then transition DRAFT -> IN_PROGRESS -> IN_REVIEW -> PUBLISHED -> CLOSED -> ARCHIVED
      for (const highOrCritId of [f1.id, f2.id, f5Fixed.id]) {
        expect(
          (
            await verifyFindingRoute(
              buildRequest(`/api/v1/findings/${highOrCritId}/verify`, {
                method: 'POST',
                jar: lead.jar,
                body: {},
              }),
              { params: Promise.resolve({ id: highOrCritId }) },
            )
          ).status,
        ).toBe(200);
      }

      for (const nextStatus of ['IN_PROGRESS', 'IN_REVIEW', 'PUBLISHED', 'CLOSED'] as const) {
        const trRes = await transitionAuditRoute(
          buildRequest(`/api/v1/audits/${audit.id}/transition`, {
            method: 'POST',
            jar: owner.jar,
            body: { status: nextStatus },
          }),
          { params: Promise.resolve({ id: audit.id }) },
        );
        expect(trRes.status).toBe(200);
      }

      // On CLOSED audit: status-only update succeeds (200), plan edits / create / generate / delete return 409 CONFLICT
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${action1Id}`, {
              method: 'PATCH',
              jar: lead.jar,
              body: { status: 'DONE' },
            }),
            { params: Promise.resolve({ id: action1Id }) },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${action1Id}`, {
              method: 'PATCH',
              jar: lead.jar,
              body: { title: 'Blocked on CLOSED' },
            }),
            { params: Promise.resolve({ id: action1Id }) },
          )
        ).status,
      ).toBe(409);
      expect(
        (
          await generateAuditActionsRoute(
            buildRequest(`/api/v1/audits/${audit.id}/actions/generate`, {
              method: 'POST',
              jar: lead.jar,
            }),
            { params: Promise.resolve({ id: audit.id }) },
          )
        ).status,
      ).toBe(409);

      // Move CLOSED -> ARCHIVED: even status-only updates are rejected with 409 CONFLICT
      expect(
        (
          await transitionAuditRoute(
            buildRequest(`/api/v1/audits/${audit.id}/transition`, {
              method: 'POST',
              jar: owner.jar,
              body: { status: 'ARCHIVED' },
            }),
            { params: Promise.resolve({ id: audit.id }) },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${action1Id}`, {
              method: 'PATCH',
              jar: lead.jar,
              body: { status: 'TODO' },
            }),
            { params: Promise.resolve({ id: action1Id }) },
          )
        ).status,
      ).toBe(409);

      // Verify activity feed records action.generated, action.created, action.updated, action.deleted without ipHash
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${audit.id}/activity`, { jar: owner.jar }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(activityRes.status).toBe(200);
      const activityBody = await activityRes.text();
      expect(activityBody).not.toContain('ipHash');
      const activityEntries = (JSON.parse(activityBody) as { entries: Array<{ action: string }> })
        .entries;
      const recordedActions = new Set(activityEntries.map((e) => e.action));
      expect(recordedActions.has('action.generated')).toBe(true);
      expect(recordedActions.has('action.created')).toBe(true);
      expect(recordedActions.has('action.updated')).toBe(true);
      expect(recordedActions.has('action.deleted')).toBe(true);
    });
  },
);
