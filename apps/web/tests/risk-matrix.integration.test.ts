import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { AuditObjective, AuditParty, FindingStatus, TargetType } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import {
  GET as listAuditFindingsRoute,
  POST as createAuditFindingRoute,
} from '../src/app/api/v1/audits/[id]/findings/route';
import { GET as getAuditRiskMatrixRoute } from '../src/app/api/v1/audits/[id]/risk-matrix/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { PATCH as patchFindingRoute } from '../src/app/api/v1/findings/[id]/route';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.230',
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
  'Task 5.3 Risk matrix endpoint & cell drill-down filter integration tests (FR-42, NFR-1, NFR-2 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 75;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 75 : nextIpOctet + 1;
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
      const email = `owner-nomfa-t53-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T53 ${tag} ${suffix}`,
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
      const email = `${role.toLowerCase()}-t53-${tag}-${suffix}@example.test`;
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
            title: `Risk Matrix Audit ${randomUUID().slice(0, 6)}`,
          },
        }),
      );
      expect(createRes.status).toBe(201);
      return ((await createRes.json()) as { audit: { id: string } }).audit;
    }

    it('enforces 401/403/404 RBAC & cross-org isolation on GET /audits/:id/risk-matrix, counts only open findings, filters responder counts to shared public findings, and supports ?likelihood=&impact=&openOnly=true drill-down', async () => {
      const ownerA = await createOwnerWithMfa('matrix-a');
      const ownerANoMfa = await createOwnerWithoutMfa('matrix-nomfa');
      const auditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'matrix-a');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'matrix-a');
      const auditA = await createAuthorizedWebsiteAudit(ownerA);
      const auditA2 = await createAuthorizedWebsiteAudit(ownerA);

      const ownerB = await createOwnerWithMfa('matrix-b');
      const auditorB = await inviteAndJoinMember(ownerB.jar, 'AUDITOR', 'matrix-b');
      const viewerB = await inviteAndJoinMember(ownerB.jar, 'VIEWER', 'matrix-b');

      // 1. Unauthenticated -> 401; Owner without MFA -> 403 MFA_REQUIRED; VIEWER & unassigned AUDITOR -> 403
      expect(
        (
          await getAuditRiskMatrixRoute(buildRequest(`/api/v1/audits/${auditA.id}/risk-matrix`), {
            params: Promise.resolve({ id: auditA.id }),
          })
        ).status,
      ).toBe(401);

      const noMfaRes = await getAuditRiskMatrixRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/risk-matrix`, { jar: ownerANoMfa.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(noMfaRes.status).toBe(403);
      expect(((await noMfaRes.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      expect(
        (
          await getAuditRiskMatrixRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/risk-matrix`, { jar: viewerA.jar }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(403);

      expect(
        (
          await getAuditRiskMatrixRoute(
            buildRequest(`/api/v1/audits/${auditA.id}/risk-matrix`, { jar: auditorA.jar }),
            { params: Promise.resolve({ id: auditA.id }) },
          )
        ).status,
      ).toBe(403);

      // Cross-org: all roles in Org B receive 404 NOT_FOUND (never 403)
      for (const foreignJar of [ownerB.jar, auditorB.jar, viewerB.jar]) {
        const crossRes = await getAuditRiskMatrixRoute(
          buildRequest(`/api/v1/audits/${auditA.id}/risk-matrix`, { jar: foreignJar }),
          { params: Promise.resolve({ id: auditA.id }) },
        );
        expect(crossRes.status).toBe(404);
      }

      // Assign auditorA
      await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [auditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );

      // 2. Seed findings across cells and statuses:
      // F-001: (5,5) OPEN, sharedWithAuditee: true, internalOnly: false -> counted for everyone
      // F-002: (4,4) IN_REMEDIATION, sharedWithAuditee: false -> counted for internal team, hidden from responder
      // F-003: (4,4) FIXED -> excluded from open matrix counts!
      // F-004: (5,5) OPEN, sharedWithAuditee: true, internalOnly: true -> counted for internal team, hidden from responder
      const f1Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Critical vertical access bypass',
            description: 'Non-admin user can mutate roles.',
            areaKey: 'AC',
            likelihood: 5,
            impact: 5,
            sharedWithAuditee: true,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f1Res.status).toBe(201);

      const f2Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: auditorA.jar,
          body: {
            title: 'Dangling subdomain takeover on docs.example.test',
            description: 'CNAME points to unclaimed cloud bucket.',
            areaKey: 'IG',
            likelihood: 4,
            impact: 4,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f2Res.status).toBe(201);
      const f2 = ((await f2Res.json()) as { finding: { id: string; code: string } }).finding;

      await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f2.id}`, {
          method: 'PATCH',
          jar: auditorA.jar,
          body: { status: FindingStatus.IN_REMEDIATION },
        }),
        { params: Promise.resolve({ id: f2.id }) },
      );

      const f3Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: auditorA.jar,
          body: {
            title: 'Remediated CORS misconfiguration',
            description: 'Already fixed by engineering.',
            areaKey: 'SC',
            likelihood: 4,
            impact: 4,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f3Res.status).toBe(201);
      const f3 = ((await f3Res.json()) as { finding: { id: string; code: string } }).finding;

      await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f3.id}`, {
          method: 'PATCH',
          jar: auditorA.jar,
          body: { status: FindingStatus.FIXED },
        }),
        { params: Promise.resolve({ id: f3.id }) },
      );

      const f4Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Internal red-team note on admin endpoint',
            description: 'Internal-only finding.',
            areaKey: 'AC',
            likelihood: 5,
            impact: 5,
            sharedWithAuditee: true,
            internalOnly: true,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f4Res.status).toBe(201);

      // 3. Assigned AUDITOR fetches GET /audits/:id/risk-matrix -> sees 3 open of 4 total: (5,5)=2, (4,4)=1
      const matrixRes = await getAuditRiskMatrixRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/risk-matrix`, { jar: auditorA.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(matrixRes.status).toBe(200);
      const matrixJson = (await matrixRes.json()) as {
        auditId: string;
        matrix: number[][];
        totalOpenFindings: number;
        totalAllFindings: number;
        openByLevel: Record<string, number>;
      };
      expect(matrixJson.auditId).toBe(auditA.id);
      expect(matrixJson.totalOpenFindings).toBe(3);
      expect(matrixJson.totalAllFindings).toBe(4);
      expect(matrixJson.matrix[4]![4]).toBe(2); // cell (5,5)
      expect(matrixJson.matrix[3]![3]).toBe(1); // cell (4,4) excludes FIXED F-003
      expect(matrixJson.openByLevel).toEqual({
        CRITICAL: 2,
        HIGH: 1,
        MEDIUM: 0,
        LOW: 0,
      });

      // Cell drill-down query on GET /audits/:id/findings?likelihood=4&impact=4&openOnly=true returns ONLY F-002 (excludes FIXED F-003)
      const cell44OpenRes = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings?likelihood=4&impact=4&openOnly=true`, {
          jar: auditorA.jar,
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(cell44OpenRes.status).toBe(200);
      expect(
        ((await cell44OpenRes.json()) as { findings: Array<{ code: string }> }).findings.map(
          (f) => f.code,
        ),
      ).toEqual([f2.code]);

      // 4. AUDITEE_RESPONDER invited to auditA sees ONLY shared non-internal open counts ((5,5)=1, totalOpen=1, totalAll=1) and 404 on auditA2
      const responder = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'responder-matrix');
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

      const responderMatrixA = await getAuditRiskMatrixRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/risk-matrix`, { jar: responder.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(responderMatrixA.status).toBe(200);
      const responderMatrixJson = (await responderMatrixA.json()) as {
        matrix: number[][];
        totalOpenFindings: number;
        totalAllFindings: number;
      };
      expect(responderMatrixJson.totalOpenFindings).toBe(1);
      expect(responderMatrixJson.totalAllFindings).toBe(1);
      expect(responderMatrixJson.matrix[4]![4]).toBe(1);
      expect(responderMatrixJson.matrix[3]![3]).toBe(0);

      const responderMatrixA2 = await getAuditRiskMatrixRoute(
        buildRequest(`/api/v1/audits/${auditA2.id}/risk-matrix`, { jar: responder.jar }),
        { params: Promise.resolve({ id: auditA2.id }) },
      );
      expect(responderMatrixA2.status).toBe(404);
    });
  },
);
