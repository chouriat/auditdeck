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
  buildDraftFindingFromItem,
  FindingStatus,
  ItemResult,
  RiskLevel,
  TargetType,
  type AuditItemGuidance,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import {
  GET as listAuditFindingsRoute,
  POST as createAuditFindingRoute,
} from '../src/app/api/v1/audits/[id]/findings/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import {
  DELETE as deleteFindingRoute,
  GET as getFindingRoute,
  PATCH as patchFindingRoute,
} from '../src/app/api/v1/findings/[id]/route';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.220',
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
  'Task 5.1 Findings CRUD integration tests (FR-34, FR-40..FR-43, NFR-1, NFR-2 / PostgreSQL 16)',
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
      nextIpOctet = nextIpOctet >= 240 ? 40 : nextIpOctet + 1;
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
      const email = `owner-nomfa-t51-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T51 ${tag} ${suffix}`,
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
      const email = `${role.toLowerCase()}-t51-${tag}-${suffix}@example.test`;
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
            title: `Website Security Audit ${randomUUID().slice(0, 6)}`,
          },
        }),
      );
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as { audit: { id: string; status: string } };
      return created.audit;
    }

    it('enforces authentication (401), Owner MFA (403), RBAC (403), and cross-org 404 across all roles (NFR-1, NFR-2)', async () => {
      const ownerA = await createOwnerWithMfa('rbac-a');
      const ownerANoMfa = await createOwnerWithoutMfa('rbac-nomfa');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'rbac-a');
      const auditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'rbac-a');
      const auditA = await createAuthorizedWebsiteAudit(ownerA);

      const ownerB = await createOwnerWithMfa('rbac-b');
      const auditorB = await inviteAndJoinMember(ownerB.jar, 'AUDITOR', 'rbac-b');
      const viewerB = await inviteAndJoinMember(ownerB.jar, 'VIEWER', 'rbac-b');

      // 1. Unauthenticated -> 401
      const unauthList = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(unauthList.status).toBe(401);

      const unauthCreate = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          body: {
            title: 'Unauth finding',
            description: 'Blocked',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(unauthCreate.status).toBe(401);

      // 2. Owner without MFA -> 403 MFA_REQUIRED
      const noMfaRes = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, { jar: ownerANoMfa.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(noMfaRes.status).toBe(403);
      expect(((await noMfaRes.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. Unassigned AUDITOR cannot create findings -> 403 FORBIDDEN
      const unassignedCreate = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: auditorA.jar,
          body: {
            title: 'Unassigned finding',
            description: 'Should fail before assignment',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(unassignedCreate.status).toBe(403);

      // Assign auditorA -> now can create & update, but NOT delete
      const assignRes = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [auditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(assignRes.status).toBe(200);

      const createdRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: auditorA.jar,
          body: {
            title: 'Missing vertical access control check',
            description: 'Standard users can reach admin endpoints.',
            areaKey: 'AC',
            likelihood: 4,
            impact: 4,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(createdRes.status).toBe(201);
      const findingA = ((await createdRes.json()) as { finding: { id: string; code: string } })
        .finding;
      expect(findingA.code).toBe('F-001');

      // Assigned AUDITOR cannot DELETE -> 403
      const auditorDelete = await deleteFindingRoute(
        buildRequest(`/api/v1/findings/${findingA.id}`, {
          method: 'DELETE',
          jar: auditorA.jar,
        }),
        { params: Promise.resolve({ id: findingA.id }) },
      );
      expect(auditorDelete.status).toBe(403);

      // VIEWER has finding.view === false (sees published reports only) -> 403 on same-org GET/POST/PATCH/DELETE
      const viewerList = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, { jar: viewerA.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(viewerList.status).toBe(403);

      const viewerGet = await getFindingRoute(
        buildRequest(`/api/v1/findings/${findingA.id}`, { jar: viewerA.jar }),
        { params: Promise.resolve({ id: findingA.id }) },
      );
      expect(viewerGet.status).toBe(403);

      const viewerCreate = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: viewerA.jar,
          body: {
            title: 'Viewer create blocked',
            description: 'Blocked',
            areaKey: 'AC',
            likelihood: 2,
            impact: 2,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(viewerCreate.status).toBe(403);

      const viewerPatch = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${findingA.id}`, {
          method: 'PATCH',
          jar: viewerA.jar,
          body: { title: 'Viewer edit blocked' },
        }),
        { params: Promise.resolve({ id: findingA.id }) },
      );
      expect(viewerPatch.status).toBe(403);

      const viewerDelete = await deleteFindingRoute(
        buildRequest(`/api/v1/findings/${findingA.id}`, {
          method: 'DELETE',
          jar: viewerA.jar,
        }),
        { params: Promise.resolve({ id: findingA.id }) },
      );
      expect(viewerDelete.status).toBe(403);

      // 4. Cross-org isolation: OWNER, AUDITOR, and VIEWER in Org B all receive 404 (never 403)
      for (const foreignJar of [ownerB.jar, auditorB.jar, viewerB.jar]) {
        const crossList = await listAuditFindingsRoute(
          buildRequest(`/api/v1/audits/${auditA.id}/findings`, { jar: foreignJar }),
          { params: Promise.resolve({ id: auditA.id }) },
        );
        expect(crossList.status).toBe(404);

        const crossCreate = await createAuditFindingRoute(
          buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
            method: 'POST',
            jar: foreignJar,
            body: {
              title: 'Cross org create',
              description: 'Must 404',
              areaKey: 'AC',
              likelihood: 3,
              impact: 3,
            },
          }),
          { params: Promise.resolve({ id: auditA.id }) },
        );
        expect(crossCreate.status).toBe(404);

        const crossGet = await getFindingRoute(
          buildRequest(`/api/v1/findings/${findingA.id}`, { jar: foreignJar }),
          { params: Promise.resolve({ id: findingA.id }) },
        );
        expect(crossGet.status).toBe(404);

        const crossPatch = await patchFindingRoute(
          buildRequest(`/api/v1/findings/${findingA.id}`, {
            method: 'PATCH',
            jar: foreignJar,
            body: { title: 'Cross org patch' },
          }),
          { params: Promise.resolve({ id: findingA.id }) },
        );
        expect(crossPatch.status).toBe(404);

        const crossDelete = await deleteFindingRoute(
          buildRequest(`/api/v1/findings/${findingA.id}`, {
            method: 'DELETE',
            jar: foreignJar,
          }),
          { params: Promise.resolve({ id: findingA.id }) },
        );
        expect(crossDelete.status).toBe(404);
      }
    });

    it('pre-fills AC-03 as CRITICAL 5×5 with linked item, assigns sequential F-001/F-002 codes, validates CVSS 4.0 & areaKey, and supports filters (PLAN 5.1 Verify)', async () => {
      const owner = await createOwnerWithMfa('prefill');
      const auditA = await createAuthorizedWebsiteAudit(owner);
      const auditB = await createAuthorizedWebsiteAudit(owner);

      // Load checklist items on auditA and auditB
      const itemsResA = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/items`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(itemsResA.status).toBe(200);
      const itemsA = (
        (await itemsResA.json()) as {
          items: Array<{
            id: string;
            itemKey: string;
            areaKey: string;
            title: string;
            notes: string | null;
            guidance: AuditItemGuidance;
            findingCount: number;
          }>;
        }
      ).items;

      const itemsResB = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditB.id}/items`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditB.id }) },
      );
      const itemsB = ((await itemsResB.json()) as { items: Array<{ id: string }> }).items;

      const ac03 = itemsA.find((item) => item.itemKey === 'AC-03');
      expect(ac03).toBeDefined();
      expect(ac03!.guidance.defaultSeverity).toBe(RiskLevel.CRITICAL);

      // PLAN 5.1 Verify: creating from item AC-03 links the item and pre-fills CRITICAL 5×5
      const prefill = buildDraftFindingFromItem(ac03!);
      expect(prefill.areaKey).toBe('AC');
      expect(prefill.linkedItemIds).toEqual([ac03!.id]);
      expect(prefill.likelihood).toBe(5);
      expect(prefill.impact).toBe(5);
      expect(prefill.riskScore).toBe(25);
      expect(prefill.riskLevel).toBe(RiskLevel.CRITICAL);

      // Persist F-001 from AC-03 prefill with optional CVSS 4.0 vector (server computes cvssScore & cvssSeverity)
      const validCvss4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N';
      const createF1Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: prefill.title,
            description: prefill.description,
            areaKey: prefill.areaKey,
            linkedItemIds: [...prefill.linkedItemIds],
            likelihood: prefill.likelihood,
            impact: prefill.impact,
            remediation: prefill.remediation,
            references: [...prefill.references],
            cvssVector: validCvss4,
            affectedAsset: 'https://portal.example.test/admin/roles',
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(createF1Res.status).toBe(201);
      const f1 = (
        (await createF1Res.json()) as {
          finding: {
            id: string;
            code: string;
            likelihood: number;
            impact: number;
            riskScore: number;
            riskLevel: string;
            cvssVector: string | null;
            cvssScore: number | null;
            cvssSeverity: string | null;
            linkedItemIds: string[];
            linkedItems: Array<{ id: string; itemKey: string }>;
          };
        }
      ).finding;

      expect(f1.code).toBe('F-001');
      expect(f1.likelihood).toBe(5);
      expect(f1.impact).toBe(5);
      expect(f1.riskScore).toBe(25);
      expect(f1.riskLevel).toBe(RiskLevel.CRITICAL);
      expect(f1.cvssVector).toBe(validCvss4);
      expect(f1.cvssScore).toBe(8.6);
      expect(f1.cvssSeverity).toBe('HIGH');
      expect(f1.linkedItemIds).toEqual([ac03!.id]);
      expect(f1.linkedItems).toEqual([expect.objectContaining({ id: ac03!.id, itemKey: 'AC-03' })]);

      // AC-03 findingCount incremented to 1
      const refreshedItemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/items`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      const refreshedAc03 = (
        (await refreshedItemsRes.json()) as {
          items: Array<{ id: string; findingCount: number }>;
        }
      ).items.find((i) => i.id === ac03!.id)!;
      expect(refreshedAc03.findingCount).toBe(1);

      // Create F-002 (LOW 2×2 in area SC)
      const createF2Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Missing Referrer-Policy header on marketing pages',
            description: 'Referrer-Policy header is omitted on public landing pages.',
            areaKey: 'SC',
            likelihood: 2,
            impact: 2,
            internalOnly: true,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(createF2Res.status).toBe(201);
      const f2 = (
        (await createF2Res.json()) as {
          finding: { id: string; code: string; riskScore: number; riskLevel: string };
        }
      ).finding;
      expect(f2.code).toBe('F-002');
      expect(f2.riskScore).toBe(4);
      expect(f2.riskLevel).toBe(RiskLevel.LOW);

      // Audit B starts its own sequence at F-001
      const createAuditBRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditB.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Separate audit finding sequence',
            description: 'Codes are sequential per audit.',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
          },
        }),
        { params: Promise.resolve({ id: auditB.id }) },
      );
      expect(createAuditBRes.status).toBe(201);
      expect(((await createAuditBRes.json()) as { finding: { code: string } }).finding.code).toBe(
        'F-001',
      );

      // Query filters on GET /audits/:id/findings
      const filterCritRes = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings?riskLevel=CRITICAL`, {
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(filterCritRes.status).toBe(200);
      expect(
        ((await filterCritRes.json()) as { findings: Array<{ code: string }> }).findings.map(
          (f) => f.code,
        ),
      ).toEqual(['F-001']);

      const filterLinkedRes = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings?linkedItemId=${ac03!.id}`, {
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(filterLinkedRes.status).toBe(200);
      expect(
        ((await filterLinkedRes.json()) as { findings: Array<{ code: string }> }).findings.map(
          (f) => f.code,
        ),
      ).toEqual(['F-001']);

      // Validation errors: unknown areaKey (422), CVSS 3.1 vector (422), cvssScore without vector (422), cross-audit item link (404)
      const badAreaRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Bad area key',
            description: 'Area not in template',
            areaKey: 'UNKNOWN_AREA',
            likelihood: 3,
            impact: 3,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(badAreaRes.status).toBe(422);

      const badCvss3Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'CVSS 3.1 rejected',
            description: 'Only CVSS 4.0 vectors allowed',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
            cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(badCvss3Res.status).toBe(422);

      const clientSentScoreCreateRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Client-sent cvssScore rejected on create',
            description: 'Server computes cvssScore exclusively',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
            cvssVector: validCvss4,
            cvssScore: 8.6,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(clientSentScoreCreateRes.status).toBe(422);

      const scoreWithoutVectorRes = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f2.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { cvssScore: 6.5 },
        }),
        { params: Promise.resolve({ id: f2.id }) },
      );
      expect(scoreWithoutVectorRes.status).toBe(422);

      const crossAuditLinkRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Cross-audit item link',
            description: 'Must 404',
            areaKey: 'AC',
            linkedItemIds: [itemsB[0]!.id],
            likelihood: 3,
            impact: 3,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(crossAuditLinkRes.status).toBe(404);

      // PATCH recomputes riskScore & riskLevel and clearing cvssVector clears cvssScore
      const patchF1Res = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: {
            likelihood: 4,
            impact: 4,
            cvssVector: null,
          },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(patchF1Res.status).toBe(200);
      const patchedF1 = (
        (await patchF1Res.json()) as {
          finding: {
            riskScore: number;
            riskLevel: string;
            cvssVector: string | null;
            cvssScore: number | null;
          };
        }
      ).finding;
      expect(patchedF1.riskScore).toBe(16);
      expect(patchedF1.riskLevel).toBe(RiskLevel.HIGH);
      expect(patchedF1.cvssVector).toBeNull();
      expect(patchedF1.cvssScore).toBeNull();
    });

    it('enforces canTransitionFinding state machine, shareWithAuditee RBAC, and AUDITEE_RESPONDER 404 isolation', async () => {
      const owner = await createOwnerWithMfa('transitions');
      const lead = await inviteAndJoinMember(owner.jar, 'LEAD_AUDITOR', 'transitions');
      const auditor = await inviteAndJoinMember(owner.jar, 'AUDITOR', 'transitions');
      const auditA = await createAuthorizedWebsiteAudit(owner);
      const auditB = await createAuthorizedWebsiteAudit(owner);

      await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/assignees`, {
          method: 'PUT',
          jar: owner.jar,
          body: { assigneeIds: [auditor.userId] },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );

      // Assigned AUDITOR cannot create with sharedWithAuditee: true -> 403
      const auditorShareCreate = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: auditor.jar,
          body: {
            title: 'Auditor cannot share directly',
            description: 'Blocked',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
            sharedWithAuditee: true,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(auditorShareCreate.status).toBe(403);

      // Create two findings: F-001 (to walk OPEN -> FIXED -> VERIFIED and share) and F-002 (internalOnly)
      const f1Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: auditor.jar,
          body: {
            title: 'Session fixation after login',
            description: 'Session identifier is not rotated after authentication.',
            areaKey: 'SM',
            likelihood: 4,
            impact: 4,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f1Res.status).toBe(201);
      const f1 = ((await f1Res.json()) as { finding: { id: string } }).finding;

      const f2Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Internal audit team observation',
            description: 'Internal-only note.',
            areaKey: 'SM',
            likelihood: 2,
            impact: 3,
            internalOnly: true,
            sharedWithAuditee: true,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f2Res.status).toBe(201);
      const f2 = ((await f2Res.json()) as { finding: { id: string } }).finding;

      // OPEN -> VERIFIED directly is invalid (409 CONFLICT)
      const directVerifyRes = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { status: FindingStatus.VERIFIED },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(directVerifyRes.status).toBe(409);

      // AUDITOR attempting OPEN -> ACCEPTED_RISK is forbidden (403 FORBIDDEN)
      const auditorAcceptRisk = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { status: FindingStatus.ACCEPTED_RISK },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(auditorAcceptRisk.status).toBe(403);

      // AUDITOR attempting sharedWithAuditee: true via PATCH -> 403
      const auditorSharePatch = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { sharedWithAuditee: true },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(auditorSharePatch.status).toBe(403);

      // Valid lifecycle: OPEN -> IN_REMEDIATION -> FIXED -> VERIFIED
      for (const nextStatus of [
        FindingStatus.IN_REMEDIATION,
        FindingStatus.FIXED,
        FindingStatus.VERIFIED,
      ]) {
        const stepRes = await patchFindingRoute(
          buildRequest(`/api/v1/findings/${f1.id}`, {
            method: 'PATCH',
            jar: auditor.jar,
            body: { status: nextStatus },
          }),
          { params: Promise.resolve({ id: f1.id }) },
        );
        expect(stepRes.status).toBe(200);
      }

      // LEAD_AUDITOR shares F-001 with auditee and accepts risk on F-002
      const leadShareRes = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: { sharedWithAuditee: true },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(leadShareRes.status).toBe(200);

      const leadAcceptRes = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f2.id}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: { status: FindingStatus.ACCEPTED_RISK },
        }),
        { params: Promise.resolve({ id: f2.id }) },
      );
      expect(leadAcceptRes.status).toBe(200);

      // Create an unshared finding F-003
      const f3Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Unshared draft finding',
            description: 'Not shared with responder.',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
            sharedWithAuditee: false,
          },
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(f3Res.status).toBe(201);
      const f3 = ((await f3Res.json()) as { finding: { id: string } }).finding;

      // Provision an AUDITEE_RESPONDER scoped ONLY to auditA, plus metadata on F-001 to verify responder DTO redaction
      const itemsOnAuditARes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/items`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      const firstAuditAItem = ((await itemsOnAuditARes.json()) as { items: Array<{ id: string }> })
        .items[0]!;

      await getRepositories().findings.update(owner.orgId, f1.id, {
        linkedItemIds: [firstAuditAItem.id],
        manuallyVerified: true,
        verifiedById: lead.userId,
      });
      await getRepositories().audits.createComment(owner.orgId, auditA.id, {
        authorId: owner.userId,
        findingId: f1.id,
        body: 'Internal team verification note.',
      });
      await getRepositories().evidence.create(owner.orgId, auditA.id, {
        findingId: f1.id,
        storageKey: `orgs/${owner.orgId}/audits/${auditA.id}/evidence/public-proof.png`,
        fileName: 'public-proof.png',
        contentType: 'image/png',
        size: 128,
        sha256: 'a'.repeat(64),
        internalOnly: false,
        uploadedById: owner.userId,
      });
      await getRepositories().evidence.create(owner.orgId, auditA.id, {
        findingId: f1.id,
        storageKey: `orgs/${owner.orgId}/audits/${auditA.id}/evidence/internal-raw.txt`,
        fileName: 'internal-raw.txt',
        contentType: 'text/plain',
        size: 64,
        sha256: 'b'.repeat(64),
        internalOnly: true,
        uploadedById: owner.userId,
      });

      const responder = await inviteAndJoinMember(owner.jar, 'VIEWER', 'responder-user');
      const setupPg = await openRawPgClient();
      try {
        await setupPg.query(
          `UPDATE "Membership" SET "role" = 'AUDITEE_RESPONDER' WHERE "orgId" = $1 AND "userId" = $2`,
          [owner.orgId, responder.userId],
        );
        await setupPg.query(`INSERT INTO "AuditResponder" ("auditId", "userId") VALUES ($1, $2)`, [
          auditA.id,
          responder.userId,
        ]);
      } finally {
        await setupPg.end();
      }

      // Responder on auditA sees ONLY F-001 (sharedWithAuditee && !internalOnly), with internal metadata filtered out
      const ownerGetF1 = await getFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(ownerGetF1.status).toBe(200);
      const ownerF1Json = (
        (await ownerGetF1.json()) as {
          finding: {
            evidenceCount: number;
            commentCount: number;
            verifiedBy: { id: string } | null;
            linkedItemIds: string[];
          };
        }
      ).finding;
      expect(ownerF1Json.evidenceCount).toBe(2);
      expect(ownerF1Json.commentCount).toBe(1);
      expect(ownerF1Json.verifiedBy?.id).toBe(lead.userId);
      expect(ownerF1Json.linkedItemIds).toEqual([firstAuditAItem.id]);

      const responderListA = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings`, { jar: responder.jar }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(responderListA.status).toBe(200);
      const responderFindings = (
        (await responderListA.json()) as {
          findings: Array<{
            id: string;
            code: string;
            evidenceCount: number;
            commentCount: number;
            verifiedBy: { id: string } | null;
            linkedItemIds: string[];
            linkedItems: unknown[];
          }>;
        }
      ).findings;
      expect(responderFindings.map((f) => f.id)).toEqual([f1.id]);
      expect(responderFindings[0]!.evidenceCount).toBe(1);
      expect(responderFindings[0]!.commentCount).toBe(0);
      expect(responderFindings[0]!.verifiedBy).toBeNull();
      expect(responderFindings[0]!.linkedItemIds).toEqual([]);
      expect(responderFindings[0]!.linkedItems).toEqual([]);

      const responderGetF1 = await getFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, { jar: responder.jar }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(responderGetF1.status).toBe(200);
      const responderF1Json = (
        (await responderGetF1.json()) as {
          finding: {
            evidenceCount: number;
            commentCount: number;
            verifiedBy: { id: string } | null;
            linkedItemIds: string[];
          };
        }
      ).finding;
      expect(responderF1Json.evidenceCount).toBe(1);
      expect(responderF1Json.commentCount).toBe(0);
      expect(responderF1Json.verifiedBy).toBeNull();
      expect(responderF1Json.linkedItemIds).toEqual([]);

      // Responder cannot probe internal checklist item IDs via ?linkedItemId=... -> 403
      const responderProbeItemFilter = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditA.id}/findings?linkedItemId=${firstAuditAItem.id}`, {
          jar: responder.jar,
        }),
        { params: Promise.resolve({ id: auditA.id }) },
      );
      expect(responderProbeItemFilter.status).toBe(403);

      // Responder gets 404 on internalOnly F-002, unshared F-003, and uninvited auditB
      for (const hiddenId of [f2.id, f3.id]) {
        const hiddenGet = await getFindingRoute(
          buildRequest(`/api/v1/findings/${hiddenId}`, { jar: responder.jar }),
          { params: Promise.resolve({ id: hiddenId }) },
        );
        expect(hiddenGet.status).toBe(404);
      }

      // Assigned AUDITOR cannot expose shared internal finding F-002 to the auditee by clearing internalOnly -> 403, responder still gets 404
      const auditorExposeSharedInternal = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f2.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { internalOnly: false },
        }),
        { params: Promise.resolve({ id: f2.id }) },
      );
      expect(auditorExposeSharedInternal.status).toBe(403);

      const responderGetF2After = await getFindingRoute(
        buildRequest(`/api/v1/findings/${f2.id}`, { jar: responder.jar }),
        { params: Promise.resolve({ id: f2.id }) },
      );
      expect(responderGetF2After.status).toBe(404);

      // Assigned AUDITOR also cannot revoke auditee visibility on shared public finding F-001 via internalOnly: true -> 403
      const auditorHideSharedPublic = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { internalOnly: true },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(auditorHideSharedPublic.status).toBe(403);

      // Assigned AUDITOR CAN still edit non-visibility fields on F-001 AND freely toggle internalOnly on unshared F-003 -> 200
      const auditorEditNonVisibilityOnF1 = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { stepsToReproduce: '1. Log in and inspect unchanged session cookie.' },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(auditorEditNonVisibilityOnF1.status).toBe(200);

      const auditorSetInternalOnUnshared = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f3.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { internalOnly: true },
        }),
        { params: Promise.resolve({ id: f3.id }) },
      );
      expect(auditorSetInternalOnUnshared.status).toBe(200);
      expect(
        (
          (await auditorSetInternalOnUnshared.json()) as {
            finding: { internalOnly: boolean; sharedWithAuditee: boolean };
          }
        ).finding,
      ).toMatchObject({ internalOnly: true, sharedWithAuditee: false });

      const auditorClearInternalOnUnshared = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f3.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { internalOnly: false },
        }),
        { params: Promise.resolve({ id: f3.id }) },
      );
      expect(auditorClearInternalOnUnshared.status).toBe(200);
      expect(
        (
          (await auditorClearInternalOnUnshared.json()) as {
            finding: { internalOnly: boolean; sharedWithAuditee: boolean };
          }
        ).finding,
      ).toMatchObject({ internalOnly: false, sharedWithAuditee: false });

      const responderListB = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${auditB.id}/findings`, { jar: responder.jar }),
        { params: Promise.resolve({ id: auditB.id }) },
      );
      expect(responderListB.status).toBe(404);

      // Responder gets 403 when attempting to mutate shared F-001 or create on auditA
      const responderPatchF1 = await patchFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'PATCH',
          jar: responder.jar,
          body: { title: 'Responder cannot edit finding' },
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(responderPatchF1.status).toBe(403);
    });

    it('serializes finding mutations against audit publication with row locks, rejects post-publish mutations (409), and records ipHash-free activity', async () => {
      const owner = await createOwnerWithMfa('publish-lock');
      const audit = await createAuthorizedWebsiteAudit(owner);

      // Create a LOW finding F-001 and a second finding F-002 (then delete F-002)
      const f1Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${audit.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Informational cookie SameSite=Lax explicit attribute check',
            description: 'Explicit SameSite attribute recommended.',
            areaKey: 'SM',
            likelihood: 2,
            impact: 2,
          },
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(f1Res.status).toBe(201);
      const f1 = ((await f1Res.json()) as { finding: { id: string; code: string } }).finding;

      const f2Res = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${audit.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Duplicate draft finding to delete',
            description: 'Will be deleted before publish.',
            areaKey: 'SM',
            likelihood: 1,
            impact: 2,
          },
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(f2Res.status).toBe(201);
      const f2 = ((await f2Res.json()) as { finding: { id: string } }).finding;

      const delF2Res = await deleteFindingRoute(
        buildRequest(`/api/v1/findings/${f2.id}`, {
          method: 'DELETE',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: f2.id }) },
      );
      expect(delF2Res.status).toBe(200);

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

      // 2-connection pg row-lock test: hold FOR UPDATE on Audit while PATCH /findings/:id attempts to escalate F-001 to CRITICAL 5×5
      const lockClient = await openRawPgClient();
      const monitorClient = await openRawPgClient();
      try {
        await lockClient.query('BEGIN');
        await lockClient.query(
          'SELECT "id" FROM "Audit" WHERE "orgId" = $1 AND "id" = $2 FOR UPDATE',
          [owner.orgId, audit.id],
        );

        const inflightPatch = patchFindingRoute(
          buildRequest(`/api/v1/findings/${f1.id}`, {
            method: 'PATCH',
            jar: owner.jar,
            body: { likelihood: 5, impact: 5 },
          }),
          { params: Promise.resolve({ id: f1.id }) },
        );

        await waitForLockWaiters(monitorClient, 1);

        // Publish commits while PATCH /findings/:id is blocked on `FOR SHARE OF a`
        await lockClient.query(
          `UPDATE "Audit" SET "status" = 'PUBLISHED', "publishedAt" = NOW() WHERE "orgId" = $1 AND "id" = $2`,
          [owner.orgId, audit.id],
        );
        await lockClient.query('COMMIT');

        const patchAfterCommit = await inflightPatch;
        expect(patchAfterCommit.status).toBe(409);
      } finally {
        await lockClient.query('ROLLBACK').catch(() => undefined);
        await lockClient.end();
        await monitorClient.end();
      }

      // Subsequent POST and DELETE on PUBLISHED audit also return 409 CONFLICT
      const postAfterPublish = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${audit.id}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Post-publish finding blocked',
            description: 'Immutable once published',
            areaKey: 'SM',
            likelihood: 3,
            impact: 3,
          },
        }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(postAfterPublish.status).toBe(409);

      const deleteAfterPublish = await deleteFindingRoute(
        buildRequest(`/api/v1/findings/${f1.id}`, {
          method: 'DELETE',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: f1.id }) },
      );
      expect(deleteAfterPublish.status).toBe(409);

      // Verify activity feed contains finding.created & finding.deleted without ipHash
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

      expect(entries.some((e) => e.action === ActivityAction.FINDING_CREATED)).toBe(true);
      expect(entries.some((e) => e.action === ActivityAction.FINDING_DELETED)).toBe(true);
      for (const entry of entries) {
        expect('ipHash' in entry).toBe(false);
      }
    });
  },
);
