/**
 * PLAN 7.1: cross-org access suite for every `/api/v1` route, driven by `route-manifest.ts`.
 *
 * Org A (victim) gets one row of every routed resource, each tagged with a canary string.
 * An Owner of org B (attacker, MFA enrolled) then calls every exported method of every route:
 * - scoped routes, with A's ids: the answer must not be 2xx and must match, status and error code,
 *   the answer for random ids, so a response never confirms that a foreign id exists;
 * - scoped routes under B's own audit with A's child id (`/audits/B/items/A-item`): same rule;
 * - collection routes, including bodies that name A's ids: no canary in the response;
 * - every non-public route without a session: 401.
 */
import { createHash, randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../../src/app/api/auth/[...all]/route';
import { GET as getMe } from '../../src/app/api/v1/me/route';
import { extractTotpSecret } from '../../src/lib/auth-client';
import { resetAuthForTesting } from '../../src/server/auth';
import { setEmailSenderForTesting } from '../../src/server/email';
import { resetAuthRateLimitersForTesting } from '../../src/server/rate-limit';
import {
  discoverApiV1Routes,
  dynamicSegments,
  HTTP_METHODS,
  ROUTE_MANIFEST,
  routeFilePath,
  type FixtureKey,
  type Fixtures,
  type HttpMethod,
} from './route-manifest';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const canRun = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

type RouteHandler = (
  request: Request,
  ctx?: { params: Promise<Record<string, string>> },
) => Promise<Response>;

class CookieJar {
  private readonly cookies = new Map<string, string>();

  public ingest(response: Response): void {
    for (const raw of response.headers.getSetCookie()) {
      const [nameValue] = raw.split(';');
      const eq = nameValue?.indexOf('=') ?? -1;
      if (!nameValue || eq <= 0) continue;
      const value = nameValue.slice(eq + 1).trim();
      const name = nameValue.slice(0, eq).trim();
      if (value.length === 0 || /max-age=0/i.test(raw)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  public toHeader(): string {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
}

let ipOctet = 10;
function nextIp(): string {
  ipOctet = ipOctet >= 250 ? 10 : ipOctet + 1;
  return `198.18.71.${ipOctet}`;
}

function buildRequest(
  urlPath: string,
  options: { method?: string; body?: unknown; jar?: CookieJar } = {},
): Request {
  const headers = new Headers({ Origin: BASE_ORIGIN, 'X-Forwarded-For': nextIp() });
  const cookie = options.jar?.toHeader();
  if (cookie) headers.set('Cookie', cookie);
  const method = options.method ?? 'GET';
  const hasBody = method !== 'GET' && method !== 'DELETE';
  if (hasBody) headers.set('Content-Type', 'application/json');
  return new Request(`${BASE_ORIGIN}${urlPath}`, {
    method,
    headers,
    ...(hasBody ? { body: JSON.stringify(options.body ?? {}) } : {}),
  });
}

async function signUpOwnerWithMfa(
  tag: string,
): Promise<{ jar: CookieJar; userId: string; orgId: string }> {
  const suffix = randomUUID().slice(0, 8);
  const password = `XorgPass!${suffix}#2026`;
  const jar = new CookieJar();
  const post = async (p: string, body: unknown) => {
    const res = await authPost(buildRequest(p, { method: 'POST', jar, body }));
    expect(res.status, p).toBe(200);
    jar.ingest(res);
    return res;
  };
  await post('/api/auth/sign-up/email', {
    name: `Owner ${tag}`,
    email: `xorg-${tag}-${suffix}@example.test`,
    password,
    organizationName: `Xorg ${tag} ${suffix}`,
  });
  const enable = await post('/api/auth/two-factor/enable', { password });
  const secret = extractTotpSecret(((await enable.json()) as { totpURI: string }).totpURI)!;
  await post('/api/auth/two-factor/verify-totp', { code: await generateTotp({ secret }) });
  const me = await getMe(buildRequest('/api/v1/me', { jar }));
  expect(me.status).toBe(200);
  const json = (await me.json()) as { user: { id: string }; organization: { id: string } };
  return { jar, userId: json.user.id, orgId: json.organization.id };
}

/** Seeds one row of every routed resource in `orgId`, titled with `canary`. */
async function seedOrg(
  db: pg.Pool,
  orgId: string,
  ownerId: string,
  canary: string,
): Promise<Fixtures & { shareToken: string }> {
  const id = () => randomUUID();
  const q = (sql: string, params: unknown[]) => db.query(sql, params);
  const auditee = (await getRepositories().targets.getSelfAuditee(orgId))!.id;
  const f = {
    target: id(),
    audit: id(),
    item: id(),
    finding: id(),
    action: id(),
    followUp: id(),
    evidence: id(),
    evidenceRequest: id(),
    cap: id(),
    attackStep: id(),
    seCampaign: id(),
    retestItem: id(),
    asset: id(),
    risk: id(),
    scanRun: id(),
    report: id(),
    shareLink: id(),
    framework: id(),
    controlStatus: id(),
    invitation: id(),
    membership: id(),
    responderUser: id(),
    template: id(),
    timelineEntry: id(),
  };
  const frameworkControl = id();
  const templateVersion = id();
  const shareToken = `xorg-${randomUUID()}`;
  const label = (what: string) => `${canary} ${what}`;

  await q(
    `INSERT INTO "Target" (id,"orgId","auditeeId",name,type,identifiers,environment) VALUES ($1,$2,$3,$4,'WEBSITE','{}','prod')`,
    [f.target, orgId, auditee, label('target')],
  );
  await q(
    `INSERT INTO "Audit" (id,"orgId","auditeeId",title,status,"leadId",party,objectives,"partyDetails","objectiveDetails",scope)
     VALUES ($1,$2,$3,$4,'IN_PROGRESS',$5,'INTERNAL','{RISK_ASSESSMENT,PENETRATION_SOCIAL_ENGINEERING,EVENT_DRIVEN}','{}','{}','{}')`,
    [f.audit, orgId, auditee, label('audit'), ownerId],
  );
  await q(`INSERT INTO "AuditTarget" ("auditId","targetId") VALUES ($1,$2)`, [f.audit, f.target]);
  await q(
    `INSERT INTO "AuditItem" (id,"auditId","areaKey","itemKey",title,guidance,"sortOrder") VALUES ($1,$2,'a1','a1.i1',$3,'{}',0)`,
    [f.item, f.audit, label('item')],
  );
  await q(
    `INSERT INTO "Finding" (id,"orgId","auditId",code,title,description,"areaKey",likelihood,impact,"riskScore","riskLevel")
     VALUES ($1,$2,$3,'F-001',$4,$4,'a1',3,3,9,'MEDIUM')`,
    [f.finding, orgId, f.audit, label('finding')],
  );
  await q(
    `INSERT INTO "Action" (id,"orgId","auditId",title,"dueDate") VALUES ($1,$2,$3,$4,now())`,
    [f.action, orgId, f.audit, label('action')],
  );
  await q(
    `INSERT INTO "ScheduledAudit" (id,"orgId","targetId",kind,"dueDate") VALUES ($1,$2,$3,'PERIODIC',now())`,
    [f.followUp, orgId, f.target],
  );
  await q(
    `INSERT INTO "Evidence" (id,"orgId","auditId","storageKey","fileName","contentType",size,sha256,"uploadedById")
     VALUES ($1,$2,$3,$4,$5,'text/plain',1,$6,$7)`,
    [
      f.evidence,
      orgId,
      f.audit,
      `xorg/${f.evidence}`,
      label('evidence.txt'),
      'b'.repeat(64),
      ownerId,
    ],
  );
  await q(`INSERT INTO "EvidenceRequest" (id,"orgId","auditId",title) VALUES ($1,$2,$3,$4)`, [
    f.evidenceRequest,
    orgId,
    f.audit,
    label('evidence request'),
  ]);
  await q(
    `INSERT INTO "CorrectiveActionPlan" (id,"orgId","findingId","submittedById","plannedAction","ownerName","targetDate")
     VALUES ($1,$2,$3,$4,$5,$5,now())`,
    [f.cap, orgId, f.finding, ownerId, label('cap')],
  );
  await q(
    `INSERT INTO "AttackStep" (id,"orgId","auditId","order",description) VALUES ($1,$2,$3,1,$4)`,
    [f.attackStep, orgId, f.audit, label('attack step')],
  );
  await q(
    `INSERT INTO "SocialEngineeringCampaign" (id,"orgId","auditId",type,approval,"populationSize",metrics)
     VALUES ($1,$2,$3,'PHISHING',$4,10,'{}')`,
    [f.seCampaign, orgId, f.audit, JSON.stringify({ note: label('se') })],
  );
  await q(
    `INSERT INTO "RetestItem" (id,"orgId","auditId","sourceFindingId","sourceSnapshot",outcome)
     VALUES ($1,$2,$3,$4,$5,'PENDING')`,
    [
      f.retestItem,
      orgId,
      f.audit,
      f.finding,
      JSON.stringify({
        code: 'F-001',
        title: label('retest'),
        likelihood: 3,
        impact: 3,
        riskLevel: 'MEDIUM',
        cvssVector: null,
        cvssScore: null,
        affectedAsset: null,
        remediation: null,
        sourceAuditTitle: label('audit'),
      }),
    ],
  );
  await q(
    `INSERT INTO "Asset" (id,"orgId","auditeeId",name,type,confidentiality,integrity,availability) VALUES ($1,$2,$3,$4,'DATA',3,3,3)`,
    [f.asset, orgId, auditee, label('asset')],
  );
  await q(
    `INSERT INTO "RiskEntry" (id,"orgId","auditId",code,title,threat,vulnerability,"inherentLikelihood","inherentImpact","residualLikelihood","residualImpact")
     VALUES ($1,$2,$3,'R-001',$4,$4,$4,3,3,2,2)`,
    [f.risk, orgId, f.audit, label('risk')],
  );
  await q(
    `INSERT INTO "ScanRun" (id,"orgId","auditId","targetId",kind,status,"endReason","startedById",plan,"queuedAt","endedAt")
     VALUES ($1,$2,$3,$4,'KNOWN_VULNERABILITIES','COMPLETED','finished',$5,$6,now(),now())`,
    [
      f.scanRun,
      orgId,
      f.audit,
      f.target,
      ownerId,
      JSON.stringify({ hosts: [{ host: `${canary}.test`, ports: [443], urls: [] }] }),
    ],
  );
  await q(
    `INSERT INTO "TimelineEntry" (id,"orgId","auditId",at,description) VALUES ($1,$2,$3,now(),$4)`,
    [f.timelineEntry, orgId, f.audit, label('timeline')],
  );
  await q(
    `INSERT INTO "ReportSnapshot" (id,"orgId","auditId",version,data,markdown,"publishedById") VALUES ($1,$2,$3,1,'{}',$4,$5)`,
    [f.report, orgId, f.audit, label('report'), ownerId],
  );
  await q(
    `INSERT INTO "ShareLink" (id,"orgId","reportId","tokenHash","expiresAt") VALUES ($1,$2,$3,$4,now() + interval '1 day')`,
    [f.shareLink, orgId, f.report, createHash('sha256').update(shareToken, 'utf8').digest('hex')],
  );
  await q(
    `INSERT INTO "Framework" (id,"orgId",key,name,kind,version) VALUES ($1,$2,$3,$4,'CUSTOM',1)`,
    [f.framework, orgId, `xorg-${f.framework}`, label('framework')],
  );
  await q(
    `INSERT INTO "FrameworkControl" (id,"frameworkId","controlId",title) VALUES ($1,$2,'C-1',$3)`,
    [frameworkControl, f.framework, label('control')],
  );
  await q(`INSERT INTO "AuditFramework" ("auditId","frameworkId") VALUES ($1,$2)`, [
    f.audit,
    f.framework,
  ]);
  await q(
    `INSERT INTO "AuditControlStatus" (id,"orgId","auditId","frameworkControlId","derivedStatus") VALUES ($1,$2,$3,$4,'NOT_ASSESSED')`,
    [f.controlStatus, orgId, f.audit, frameworkControl],
  );
  await q(
    `INSERT INTO "Invitation" (id,"orgId",email,role,status,"expiresAt","inviterId") VALUES ($1,$2,$3,'AUDITOR','pending',now() + interval '1 day',$4)`,
    [f.invitation, orgId, `xorg-invitee-${f.invitation}@example.test`, ownerId],
  );
  await q(`INSERT INTO "User" (id,email,name) VALUES ($1,$2,$3)`, [
    f.responderUser,
    `xorg-responder-${f.responderUser}@example.test`,
    label('responder'),
  ]);
  await q(
    `INSERT INTO "Membership" (id,"orgId","userId",role) VALUES ($1,$2,$3,'AUDITEE_RESPONDER')`,
    [f.membership, orgId, f.responderUser],
  );
  await q(`INSERT INTO "AuditResponder" ("auditId","userId") VALUES ($1,$2)`, [
    f.audit,
    f.responderUser,
  ]);
  await q(`INSERT INTO "Template" (id,"orgId",key,name) VALUES ($1,$2,$3,$4)`, [
    f.template,
    orgId,
    `xorg-${f.template}`,
    label('template'),
  ]);
  await q(`INSERT INTO "TemplateVersion" (id,"templateId",version,content) VALUES ($1,$2,1,$3)`, [
    templateVersion,
    f.template,
    JSON.stringify({ title: label('template content') }),
  ]);

  return {
    ...f,
    auditee,
    templateVersionNumber: '1',
    auditeeId: auditee,
    targetId: f.target,
    auditId: f.audit,
    templateVersionId: templateVersion,
    shareToken,
  };
}

function fillPath(route: string, values: Readonly<Record<string, string>>): string {
  return `/api/v1${route.replace(/\[([^\]]+)\]/g, (_, name: string) => encodeURIComponent(values[name]!))}`;
}

async function callRoute(
  route: string,
  method: HttpMethod,
  values: Readonly<Record<string, string>>,
  options: { jar?: CookieJar; body?: unknown },
): Promise<{ status: number; code: string | null; text: string }> {
  const mod = (await import(routeFilePath(route))) as Partial<Record<HttpMethod, RouteHandler>>;
  const fn = mod[method]!;
  resetAuthRateLimitersForTesting();
  const res = await fn(buildRequest(fillPath(route, values), { method, ...options }), {
    params: Promise.resolve({ ...values }),
  });
  const text = await res.text();
  let code: string | null;
  try {
    code = (JSON.parse(text) as { error?: { code?: string } }).error?.code ?? null;
  } catch {
    code = null;
  }
  return { status: res.status, code, text };
}

async function exportedMethodsOf(route: string): Promise<HttpMethod[]> {
  const mod = (await import(routeFilePath(route))) as Record<string, unknown>;
  return HTTP_METHODS.filter((m) => typeof mod[m] === 'function');
}

describe.skipIf(!canRun)('PLAN 7.1 cross-org access on every /api/v1 route (PostgreSQL 16)', () => {
  const canary = `XORG-CANARY-${randomUUID()}`;
  let db: pg.Pool;
  let victim: Fixtures & { shareToken: string };
  let attackerAudit: Fixtures & { shareToken: string };
  let attacker: { jar: CookieJar };
  let victimOwner: { jar: CookieJar };
  const routes = discoverApiV1Routes();

  beforeAll(async () => {
    process.env.APP_NAME ??= 'AuditDeck';
    process.env.APP_URL = BASE_ORIGIN;
    process.env.BETTER_AUTH_URL = BASE_ORIGIN;
    process.env.BETTER_AUTH_SECRET ??= 'x'.repeat(48);
    process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9';
    process.env.S3_REGION ??= 'us-east-1';
    process.env.S3_BUCKET ??= 'evidence';
    process.env.S3_ACCESS_KEY_ID ??= 'k'.repeat(16);
    process.env.S3_SECRET_ACCESS_KEY ??= 'p'.repeat(24);
    process.env.SMTP_HOST ??= '127.0.0.1';
    process.env.SMTP_PORT ??= '1025';
    process.env.EMAIL_FROM ??= 'noreply@example.test';
    resetAuthForTesting();
    setEmailSenderForTesting({ async send() {} });

    db = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
    const ownerA = await signUpOwnerWithMfa('victim');
    const ownerB = await signUpOwnerWithMfa('attacker');
    victim = await seedOrg(db, ownerA.orgId, ownerA.userId, canary);
    // The attacker's own rows carry no canary; only their audit id is used below.
    attackerAudit = await seedOrg(db, ownerB.orgId, ownerB.userId, `own-${randomUUID()}`);
    attacker = { jar: ownerB.jar };
    victimOwner = { jar: ownerA.jar };
  }, 120_000);

  beforeEach(() => {
    resetAuthRateLimitersForTesting();
  });

  afterAll(async () => {
    setEmailSenderForTesting(null);
    resetAuthForTesting();
    await db?.end();
    await disconnectDatabase();
  });

  function valuesFor(
    params: Readonly<Record<string, FixtureKey>>,
    source: Readonly<Record<string, string>>,
  ) {
    return Object.fromEntries(Object.entries(params).map(([name, key]) => [name, source[key]!]));
  }

  function randomValuesFor(params: Readonly<Record<string, FixtureKey>>) {
    return Object.fromEntries(
      Object.entries(params).map(([name, key]) => [
        name,
        key === 'templateVersionNumber' ? '1' : randomUUID(),
      ]),
    );
  }

  function bodyFor(route: string, method: HttpMethod): unknown {
    const spec = ROUTE_MANIFEST[route]!;
    if (spec.kind === 'public') return undefined;
    return spec.bodies?.[method]?.(victim) ?? {};
  }

  it('the victim fixtures are real: the victim owner can read them', async () => {
    // Guards against a vacuous suite where every id is silently missing.
    for (const [route, params] of [
      ['/audits/[id]/items', { id: victim.audit }],
      ['/findings/[id]', { id: victim.finding }],
      ['/targets/[id]', { id: victim.target }],
      ['/audits/[id]/risks', { id: victim.audit }],
    ] as const) {
      const res = await callRoute(route, 'GET', params, { jar: victimOwner.jar });
      expect(res.status, `${route} ${res.text.slice(0, 200)}`).toBe(200);
      expect(res.text).toContain(canary);
    }
  });

  it.each(routes.filter((r) => ROUTE_MANIFEST[r]!.kind === 'scoped'))(
    '%s: an attacker-org Owner cannot tell victim ids from missing ids',
    async (route) => {
      const spec = ROUTE_MANIFEST[route]!;
      if (spec.kind !== 'scoped') return;
      for (const method of await exportedMethodsOf(route)) {
        const body = bodyFor(route, method);
        const foreign = await callRoute(route, method, valuesFor(spec.params, victim), {
          jar: attacker.jar,
          body,
        });
        const missing = await callRoute(route, method, randomValuesFor(spec.params), {
          jar: attacker.jar,
          body,
        });
        const where = `${method} ${route} -> ${foreign.status} ${foreign.text.slice(0, 200)}`;
        expect(foreign.status, where).toBeGreaterThanOrEqual(400);
        expect(foreign.status, where).toBeLessThan(500);
        expect(foreign.text, where).not.toContain(canary);
        expect({ status: foreign.status, code: foreign.code }, where).toEqual({
          status: missing.status,
          code: missing.code,
        });
      }
    },
  );

  it.each(routes.filter((r) => r.startsWith('/audits/[id]/') && dynamicSegments(r).length > 1))(
    "%s: a victim child id under the attacker's own audit is not found",
    async (route) => {
      const spec = ROUTE_MANIFEST[route]!;
      if (spec.kind !== 'scoped') return;
      for (const method of await exportedMethodsOf(route)) {
        const values = { ...valuesFor(spec.params, victim), id: attackerAudit.audit };
        const res = await callRoute(route, method, values, {
          jar: attacker.jar,
          body: bodyFor(route, method),
        });
        const where = `${method} ${route} -> ${res.status} ${res.text.slice(0, 200)}`;
        expect(res.status, where).toBeGreaterThanOrEqual(400);
        expect(res.status, where).toBeLessThan(500);
        expect(res.text, where).not.toContain(canary);
      }
    },
  );

  it.each(routes.filter((r) => ROUTE_MANIFEST[r]!.kind === 'collection'))(
    '%s: an attacker-org Owner never receives victim data',
    async (route) => {
      for (const method of await exportedMethodsOf(route)) {
        const res = await callRoute(
          route,
          method,
          {},
          { jar: attacker.jar, body: bodyFor(route, method) },
        );
        const where = `${method} ${route} -> ${res.status} ${res.text.slice(0, 200)}`;
        expect(res.status, where).toBeLessThan(500);
        expect(res.text, where).not.toContain(canary);
        const spec = ROUTE_MANIFEST[route]!;
        if (spec.kind === 'collection' && spec.bodies?.[method]) {
          // The body names victim ids, so the write must be refused.
          expect([400, 403, 404, 409, 422], where).toContain(res.status);
        }
      }
    },
  );

  it.each(routes.filter((r) => ROUTE_MANIFEST[r]!.kind !== 'public'))(
    '%s: every method requires a session',
    async (route) => {
      const spec = ROUTE_MANIFEST[route]!;
      const values = spec.kind === 'scoped' ? valuesFor(spec.params, victim) : {};
      for (const method of await exportedMethodsOf(route)) {
        const res = await callRoute(route, method, values, { body: bodyFor(route, method) });
        expect(res.status, `${method} ${route}`).toBe(401);
        expect(res.text).not.toContain(canary);
      }
    },
  );

  it('a write in the attacker org cannot reference victim rows in its body', async () => {
    const systemVersion = await db.query(
      `SELECT tv.id FROM "TemplateVersion" tv JOIN "Template" t ON t.id = tv."templateId"
       WHERE t."orgId" IS NULL ORDER BY t.key, tv.version DESC LIMIT 1`,
    );
    const ownAudit = (overrides: Record<string, unknown>) => ({
      ...(bodyFor('/audits', 'POST') as Record<string, unknown>),
      auditeeId: attackerAudit.auditeeId,
      targetIds: [attackerAudit.targetId],
      templateVersionIds: [systemVersion.rows[0].id as string],
      ...overrides,
    });

    // Positive control: the body is valid with the attacker's own ids.
    const ok = await callRoute('/audits', 'POST', {}, { jar: attacker.jar, body: ownAudit({}) });
    expect(ok.status, ok.text.slice(0, 300)).toBe(201);

    const attempts: Array<[string, HttpMethod, Record<string, string>, unknown]> = [
      ['/audits', 'POST', {}, ownAudit({ targetIds: [victim.targetId] })],
      ['/audits', 'POST', {}, ownAudit({ templateVersionIds: [victim.templateVersionId] })],
      ...(['auditItemId', 'findingId', 'evidenceRequestId'] as const).map(
        (field): [string, HttpMethod, Record<string, string>, unknown] => [
          '/evidence/presign',
          'POST',
          {},
          {
            auditId: attackerAudit.auditId,
            [field]:
              victim[
                field === 'auditItemId'
                  ? 'item'
                  : field === 'findingId'
                    ? 'finding'
                    : 'evidenceRequest'
              ],
            fileName: 'x.txt',
            contentType: 'text/plain',
            size: 1,
            sha256: 'a'.repeat(64),
          },
        ],
      ),
      [
        '/audits/[id]/assignees',
        'PUT',
        { id: attackerAudit.auditId },
        { assigneeIds: [victim.responderUser] },
      ],
      [
        '/audits/[id]/viewers',
        'PUT',
        { id: attackerAudit.auditId },
        { viewerUserIds: [victim.responderUser] },
      ],
    ];
    for (const [route, method, values, body] of attempts) {
      const res = await callRoute(route, method, values, { jar: attacker.jar, body });
      const where = `${method} ${route} ${JSON.stringify(body).slice(0, 160)} -> ${res.status} ${res.text.slice(0, 200)}`;
      expect(res.status, where).toBeGreaterThanOrEqual(400);
      expect(res.status, where).toBeLessThan(500);
      expect(res.text, where).not.toContain(canary);
    }
  });

  it('public share route: an unknown token is 404', async () => {
    const unknown = await callRoute('/share/[token]', 'GET', { token: `nope-${randomUUID()}` }, {});
    expect(unknown.status).toBe(404);
    expect(unknown.text).not.toContain(canary);
  });
});
