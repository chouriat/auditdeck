import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { ActivityAction, type PassiveHostObservation } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as runPassiveChecksRoute } from '../src/app/api/v1/audits/[id]/passive-checks/route';
import { GET as downloadEvidenceRoute } from '../src/app/api/v1/evidence/[id]/download/route';
import {
  createPassiveCheckNetwork,
  resolvePublicAddress,
  setPassiveCheckNetworkForTesting,
  type PassiveCheckNetwork,
} from '../src/server/passive-checks/network';
import { setPassiveCheckRateLimiterForTesting } from '../src/server/services/passive-checks';
import {
  buildRequest,
  canRunIntegration,
  createHarness,
  createOwnerWithMfa,
  createWebsiteAudit,
  errorCode,
  inviteMember,
  params,
  type TestCookieJar,
} from './helpers/integration-harness';

function observationFor(host: string): PassiveHostObservation {
  const response = (overrides: Record<string, unknown> = {}) => ({
    url: `https://${host}/`,
    status: 200,
    headers: {},
    setCookies: [],
    bodyPrefix: '',
    bodyBytes: 0,
    truncated: false,
    ...overrides,
  });
  return {
    host,
    address: '93.184.216.34',
    tls: {
      ok: true,
      value: {
        protocol: 'TLSv1.3',
        authorized: true,
        authorizationError: null,
        validFrom: '2026-10-01T00:00:00.000Z',
        validTo: '2027-06-01T00:00:00.000Z',
        subject: host,
        issuer: 'Example CA',
      },
    },
    httpRedirect: {
      ok: true,
      value: response({ status: 301, headers: { location: `https://${host}/` } }),
    },
    homePage: {
      ok: true,
      value: {
        chain: [`https://${host}/`],
        redirectStopped: null,
        response: response({
          headers: { 'x-content-type-options': 'nosniff' },
          setCookies: ['session=TOP-SECRET-COOKIE; Path=/'],
        }),
      },
    },
    securityTxt: { ok: true, value: response({ status: 404 }) },
    exposedFiles: {
      '/.git/HEAD': { ok: true, value: response({ status: 404 }) },
      '/.env': {
        ok: true,
        value: response({
          status: 200,
          headers: { 'content-type': 'text/plain' },
          bodyPrefix: 'API_KEY=LEAKED-SECRET\n',
        }),
      },
    },
  };
}

const observedHosts: string[] = [];
const fakeNetwork: PassiveCheckNetwork = {
  async observeHost(host) {
    observedHosts.push(host);
    return observationFor(host);
  },
};

describe.skipIf(!canRunIntegration)('PLAN 8.1 passive checks API (FR-80)', () => {
  const harness = createHarness({ withS3: true });

  beforeAll(async () => {
    await harness.setUp();
    setPassiveCheckNetworkForTesting(fakeNetwork);
    setPassiveCheckRateLimiterForTesting({
      async peek() {
        return { allowed: true, remaining: 1, retryAfterSeconds: 0 };
      },
      async consume() {
        return { allowed: true, remaining: 1, retryAfterSeconds: 0 };
      },
      async refund() {},
      async reset() {},
    });
  });

  afterEach(() => {
    observedHosts.length = 0;
  });

  afterAll(async () => {
    setPassiveCheckNetworkForTesting(null);
    setPassiveCheckRateLimiterForTesting(null);
    await harness.tearDown();
    await disconnectDatabase();
  });

  const run = (auditId: string, jar?: TestCookieJar, body: unknown = {}) =>
    runPassiveChecksRoute(
      buildRequest(`/api/v1/audits/${auditId}/passive-checks`, { method: 'POST', jar, body }),
      params({ id: auditId }),
    );

  it('pre-fills matching items as NEEDS_REVIEW with JSON evidence, never PASS', async () => {
    const owner = await createOwnerWithMfa('pc-happy');
    const audit = await createWebsiteAudit(owner, {
      urls: ['https://portal.example.com', 'https://legacy.example.com'],
      inScope: ['*.example.com'],
      outOfScope: ['legacy.example.com'],
    });
    // An item the auditor already marked keeps its result.
    const sc03 = audit.items.find((i) => i.itemKey === 'SC-03')!;
    await getRepositories().items.updateResult(owner.orgId, sc03.id, {
      auditId: audit.auditId,
      result: 'FAIL',
      testedById: owner.userId,
      testedAt: new Date(),
    });

    const res = await run(audit.auditId, owner.jar);
    expect(res.status).toBe(200);
    const { run: result } = (await res.json()) as {
      run: {
        hosts: string[];
        refusedHosts: { host: string; reason: string }[];
        items: { itemKey: string; result: string; previousResult: string; evidenceId: string }[];
        results: { outcome: string }[];
      };
    };
    expect(result.hosts).toEqual(['portal.example.com']);
    expect(observedHosts).toEqual(['portal.example.com']);
    expect(result.refusedHosts).toEqual([
      { host: 'legacy.example.com', reason: 'not in the audit scope' },
    ]);
    expect(result.items.map((i) => i.itemKey).sort()).toEqual(
      ['EH-05', 'IG-06', 'SC-01', 'SC-02', 'SC-03', 'SC-04', 'SC-05'].sort(),
    );
    for (const item of result.items) {
      expect(item.result).toBe(item.itemKey === 'SC-03' ? 'FAIL' : 'NEEDS_REVIEW');
    }

    const items = await getRepositories().items.listByAudit(owner.orgId, audit.auditId);
    expect(items.some((i) => i.result === 'PASS')).toBe(false);

    const evidence = await getRepositories().evidence.listByAudit(owner.orgId, audit.auditId);
    expect(evidence).toHaveLength(7);
    expect(evidence.every((e) => e.internalOnly && e.contentType === 'application/json')).toBe(
      true,
    );

    // Evidence never holds cookie values or the body of an exposed file.
    const eh05 = result.items.find((i) => i.itemKey === 'EH-05')!;
    const download = await downloadEvidenceRoute(
      buildRequest(`/api/v1/evidence/${eh05.evidenceId}/download`, { jar: owner.jar }),
      params({ id: eh05.evidenceId }),
    );
    expect(download.status).toBe(200);
    const { downloadUrl: url } = (await download.json()) as { downloadUrl: string };
    const body = await (await fetch(url)).text();
    expect(body).toContain('/.env');
    expect(body).not.toContain('LEAKED-SECRET');
    expect(JSON.stringify(result)).not.toContain('TOP-SECRET-COOKIE');

    const activity = await getRepositories().activity.list(owner.orgId, { limit: 50 });
    expect(activity.some((a) => a.action === ActivityAction.PASSIVE_CHECKS_RUN)).toBe(true);
  });

  it('succeeds on a WSTG-only audit without pre-filling any checklist items or writing evidence (Task 10.1)', async () => {
    const owner = await createOwnerWithMfa('pc-wstg');
    const audit = await createWebsiteAudit(owner, {
      templateKey: 'owasp-wstg-4-2',
      urls: ['https://wstg.example.com'],
      inScope: ['wstg.example.com'],
    });
    expect(audit.items).toHaveLength(98);

    const res = await run(audit.auditId, owner.jar);
    expect(res.status).toBe(200);
    const { run: result } = (await res.json()) as {
      run: {
        hosts: string[];
        items: unknown[];
        unmatchedItemKeys: string[];
        results: { itemKey: string; outcome: string }[];
      };
    };
    expect(result.hosts).toEqual(['wstg.example.com']);
    expect(observedHosts).toEqual(['wstg.example.com']);
    expect(result.items).toEqual([]);
    expect(result.results.length).toBeGreaterThan(0);
    expect([...result.unmatchedItemKeys].sort()).toEqual([
      'EH-05',
      'IG-06',
      'SC-01',
      'SC-02',
      'SC-03',
      'SC-04',
      'SC-05',
    ]);

    const items = await getRepositories().items.listByAudit(owner.orgId, audit.auditId);
    expect(items).toHaveLength(98);
    expect(items.every((i) => i.result === 'NOT_STARTED')).toBe(true);

    const evidence = await getRepositories().evidence.listByAudit(owner.orgId, audit.auditId);
    expect(evidence).toHaveLength(0);
  });

  it('refuses without authorization, out of scope, or without web targets (409)', async () => {
    const owner = await createOwnerWithMfa('pc-gates');
    const unauthorized = await createWebsiteAudit(owner, { authorized: false });
    const res1 = await run(unauthorized.auditId, owner.jar);
    expect(res1.status).toBe(409);
    expect(((await res1.json()) as { error: { message: string } }).error.message).toContain(
      'authorization',
    );

    const outOfScope = await createWebsiteAudit(owner, {
      urls: ['https://shop.example.com'],
      inScope: ['https://other.example.org'],
    });
    const res2 = await run(outOfScope.auditId, owner.jar);
    expect(res2.status).toBe(409);
    expect(observedHosts).toEqual([]);

    const wrongTarget = await run(outOfScope.auditId, owner.jar, { targetId: 'missing-target' });
    expect(wrongTarget.status).toBe(404);
  });

  it('returns 401, 403, 404 and 422 per the API contract', async () => {
    const owner = await createOwnerWithMfa('pc-authz');
    const other = await createOwnerWithMfa('pc-other');
    const audit = await createWebsiteAudit(owner);
    const viewer = await inviteMember(harness, owner, 'VIEWER', 'pc-viewer');
    const auditor = await inviteMember(harness, owner, 'AUDITOR', 'pc-auditor');

    expect((await run(audit.auditId)).status).toBe(401);
    expect((await run(audit.auditId, viewer.jar)).status).toBe(403);
    const unassigned = await run(audit.auditId, auditor.jar);
    expect(unassigned.status).toBe(403);
    expect(await errorCode(unassigned)).toBe('FORBIDDEN');
    expect((await run(audit.auditId, other.jar)).status).toBe(404);
    expect((await run(audit.auditId, owner.jar, { targetId: 42 })).status).toBe(422);
    expect(observedHosts).toEqual([]);
  });
});

describe('passive-check network guard (SPEC §7.3)', () => {
  it('refuses hosts that resolve to private, loopback or metadata addresses', async () => {
    const resolveTo = (address: string) => async () => [
      { address, family: address.includes(':') ? 6 : 4 },
    ];
    await expect(resolvePublicAddress('a.example.com', resolveTo('127.0.0.1'))).rejects.toThrow(
      'loopback',
    );
    await expect(
      resolvePublicAddress('a.example.com', resolveTo('169.254.169.254')),
    ).rejects.toThrow('link-local');
    await expect(resolvePublicAddress('a.example.com', resolveTo('fd00::1'))).rejects.toThrow(
      'unique local',
    );
    await expect(
      resolvePublicAddress('a.example.com', async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '10.0.0.5', family: 4 },
      ]),
    ).rejects.toThrow('private');
    await expect(resolvePublicAddress('a.example.com', async () => [])).rejects.toThrow(
      'no DNS records',
    );
    await expect(
      resolvePublicAddress('a.example.com', async () => {
        throw new Error('ENOTFOUND');
      }),
    ).rejects.toThrow('DNS lookup');
    await expect(
      resolvePublicAddress('a.example.com', resolveTo('93.184.216.34')),
    ).resolves.toEqual({ address: '93.184.216.34', family: 4 });
  });

  it('never sends a request to a refused host or an out-of-scope redirect target', async () => {
    const requested: string[] = [];
    const network = createPassiveCheckNetwork({
      resolve: async (host) =>
        host === 'internal.example.com'
          ? [{ address: '10.1.1.1', family: 4 }]
          : [{ address: '93.184.216.34', family: 4 }],
      tlsInspect: async () => {
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' });
      },
      get: async ({ url }) => {
        requested.push(url.toString());
        const isHome = url.pathname === '/' && url.protocol === 'https:';
        const location =
          url.hostname === 'www.example.com' && isHome
            ? 'https://internal.example.com/'
            : isHome
              ? 'https://evil.example.org/'
              : undefined;
        return {
          url: url.toString(),
          status: location ? 302 : 404,
          headers: (location ? { location } : {}) as Record<string, string>,
          setCookies: [],
          bodyPrefix: '',
          bodyBytes: 0,
          truncated: false,
        };
      },
    });
    const scope = { inScope: ['*.example.com'] };

    await expect(network.observeHost('internal.example.com', scope)).rejects.toThrow('private');
    await expect(network.observeHost('evil.example.org', scope)).rejects.toThrow(
      'not in the audit scope',
    );
    expect(requested).toEqual([]);

    const app = await network.observeHost('app.example.com', scope);
    expect(app.homePage.ok && app.homePage.value.redirectStopped).toContain('not in scope');
    expect(requested).not.toContain('https://evil.example.org/');

    requested.length = 0;
    const www = await network.observeHost('www.example.com', scope);
    expect(www.homePage.ok && www.homePage.value.redirectStopped).toContain('private');
    expect(requested.some((u) => u.includes('internal.example.com'))).toBe(false);
    expect(www.tls.ok).toBe(false);
  });
});
