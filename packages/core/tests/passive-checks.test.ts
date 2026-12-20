import { describe, expect, it } from 'vitest';

import {
  PASSIVE_CHECK_ITEM_KEYS,
  RunPassiveChecksInputSchema,
  buildPassiveCheckEvidenceDocument,
  classifyIpAddress,
  collectPassiveCheckHosts,
  evaluatePassiveHostObservation,
  evaluateScopeWindow,
  groupPassiveResultsByItem,
  isHostInScope,
  isPublicIpAddress,
  normalizeHostname,
  parseIpv4,
  parseIpv6,
  parseRedirectLocation,
  parseScopeHostPattern,
  parseSetCookieAttributes,
  type PassiveHostObservation,
  type PassiveHttpResponse,
  type PassiveTlsObservation,
} from '../src/index.js';

const NOW = new Date('2026-12-20T12:00:00.000Z');

function response(overrides: Partial<PassiveHttpResponse> = {}): PassiveHttpResponse {
  return {
    url: 'https://app.example.com/',
    status: 200,
    headers: {},
    setCookies: [],
    bodyPrefix: '',
    bodyBytes: 0,
    truncated: false,
    ...overrides,
  };
}

function goodObservation(): PassiveHostObservation {
  return {
    host: 'app.example.com',
    address: '93.184.216.34',
    tls: {
      ok: true,
      value: {
        protocol: 'TLSv1.3',
        authorized: true,
        authorizationError: null,
        validFrom: '2026-10-01T00:00:00.000Z',
        validTo: '2027-03-01T00:00:00.000Z',
        subject: 'app.example.com',
        issuer: 'Example CA',
      },
    },
    httpRedirect: {
      ok: true,
      value: response({
        url: 'http://app.example.com/',
        status: 301,
        headers: { location: 'https://app.example.com/' },
      }),
    },
    homePage: {
      ok: true,
      value: {
        chain: ['https://app.example.com/'],
        redirectStopped: null,
        response: response({
          headers: {
            'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
            'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'strict-origin-when-cross-origin',
            'permissions-policy': 'camera=()',
          },
          setCookies: ['sid=secret-value; Path=/; Secure; HttpOnly; SameSite=Lax'],
        }),
      },
    },
    securityTxt: {
      ok: true,
      value: response({
        url: 'https://app.example.com/.well-known/security.txt',
        headers: { 'content-type': 'text/plain; charset=utf-8' },
        bodyPrefix: 'Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00.000Z\n',
      }),
    },
    exposedFiles: {
      '/.git/HEAD': { ok: true, value: response({ status: 404 }) },
      '/.env': {
        ok: true,
        value: response({
          status: 200,
          headers: { 'content-type': 'text/html' },
          bodyPrefix: '<html>',
        }),
      },
    },
  };
}

describe('IP address guard (SPEC §7.3)', () => {
  it.each([
    ['127.0.0.1', 'loopback'],
    ['10.1.2.3', 'private'],
    ['172.20.0.1', 'private'],
    ['192.168.1.1', 'private'],
    ['169.254.169.254', 'link-local'],
    ['100.64.0.1', 'carrier-grade'],
    ['0.0.0.0', 'unspecified'],
    ['224.0.0.1', 'multicast'],
    ['255.255.255.255', 'reserved'],
    ['198.18.0.1', 'benchmarking'],
    ['192.0.2.10', 'documentation'],
    ['::1', 'loopback'],
    ['::', 'unspecified'],
    ['fe80::1', 'link-local'],
    ['fe80::1%eth0', 'link-local'],
    ['fd00:ec2::254', 'unique local'],
    ['fc00::1', 'unique local'],
    ['ff02::1', 'multicast'],
    ['::ffff:127.0.0.1', 'loopback'],
    ['::ffff:7f00:1', 'loopback'],
    ['::ffff:169.254.169.254', 'link-local'],
    ['64:ff9b::a00:1', 'non-global'],
    ['2001:db8::1', 'documentation'],
    ['2002:a00:1::1', '6to4'],
    ['2001:0::1', 'IETF'],
    ['::127.0.0.1', 'non-global'],
    ['not-an-ip', 'not an IP'],
    ['1.2.3', 'not an IP'],
    ['01.2.3.4', 'not an IP'],
  ])('refuses %s', (address, reason) => {
    const verdict = classifyIpAddress(address);
    expect(verdict.allowed).toBe(false);
    if (!verdict.allowed) {
      expect(verdict.reason).toContain(reason);
    }
  });

  it.each([
    ['93.184.216.34', 4],
    ['8.8.8.8', 4],
    ['172.32.0.1', 4],
    ['2606:4700:4700::1111', 6],
    ['[2a00:1450:4007:80e::200e]', 6],
    ['::ffff:8.8.8.8', 4],
  ])('allows public address %s', (address, family) => {
    expect(classifyIpAddress(address)).toEqual({ allowed: true, family });
    expect(isPublicIpAddress(address)).toBe(true);
  });

  it('parses IPv4 and IPv6 forms', () => {
    expect(parseIpv4('1.2.3.4')).toEqual([1, 2, 3, 4]);
    expect(parseIpv4('256.1.1.1')).toBeNull();
    expect(parseIpv6('1:2:3:4:5:6:7:8')).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(parseIpv6('::ffff:1.2.3.4')).toEqual([0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304]);
    expect(parseIpv6('1::2::3')).toBeNull();
    expect(parseIpv6('1:2:3:4:5:6:7:8:9')).toBeNull();
    expect(parseIpv6('1:2:3:4::5:6:7:8')).toBeNull();
    expect(parseIpv6('12345::')).toBeNull();
    expect(parseIpv6('')).toBeNull();
    expect(parseIpv6('1.2.3.4')).toBeNull();
  });
});

describe('scope gate', () => {
  const scope = {
    inScope: [
      'https://app.example.com/login',
      '*.api.example.com',
      'shop.example.org:8443',
      'All staff laptops',
    ],
    outOfScope: ['legacy.api.example.com'],
  };

  it('parses scope lines', () => {
    expect(parseScopeHostPattern('https://user@App.Example.com:443/x?y')).toEqual({
      host: 'app.example.com',
      wildcard: false,
    });
    expect(parseScopeHostPattern('*.example.com')).toEqual({ host: 'example.com', wildcard: true });
    expect(parseScopeHostPattern('All staff laptops')).toBeNull();
    expect(parseScopeHostPattern('')).toBeNull();
    expect(normalizeHostname('Example.COM.')).toBe('example.com');
    expect(normalizeHostname('localhost')).toBeNull();
    expect(normalizeHostname('-bad.example.com')).toBeNull();
  });

  it('matches exact hosts and wildcards, honouring out-of-scope lines', () => {
    expect(isHostInScope('app.example.com', scope)).toBe(true);
    expect(isHostInScope('APP.example.com.', scope)).toBe(true);
    expect(isHostInScope('v1.api.example.com', scope)).toBe(true);
    expect(isHostInScope('api.example.com', scope)).toBe(false);
    expect(isHostInScope('legacy.api.example.com', scope)).toBe(false);
    expect(isHostInScope('shop.example.org', scope)).toBe(true);
    expect(isHostInScope('evil.com', scope)).toBe(false);
    expect(isHostInScope('app.example.com.evil.com', scope)).toBe(false);
    expect(isHostInScope('127.0.0.1', scope)).toBe(false);
  });

  it('checks the testing window', () => {
    expect(evaluateScopeWindow({ inScope: ['a.com'] }, NOW)).toEqual({ open: true });
    expect(
      evaluateScopeWindow(
        { inScope: ['a.com'], windowStart: '2026-12-20', windowEnd: '2026-12-20' },
        NOW,
      ),
    ).toEqual({ open: true });
    expect(evaluateScopeWindow({ inScope: ['a.com'], windowStart: '2026-12-21' }, NOW)).toEqual({
      open: false,
      reason: 'not_started',
    });
    expect(
      evaluateScopeWindow({ inScope: ['a.com'], windowEnd: '2026-12-19T23:00:00.000Z' }, NOW),
    ).toEqual({ open: false, reason: 'ended' });
  });

  it('collects hosts from web targets only', () => {
    expect(
      collectPassiveCheckHosts([
        {
          type: 'WEBSITE',
          identifiers: {
            urls: ['https://app.example.com/', 'https://APP.example.com/x'],
            domains: ['example.com', '*.cdn.example.com'],
          },
        },
        { type: 'WEB_API', identifiers: { apiBaseUrls: ['https://api.example.com/v1'] } },
        { type: 'MOBILE_IOS', identifiers: { urls: ['https://apps.apple.com/app/1'] } },
      ]),
    ).toEqual(['app.example.com', 'example.com', 'api.example.com']);
  });
});

describe('evaluation of observations', () => {
  it('reports a well-configured host as ok, never as a pass', () => {
    const results = evaluatePassiveHostObservation(goodObservation(), NOW);
    expect(results.map((r) => r.outcome)).toEqual(new Array(results.length).fill('ok'));
    expect(new Set(results.map((r) => r.itemKey))).toEqual(
      new Set(Object.values(PASSIVE_CHECK_ITEM_KEYS)),
    );
    const cookies = results.find((r) => r.checkId === 'cookies.flags')!;
    expect(JSON.stringify(cookies.details)).not.toContain('secret-value');
  });

  it('flags missing headers, weak cookies, bad TLS and exposed files', () => {
    const observation: PassiveHostObservation = {
      ...goodObservation(),
      tls: {
        ok: true,
        value: {
          protocol: 'TLSv1.1',
          authorized: true,
          authorizationError: null,
          validFrom: null,
          validTo: '2027-01-05T00:00:00.000Z',
          subject: null,
          issuer: null,
        },
      },
      httpRedirect: { ok: true, value: response({ status: 200 }) },
      homePage: {
        ok: true,
        value: {
          chain: ['https://app.example.com/'],
          redirectStopped: null,
          response: response({
            headers: {
              'strict-transport-security': 'max-age=300',
              'content-security-policy': "script-src 'self' 'unsafe-inline'",
              'x-frame-options': 'ALLOW-FROM https://x',
              'referrer-policy': 'unsafe-url',
            },
            setCookies: ['sid=abc; Path=/', '=nameless', 'pref=1; Secure; HttpOnly; SameSite=None'],
          }),
        },
      },
      securityTxt: { ok: true, value: response({ status: 404 }) },
      exposedFiles: {
        '/.git/HEAD': {
          ok: true,
          value: response({
            status: 200,
            headers: { 'content-type': 'text/plain' },
            bodyPrefix: 'ref: refs/heads/main\n',
          }),
        },
        '/.env': {
          ok: true,
          value: response({
            status: 200,
            headers: { 'content-type': 'text/plain' },
            bodyPrefix: 'DB_PASSWORD=hunter2\n',
          }),
        },
      },
    };
    const results = evaluatePassiveHostObservation(observation, NOW);
    const byId = Object.fromEntries(results.map((r) => [r.checkId, r]));
    expect(byId['tls.certificate']!.outcome).toBe('issue');
    expect(byId['tls.certificate']!.summary).toContain('expires in 15 days');
    expect(byId['tls.version']!.outcome).toBe('issue');
    expect(byId['http.redirect']!.outcome).toBe('issue');
    expect(byId['headers.hsts']!.outcome).toBe('issue');
    expect(byId['headers.csp']!.summary).toContain('unsafe-inline');
    expect(byId['headers.nosniff']!.outcome).toBe('issue');
    expect(byId['headers.framing']!.outcome).toBe('issue');
    expect(byId['headers.referrer']!.summary).toContain('unsafe-url');
    expect(byId['headers.permissions']!.outcome).toBe('issue');
    expect(byId['cookies.flags']!.summary).toContain('2 of 2 cookies');
    expect(byId['security-txt']!.outcome).toBe('issue');
    expect(byId['exposed-files']!.outcome).toBe('issue');
    expect(byId['exposed-files']!.summary).toContain('/.git/HEAD and /.env');
    expect(JSON.stringify(results)).not.toContain('hunter2');
  });

  it('handles expired and untrusted certificates, missing HSTS and CSP', () => {
    const base = goodObservation();
    const untrusted = evaluatePassiveHostObservation(
      {
        ...base,
        tls: {
          ok: true,
          value: {
            ...(base.tls as { ok: true; value: PassiveTlsObservation }).value,
            authorized: false,
            authorizationError: 'SELF_SIGNED',
          } as never,
        },
        homePage: {
          ok: true,
          value: {
            chain: [],
            redirectStopped: null,
            response: response({ headers: { 'x-frame-options': 'DENY' } }),
          },
        },
      },
      NOW,
    );
    const byId = Object.fromEntries(untrusted.map((r) => [r.checkId, r]));
    expect(byId['tls.certificate']!.summary).toContain('SELF_SIGNED');
    expect(byId['headers.hsts']!.summary).toContain('missing');
    expect(byId['headers.csp']!.summary).toContain('No CSP');
    expect(byId['headers.framing']!.outcome).toBe('ok');
    expect(byId['cookies.flags']!.outcome).toBe('ok');

    const expired = evaluatePassiveHostObservation(
      {
        ...base,
        tls: {
          ok: true,
          value: {
            ...(base.tls as { ok: true; value: PassiveTlsObservation }).value,
            validTo: '2026-01-01T00:00:00.000Z',
          } as never,
        },
      },
      NOW,
    );
    expect(expired.find((r) => r.checkId === 'tls.certificate')!.summary).toContain('expired');
  });

  it('reports network errors as errors and a closed port 80 as fine', () => {
    const refused = {
      ok: false as const,
      error: 'connection_refused' as const,
      message: 'refused',
    };
    const timeout = {
      ok: false as const,
      error: 'timeout' as const,
      message: 'timed out after 10 s',
    };
    const results = evaluatePassiveHostObservation(
      {
        ...goodObservation(),
        tls: timeout,
        httpRedirect: refused,
        homePage: timeout,
        securityTxt: timeout,
        exposedFiles: { '/.git/HEAD': timeout, '/.env': timeout },
      },
      NOW,
    );
    const byId = Object.fromEntries(results.map((r) => [r.checkId, r]));
    expect(byId['http.redirect']!.outcome).toBe('ok');
    expect(byId['tls.certificate']!.outcome).toBe('error');
    expect(byId['headers.csp']!.summary).toContain('timed out');
    expect(byId['exposed-files']!.outcome).toBe('error');
  });

  it('checks security.txt details', () => {
    const run = (bodyPrefix: string, contentType = 'text/plain') =>
      evaluatePassiveHostObservation(
        {
          ...goodObservation(),
          securityTxt: {
            ok: true,
            value: response({ headers: { 'content-type': contentType }, bodyPrefix }),
          },
        },
        NOW,
      ).find((r) => r.checkId === 'security-txt')!;
    expect(run('Contact: a@b.c\n').summary).toContain('no Expires');
    expect(run('Contact: a@b.c\nExpires: 2020-01-01T00:00:00Z').summary).toContain('expired');
    expect(run('<html>', 'text/html').outcome).toBe('issue');
  });

  it('parses redirect locations and cookie attributes', () => {
    expect(parseRedirectLocation(null)).toBeNull();
    expect(parseRedirectLocation('HTTPS://A.com/x')).toEqual({
      scheme: 'https',
      authority: 'a.com',
    });
    expect(parseRedirectLocation('//a.com/x')).toEqual({ scheme: 'http', authority: 'a.com' });
    expect(parseRedirectLocation('/login')).toEqual({ scheme: 'http', authority: null });
    expect(parseSetCookieAttributes('a=b; secure; HTTPONLY; samesite=Strict')).toEqual({
      name: 'a',
      secure: true,
      httpOnly: true,
      sameSite: 'Strict',
    });
    expect(parseSetCookieAttributes('novalue')).toBeNull();
  });

  it('builds one evidence document per item', () => {
    const results = evaluatePassiveHostObservation(goodObservation(), NOW);
    const grouped = groupPassiveResultsByItem(results);
    const headers = grouped.get('SC-04')!;
    expect(headers).toHaveLength(5);
    const doc = buildPassiveCheckEvidenceDocument({
      itemKey: 'SC-04',
      ranAt: NOW,
      results: headers,
      refusedHosts: [{ host: 'internal.example.com', reason: 'private network address' }],
    });
    expect(doc.counts).toEqual({ ok: 5, issue: 0, error: 0 });
    expect(doc.ranAt).toBe(NOW.toISOString());
    expect(doc.refusedHosts).toHaveLength(1);
    expect(
      buildPassiveCheckEvidenceDocument({ itemKey: 'X', ranAt: NOW, results: [] }).refusedHosts,
    ).toEqual([]);
  });

  it('validates the run input', () => {
    expect(RunPassiveChecksInputSchema.parse({})).toEqual({});
    expect(RunPassiveChecksInputSchema.safeParse({ targetId: '' }).success).toBe(false);
    expect(RunPassiveChecksInputSchema.safeParse({ extra: 1 }).success).toBe(false);
  });
});
