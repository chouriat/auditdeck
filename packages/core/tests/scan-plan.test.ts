import { describe, expect, it } from 'vitest';

import {
  isAddressInSourceIps,
  isUrlInScanPlan,
  planScan,
  resolveScanScope,
  SCAN_END_REASON_META,
  scanEndMessage,
  scanKeyToPem,
  ScanEndReasonValues,
  StartScanInputSchema,
  type ScanBlockerCode,
  type ScanPlanInput,
} from '../src/index.js';

const NOW = new Date('2026-06-10T10:00:00Z'); // a Wednesday, 12:00 in Amsterdam

const ready: ScanPlanInput = {
  access: { configured: true, organizationAllowed: true },
  signedTermsRequired: true,
  termsSigned: true,
  auditStatus: 'IN_PROGRESS',
  automatedScanning: { kinds: ['KNOWN_VULNERABILITIES', 'OPEN_PORTS'], maxRequestsPerSecond: 10 },
  scope: {
    inScope: ['app.example.com'],
    outOfScope: [],
    windowStart: '2026-06-01',
    windowEnd: '2026-06-30',
  },
  sourceIps: ['198.51.100.7'],
  scanSourceIp: '198.51.100.7',
  target: { type: 'WEBSITE', urls: ['https://app.example.com/start'] },
  kind: 'KNOWN_VULNERABILITIES',
};

const scope = { ...ready.scope!, inScope: ready.scope!.inScope };

describe('Task 11.2: planScan', () => {
  it('returns hosts, ports, speed and deadline when everything is agreed', () => {
    const plan = planScan(ready, NOW);
    expect(plan).toMatchObject({
      ready: true,
      requestsPerSecond: 10,
      deadline: new Date('2026-06-10T14:00:00Z'),
      deadlineReason: 'time_limit',
      hosts: [
        {
          host: 'app.example.com',
          ports: [80, 443],
          urls: ['https://app.example.com/start'],
          allPortsInScope: true,
        },
      ],
    });
  });

  const blockers: readonly [ScanBlockerCode, Partial<ScanPlanInput>][] = [
    ['not_configured', { access: { configured: false, organizationAllowed: true } }],
    ['organization_not_allowed', { access: { configured: true, organizationAllowed: false } }],
    ['terms_not_required', { signedTermsRequired: false }],
    ['terms_not_signed', { termsSigned: false }],
    ['audit_not_in_progress', { auditStatus: 'DRAFT' }],
    ['audit_not_in_progress', { auditStatus: 'IN_REVIEW' }],
    ['kind_not_permitted', { kind: 'WEBSITE_ACTIVE' }],
    ['kind_not_permitted', { automatedScanning: undefined }],
    [
      'kind_not_permitted',
      {
        kind: 'WEBSITE_PASSIVE',
        signedIn: true,
        automatedScanning: { kinds: ['WEBSITE_PASSIVE'], maxRequestsPerSecond: 10 },
      },
    ],
    ['window_missing', { scope: null }],
    ['window_missing', { scope: { ...scope, windowStart: undefined } }],
    ['window_missing', { scope: { ...scope, windowEnd: undefined } }],
    ['window_not_started', { scope: { ...scope, windowStart: '2026-06-11' } }],
    ['window_ended', { scope: { ...scope, windowEnd: '2026-06-09' } }],
    [
      'outside_hours',
      {
        automatedScanning: {
          kinds: ['KNOWN_VULNERABILITIES'],
          maxRequestsPerSecond: 10,
          hours: { timeZone: 'Europe/Amsterdam', days: ['WED'], from: '13:00', to: '17:00' },
        },
      },
    ],
    ['source_address_not_signed', { scanSourceIp: undefined }],
    ['source_address_not_signed', { sourceIps: ['198.51.100.8'] }],
    ['target_not_in_audit', { target: null }],
    ['target_type', { target: { type: 'MOBILE_ANDROID', urls: ['https://app.example.com'] } }],
    ['target_not_in_scope', { target: { type: 'WEBSITE', urls: ['https://other.example.com'] } }],
    ['target_not_in_scope', { target: { type: 'WEBSITE', urls: [] } }],
  ];
  it.each(blockers)('blocks with %s', (blocker, change) => {
    const plan = planScan({ ...ready, ...change }, NOW);
    expect(plan).toMatchObject({ ready: false, blocker });
    expect(plan.ready ? '' : plan.message).toMatch(/\.$/);
  });

  it('skips only the organization check on the scan server', () => {
    expect(planScan({ ...ready, access: null }, NOW).ready).toBe(true);
    expect(planScan({ ...ready, access: null, termsSigned: false }, NOW).ready).toBe(false);
  });

  it('ends at the earliest of four hours, the last testing date and the closing hour', () => {
    const lateInWindow = new Date('2026-06-30T22:30:00Z');
    expect(planScan(ready, lateInWindow)).toMatchObject({ deadlineReason: 'window_closed' });

    const withHours = {
      ...ready,
      automatedScanning: {
        kinds: ['KNOWN_VULNERABILITIES' as const],
        maxRequestsPerSecond: 10,
        hours: {
          timeZone: 'Europe/Amsterdam',
          days: ['WED' as const],
          from: '09:00',
          to: '13:00',
        },
      },
    };
    expect(planScan(withHours, NOW)).toMatchObject({
      deadline: new Date('2026-06-10T11:00:00Z'),
      deadlineReason: 'window_closed',
    });

    // The four hours count from the real start of the run.
    expect(planScan({ ...ready, startedAt: new Date('2026-06-10T08:00:00Z') }, NOW)).toMatchObject({
      deadline: new Date('2026-06-10T12:00:00Z'),
      deadlineReason: 'time_limit',
    });
  });

  it('refuses a port scan when the scope names a port', () => {
    const plan = planScan(
      {
        ...ready,
        kind: 'OPEN_PORTS',
        scope: { ...scope, inScope: ['app.example.com:443'] },
      },
      NOW,
    );
    expect(plan).toMatchObject({ ready: false, blocker: 'target_not_in_scope' });
    expect(planScan({ ...ready, kind: 'OPEN_PORTS' }, NOW).ready).toBe(true);
  });
});

describe('Task 11.2: resolveScanScope reads the scope strictly', () => {
  const resolve = (inScope: string[], urls: string[], outOfScope: string[] = []) =>
    resolveScanScope({ inScope, outOfScope }, urls);

  it('a host line allows ports 80 and 443, plus the port of the target', () => {
    expect(resolve(['app.example.com'], ['https://app.example.com:8443/']).hosts).toEqual([
      {
        host: 'app.example.com',
        ports: [80, 443, 8443],
        urls: ['https://app.example.com:8443/'],
        allPortsInScope: true,
      },
    ]);
    expect(resolve(['*.example.com'], ['a.example.com']).hosts[0]?.host).toBe('a.example.com');
    expect(resolve(['*.example.com'], ['example.com']).hosts).toEqual([]);
  });

  it('a line with a port allows only that port', () => {
    expect(
      resolve(['app.example.com:8443'], ['https://app.example.com:8443', 'https://app.example.com'])
        .hosts,
    ).toEqual([
      {
        host: 'app.example.com',
        ports: [8443],
        urls: ['https://app.example.com:8443/'],
        allPortsInScope: false,
      },
    ]);
    expect(resolve(['app.example.com:8443'], ['https://app.example.com']).refused).toMatchObject([
      { reason: 'port_not_in_scope' },
    ]);
  });

  it('a line with a path cannot be scanned', () => {
    const result = resolve(['example.com/shop'], ['https://example.com/shop']);
    expect(result.hosts).toEqual([]);
    expect(result.refused).toEqual([
      {
        host: 'example.com',
        reason: 'path_only',
        message:
          'The scope covers only part of example.com. Scans cannot be limited to a path, so test it by hand or widen the scope.',
      },
    ]);
  });

  it.each(['app.example.com', 'app.example.com:8443', 'app.example.com/admin', '*.example.com'])(
    'an out-of-scope line %s refuses the whole host',
    (line) => {
      const result = resolve(['app.example.com'], ['https://app.example.com'], [line]);
      expect(result.hosts).toEqual([]);
      expect(result.refused).toMatchObject([{ reason: 'out_of_scope' }]);
    },
  );

  it('returns lines that are not a host for a person to confirm', () => {
    const result = resolve(
      ['app.example.com', 'customer portal'],
      ['https://app.example.com'],
      ['payment system'],
    );
    expect(result.hosts).toHaveLength(1);
    expect(result.unreadableLines).toEqual(['customer portal', 'payment system']);
  });

  it('never returns an address or something that looks like a flag', () => {
    for (const url of [
      'https://-u',
      'https://a;b',
      'https://10.0.0.1',
      'https://u:p@app.example.com',
    ]) {
      expect(resolve(['app.example.com', '10.0.0.1'], [url]).hosts, url).toEqual([]);
    }
  });

  it('covers at most five hosts', () => {
    const urls = [1, 2, 3, 4, 5, 6].map((n) => `https://h${n}.example.com`);
    const result = resolve(['*.example.com'], urls);
    expect(result.hosts).toHaveLength(5);
    expect(result.refused).toMatchObject([{ host: 'h6.example.com', reason: 'host_limit' }]);
  });
});

describe('Task 11.2: small helpers', () => {
  it('matches the scan server address alone or inside a range, and nothing unreadable', () => {
    expect(isAddressInSourceIps('198.51.100.7', ['198.51.100.7'])).toBe(true);
    expect(isAddressInSourceIps('198.51.100.7', ['198.51.100.0/29'])).toBe(true);
    expect(isAddressInSourceIps('198.51.100.9', ['198.51.100.0/29'])).toBe(false);
    expect(isAddressInSourceIps('198.51.100.7', ['office', '198.51.100.0/99', '::1'])).toBe(false);
  });

  it('checks a URL against the approved hosts and ports', () => {
    const urls = ['https://app.example.com/start'];
    const hosts = [{ host: 'app.example.com', ports: [443, 8443], urls, allPortsInScope: false }];
    expect(isUrlInScanPlan('https://app.example.com/me', hosts)).toBe(true);
    expect(isUrlInScanPlan('https://APP.example.com:443/', hosts)).toBe(true);
    for (const url of [
      'http://app.example.com/me',
      'http://app.example.com:443/me',
      'https://app.example.com:8443/me',
      'https://app.example.com.evil.example/me',
      'app.example.com/me',
    ]) {
      expect(isUrlInScanPlan(url, hosts), url).toBe(false);
    }
    expect(isUrlInScanPlan('https://other.example.com/me', hosts)).toBe(false);
  });

  it('reads a key of the scan server from one line of base64 or from a PEM block', () => {
    const pem = `-----BEGIN PUBLIC KEY-----\n${'A'.repeat(64)}\nBBBB\n-----END PUBLIC KEY-----\n`;
    expect(scanKeyToPem(`${'A'.repeat(64)}BBBB`, 'PUBLIC KEY')).toBe(pem);
    expect(scanKeyToPem(pem, 'PUBLIC KEY')).toBe(pem);
    expect(scanKeyToPem(pem.replaceAll('\n', '\\n'), 'PUBLIC KEY')).toBe(pem);
  });

  it('has a plain message for every end reason, also before the start', () => {
    for (const reason of ScanEndReasonValues) {
      expect(SCAN_END_REASON_META[reason].message).toMatch(/\.$/);
      expect(scanEndMessage(reason, true)).toBe(SCAN_END_REASON_META[reason].message);
    }
    expect(scanEndMessage('window_closed', false)).toContain('before the scan could start');
    // A person's stop and changed terms never keep results.
    expect(SCAN_END_REASON_META.stopped_by_person.keepsResults).toBe(false);
    expect(SCAN_END_REASON_META.terms_changed.keepsResults).toBe(false);
  });

  it('needs an extra confirmation for forms and for a signed-in test account', () => {
    const base = { targetId: 't', kind: 'WEBSITE_ACTIVE', confirmedTerms: true };
    const signedIn = {
      headerName: 'Cookie',
      headerValue: 'session=abcdef',
      checkUrl: 'https://app.example.com/me',
      checkText: 'Sign out',
    };
    const ok = (input: unknown) => StartScanInputSchema.safeParse(input).success;
    expect(ok({ targetId: 't', kind: 'KNOWN_VULNERABILITIES' })).toBe(false);
    expect(ok(base)).toBe(false);
    expect(ok({ ...base, confirmedFormSubmission: true })).toBe(true);
    expect(ok({ ...base, confirmedFormSubmission: true, signedIn })).toBe(false);
    expect(
      ok({ ...base, confirmedFormSubmission: true, signedIn, confirmedTestAccount: true }),
    ).toBe(true);
    expect(ok({ ...base, kind: 'OPEN_PORTS', signedIn })).toBe(false);
    expect(ok({ ...base, kind: 'SIGNED_IN' })).toBe(false);
  });
});
