/**
 * Passive checks (FR-80, PLAN 8.1): pure rules for the SSRF guard, the scope gate and the
 * evaluation of what the network layer observed. Nothing here touches the network; the web
 * server's passive-check runner collects observations and hands them to these functions.
 *
 * Results only ever pre-fill checklist items as `NEEDS_REVIEW`, never `PASS` (FR-80).
 */
import { z } from 'zod';

import type { TargetType } from './enums.js';

export const PASSIVE_CHECK_LIMITS = Object.freeze({
  /** Per-request timeout (SPEC §7.3). */
  timeoutMs: 10_000,
  /** Maximum response body read per request (SPEC §7.3). */
  maxResponseBytes: 1_048_576,
  /** Redirects followed on the HTTPS home page, each re-checked against scope and IP ranges. */
  maxRedirects: 3,
  /** Hosts checked in one run. */
  maxHostsPerRun: 5,
  /** Certificates that expire within this many days are reported. */
  certificateExpiryWarningDays: 30,
  /** HSTS max-age below one year is reported (OWASP HSTS cheat sheet). */
  hstsMinMaxAgeSeconds: 31_536_000,
});

/** Target types the passive checks support (FR-80). */
export const PASSIVE_CHECK_TARGET_TYPES: readonly TargetType[] = Object.freeze([
  'WEBSITE',
  'WEB_API',
] as const);

/** Checklist items of the system web template that passive checks pre-fill. */
export const PASSIVE_CHECK_ITEM_KEYS = Object.freeze({
  securityTxt: 'IG-06',
  https: 'SC-01',
  tlsVersion: 'SC-02',
  hsts: 'SC-03',
  securityHeaders: 'SC-04',
  cookies: 'SC-05',
  exposedFiles: 'EH-05',
});

export const PASSIVE_CHECK_EXPOSED_FILE_PATHS = Object.freeze(['/.git/HEAD', '/.env'] as const);
export type PassiveCheckExposedFilePath = (typeof PASSIVE_CHECK_EXPOSED_FILE_PATHS)[number];

// ---------------------------------------------------------------- IP address guard

export type IpAddressVerdict =
  | { readonly allowed: true; readonly family: 4 | 6 }
  | { readonly allowed: false; readonly reason: string };

/** Parses dotted-quad IPv4 (no octal, no shorthand). */
export function parseIpv4(address: string): readonly [number, number, number, number] | null {
  const parts = address.split('.');
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      return null;
    }
    const value = Number(part);
    if (value > 255) {
      return null;
    }
    octets.push(value);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

/** Parses IPv6 into eight 16-bit groups. Accepts `::` compression and a trailing IPv4 part. */
export function parseIpv6(address: string): readonly number[] | null {
  let text = address.trim().toLowerCase();
  if (text.startsWith('[') && text.endsWith(']')) {
    text = text.slice(1, -1);
  }
  // Zone ids (fe80::1%eth0) only appear on link-local addresses, which are refused anyway.
  const zoneIndex = text.indexOf('%');
  if (zoneIndex !== -1) {
    text = text.slice(0, zoneIndex);
  }
  if (text.length === 0 || !/^[0-9a-f:.]+$/.test(text)) {
    return null;
  }

  let tail: number[] = [];
  const lastColon = text.lastIndexOf(':');
  if (text.includes('.')) {
    const v4 = parseIpv4(text.slice(lastColon + 1));
    if (!v4 || lastColon === -1) {
      return null;
    }
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    text = text.slice(0, lastColon + 1);
    // "::1.2.3.4" keeps its "::"; "64:ff9b:1.2.3.4" drops the single separator.
    if (!text.endsWith('::')) {
      text = text.slice(0, -1);
    }
  }

  const doubleColonCount = text.split('::').length - 1;
  if (doubleColonCount > 1) {
    return null;
  }

  const parseGroups = (segment: string): number[] | null => {
    if (segment.length === 0) {
      return [];
    }
    const groups: number[] = [];
    for (const group of segment.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) {
        return null;
      }
      groups.push(parseInt(group, 16));
    }
    return groups;
  };

  const wanted = 8 - tail.length;
  if (doubleColonCount === 1) {
    const [headText = '', tailText = ''] = text.split('::');
    const head = parseGroups(headText);
    const rest = parseGroups(tailText);
    if (!head || !rest || head.length + rest.length >= wanted) {
      return null;
    }
    const zeros = new Array<number>(wanted - head.length - rest.length).fill(0);
    return [...head, ...zeros, ...rest, ...tail];
  }

  const groups = parseGroups(text);
  if (!groups || groups.length !== wanted) {
    return null;
  }
  return [...groups, ...tail];
}

const BLOCKED_IPV4_RANGES: readonly (readonly [string, number, string])[] = Object.freeze([
  ['0.0.0.0', 8, 'unspecified ("this network")'],
  ['10.0.0.0', 8, 'private network'],
  ['100.64.0.0', 10, 'carrier-grade NAT'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local (cloud metadata)'],
  ['172.16.0.0', 12, 'private network'],
  ['192.0.0.0', 24, 'IETF protocol assignments'],
  ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, '6to4 relay'],
  ['192.168.0.0', 16, 'private network'],
  ['198.18.0.0', 15, 'benchmarking'],
  ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved'],
]);

function ipv4ToNumber(octets: readonly number[]): number {
  return ((octets[0]! << 24) >>> 0) + (octets[1]! << 16) + (octets[2]! << 8) + octets[3]!;
}

function classifyIpv4(octets: readonly [number, number, number, number]): IpAddressVerdict {
  const value = ipv4ToNumber(octets);
  for (const [base, prefix, label] of BLOCKED_IPV4_RANGES) {
    const baseValue = ipv4ToNumber(parseIpv4(base)!);
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    if ((value & mask) >>> 0 === (baseValue & mask) >>> 0) {
      return { allowed: false, reason: `${label} address` };
    }
  }
  return { allowed: true, family: 4 };
}

function ipv6HasPrefix(groups: readonly number[], prefixGroups: readonly number[], bits: number) {
  let remaining = bits;
  for (let i = 0; i < prefixGroups.length && remaining > 0; i += 1) {
    const take = Math.min(16, remaining);
    const mask = (0xffff << (16 - take)) & 0xffff;
    if ((groups[i]! & mask) !== (prefixGroups[i]! & mask)) {
      return false;
    }
    remaining -= take;
  }
  return true;
}

const BLOCKED_IPV6_PREFIXES: readonly (readonly [readonly number[], number, string])[] =
  Object.freeze([
    [[0x2001, 0x0000], 23, 'IETF protocol assignments (Teredo and others)'],
    [[0x2001, 0x0db8], 32, 'documentation'],
    [[0x2002], 16, '6to4'],
    [[0x3fff], 20, 'documentation'],
  ]);

function classifyIpv6(groups: readonly number[]): IpAddressVerdict {
  const allZeroHead = groups.slice(0, 5).every((g) => g === 0);
  if (allZeroHead && groups[5] === 0xffff) {
    // IPv4-mapped: judge the embedded IPv4 address.
    const v4: [number, number, number, number] = [
      groups[6]! >> 8,
      groups[6]! & 0xff,
      groups[7]! >> 8,
      groups[7]! & 0xff,
    ];
    return classifyIpv4(v4);
  }
  if (groups.every((g) => g === 0)) {
    return { allowed: false, reason: 'unspecified address' };
  }
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) {
    return { allowed: false, reason: 'loopback address' };
  }
  // Only global unicast (2000::/3) is reachable on the public internet; this also refuses
  // NAT64 (64:ff9b::/96) and discard-only (100::/64) addresses.
  if ((groups[0]! & 0xe000) !== 0x2000) {
    const first = groups[0]!;
    if ((first & 0xfe00) === 0xfc00) {
      return { allowed: false, reason: 'unique local (private) address' };
    }
    if ((first & 0xffc0) === 0xfe80) {
      return { allowed: false, reason: 'link-local address' };
    }
    if ((first & 0xff00) === 0xff00) {
      return { allowed: false, reason: 'multicast address' };
    }
    return { allowed: false, reason: 'non-global address' };
  }
  for (const [prefix, bits, label] of BLOCKED_IPV6_PREFIXES) {
    if (ipv6HasPrefix(groups, prefix, bits)) {
      return { allowed: false, reason: `${label} address` };
    }
  }
  return { allowed: true, family: 6 };
}

/**
 * SSRF guard (SPEC §7.3): allows only public unicast addresses. Refuses private, loopback,
 * link-local (including cloud metadata), CGNAT, multicast, reserved and documentation ranges for
 * IPv4 and IPv6, and IPv4 addresses hidden in IPv4-mapped IPv6.
 */
export function classifyIpAddress(address: string): IpAddressVerdict {
  const v4 = parseIpv4(address.trim());
  if (v4) {
    return classifyIpv4(v4);
  }
  const v6 = parseIpv6(address);
  if (v6) {
    return classifyIpv6(v6);
  }
  return { allowed: false, reason: 'not an IP address' };
}

export function isPublicIpAddress(address: string): boolean {
  return classifyIpAddress(address).allowed;
}

// ---------------------------------------------------------------- Scope gate

const HOSTNAME_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** Lower-cases, trims and validates a DNS host name. Returns null for anything else. */
export function normalizeHostname(raw: string): string | null {
  let host = raw.trim().toLowerCase();
  if (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  return HOSTNAME_PATTERN.test(host) ? host : null;
}

export interface ScopeHostPattern {
  readonly host: string;
  /** `*.example.com` matches sub-domains of example.com, not example.com itself. */
  readonly wildcard: boolean;
}

/**
 * Reads one scope line (`https://app.example.com/path`, `app.example.com`, `*.example.com`,
 * `app.example.com:8443`). Free-text lines that name no host return null and never match.
 */
export function parseScopeHostPattern(entry: string): ScopeHostPattern | null {
  let text = entry.trim().toLowerCase();
  if (text.length === 0 || /\s/.test(text)) {
    return null;
  }
  const schemeMatch = /^[a-z][a-z0-9+.-]*:\/\//.exec(text);
  if (schemeMatch) {
    text = text.slice(schemeMatch[0].length);
  }
  text = text.split(/[/?#]/)[0] ?? '';
  const at = text.lastIndexOf('@');
  if (at !== -1) {
    text = text.slice(at + 1);
  }
  text = text.replace(/:\d{1,5}$/, '');

  let wildcard = false;
  if (text.startsWith('*.')) {
    wildcard = true;
    text = text.slice(2);
  }
  const host = normalizeHostname(text);
  return host ? { host, wildcard } : null;
}

function matchesPattern(host: string, pattern: ScopeHostPattern): boolean {
  if (pattern.wildcard) {
    return host.endsWith(`.${pattern.host}`);
  }
  return host === pattern.host;
}

export interface PassiveCheckScope {
  readonly inScope: readonly string[];
  readonly outOfScope?: readonly string[] | undefined;
  readonly windowStart?: string | undefined;
  readonly windowEnd?: string | undefined;
}

/** True when `host` matches an in-scope line and no out-of-scope line (SPEC §7.3). */
export function isHostInScope(host: string, scope: PassiveCheckScope): boolean {
  const normalized = normalizeHostname(host);
  if (!normalized) {
    return false;
  }
  const patterns = (lines: readonly string[] | undefined) =>
    (lines ?? []).map(parseScopeHostPattern).filter((p): p is ScopeHostPattern => p !== null);
  const included = patterns(scope.inScope).some((p) => matchesPattern(normalized, p));
  if (!included) {
    return false;
  }
  return !patterns(scope.outOfScope).some((p) => matchesPattern(normalized, p));
}

export function parseWindowBoundary(value: string, edge: 'start' | 'end'): number {
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return Date.parse(edge === 'start' ? `${value}T00:00:00.000Z` : `${value}T23:59:59.999Z`);
  }
  return Date.parse(value);
}

export type ScopeWindowVerdict =
  { readonly open: true } | { readonly open: false; readonly reason: 'not_started' | 'ended' };

/** Checks the testing window recorded with the scope. No window means no time limit. */
export function evaluateScopeWindow(scope: PassiveCheckScope, now: Date): ScopeWindowVerdict {
  const nowMs = now.getTime();
  if (scope.windowStart) {
    const start = parseWindowBoundary(scope.windowStart, 'start');
    if (Number.isFinite(start) && nowMs < start) {
      return { open: false, reason: 'not_started' };
    }
  }
  if (scope.windowEnd) {
    const end = parseWindowBoundary(scope.windowEnd, 'end');
    if (Number.isFinite(end) && nowMs > end) {
      return { open: false, reason: 'ended' };
    }
  }
  return { open: true };
}

export interface PassiveCheckTargetInput {
  readonly type: TargetType;
  readonly identifiers: {
    readonly urls?: readonly string[] | undefined;
    readonly apiBaseUrls?: readonly string[] | undefined;
    readonly domains?: readonly string[] | undefined;
  };
}

/** Host names of the audit's web targets (URLs, API base URLs and domains), de-duplicated. */
export function collectPassiveCheckHosts(targets: readonly PassiveCheckTargetInput[]): string[] {
  const hosts = new Set<string>();
  for (const target of targets) {
    if (!PASSIVE_CHECK_TARGET_TYPES.includes(target.type)) {
      continue;
    }
    const lines = [
      ...(target.identifiers.urls ?? []),
      ...(target.identifiers.apiBaseUrls ?? []),
      ...(target.identifiers.domains ?? []),
    ];
    for (const line of lines) {
      const pattern = parseScopeHostPattern(line);
      if (pattern && !pattern.wildcard) {
        hosts.add(pattern.host);
      }
    }
  }
  return [...hosts];
}

// ---------------------------------------------------------------- Observations

/** One HTTP response as the network layer saw it. Header names are lower-case. */
export interface PassiveHttpResponse {
  readonly url: string;
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  /** Raw `Set-Cookie` lines. Only names and attributes are kept in evidence, never values. */
  readonly setCookies: readonly string[];
  /** First bytes of the body as text (at most 2 KB), used to recognise file contents. */
  readonly bodyPrefix: string;
  readonly bodyBytes: number;
  readonly truncated: boolean;
}

export interface PassiveNetworkError {
  /** `refused` means the SSRF or scope guard stopped the request before it was sent. */
  readonly error: 'refused' | 'connection_refused' | 'timeout' | 'tls' | 'dns' | 'network';
  readonly message: string;
}

export type PassiveProbe<T> =
  { readonly ok: true; readonly value: T } | ({ readonly ok: false } & PassiveNetworkError);

export interface PassiveTlsObservation {
  readonly protocol: string | null;
  readonly authorized: boolean;
  readonly authorizationError: string | null;
  readonly validFrom: string | null;
  readonly validTo: string | null;
  readonly subject: string | null;
  readonly issuer: string | null;
}

export interface PassiveHomePageObservation {
  /** Final response after any redirects that stayed in scope. */
  readonly response: PassiveHttpResponse;
  /** URLs visited, in order, the first being https://host/. */
  readonly chain: readonly string[];
  /** Why a redirect was not followed (out of scope, private address, limit). */
  readonly redirectStopped: string | null;
}

export interface PassiveHostObservation {
  readonly host: string;
  /** Address the checks connected to, after the SSRF guard approved it. */
  readonly address: string | null;
  readonly tls: PassiveProbe<PassiveTlsObservation>;
  readonly httpRedirect: PassiveProbe<PassiveHttpResponse>;
  readonly homePage: PassiveProbe<PassiveHomePageObservation>;
  readonly securityTxt: PassiveProbe<PassiveHttpResponse>;
  readonly exposedFiles: Readonly<
    Record<PassiveCheckExposedFilePath, PassiveProbe<PassiveHttpResponse>>
  >;
}

// ---------------------------------------------------------------- Evaluation

export const PassiveCheckOutcomeSchema = z.enum(['ok', 'issue', 'error']);
export type PassiveCheckOutcome = z.infer<typeof PassiveCheckOutcomeSchema>;

export interface PassiveCheckResult {
  readonly checkId: string;
  readonly itemKey: string;
  readonly host: string;
  readonly title: string;
  readonly outcome: PassiveCheckOutcome;
  /** One sentence for the auditor. */
  readonly summary: string;
  /** Evidence details: plain JSON, never response bodies of exposed files or cookie values. */
  readonly details: Readonly<Record<string, unknown>>;
}

function result(
  host: string,
  checkId: string,
  itemKey: string,
  title: string,
  outcome: PassiveCheckOutcome,
  summary: string,
  details: Record<string, unknown> = {},
): PassiveCheckResult {
  return Object.freeze({ checkId, itemKey, host, title, outcome, summary, details });
}

function probeError(
  host: string,
  checkId: string,
  itemKey: string,
  title: string,
  probe: { readonly error: string; readonly message: string },
): PassiveCheckResult {
  return result(host, checkId, itemKey, title, 'error', `Could not check: ${probe.message}`, {
    error: probe.error,
  });
}

const DAY_MS = 86_400_000;

function evaluateCertificate(
  host: string,
  tls: PassiveHostObservation['tls'],
  now: Date,
): PassiveCheckResult {
  const id = 'tls.certificate';
  const key = PASSIVE_CHECK_ITEM_KEYS.https;
  const title = 'Certificate is valid and not close to expiry';
  if (!tls.ok) {
    return probeError(host, id, key, title, tls);
  }
  const value = tls.value;
  const validTo = value.validTo ? Date.parse(value.validTo) : NaN;
  const daysLeft = Number.isFinite(validTo) ? Math.floor((validTo - now.getTime()) / DAY_MS) : null;
  const details = {
    subject: value.subject,
    issuer: value.issuer,
    validFrom: value.validFrom,
    validTo: value.validTo,
    daysUntilExpiry: daysLeft,
    trusted: value.authorized,
    trustError: value.authorizationError,
  };
  if (!value.authorized) {
    return result(
      host,
      id,
      key,
      title,
      'issue',
      `The certificate is not trusted (${value.authorizationError ?? 'unknown reason'}).`,
      details,
    );
  }
  if (daysLeft !== null && daysLeft < 0) {
    return result(host, id, key, title, 'issue', 'The certificate has expired.', details);
  }
  if (daysLeft !== null && daysLeft <= PASSIVE_CHECK_LIMITS.certificateExpiryWarningDays) {
    return result(
      host,
      id,
      key,
      title,
      'issue',
      `The certificate expires in ${daysLeft} days.`,
      details,
    );
  }
  return result(
    host,
    id,
    key,
    title,
    'ok',
    daysLeft === null
      ? 'The certificate is trusted.'
      : `The certificate is trusted and valid for ${daysLeft} more days.`,
    details,
  );
}

function evaluateTlsVersion(host: string, tls: PassiveHostObservation['tls']): PassiveCheckResult {
  const id = 'tls.version';
  const key = PASSIVE_CHECK_ITEM_KEYS.tlsVersion;
  const title = 'Modern TLS version negotiated';
  if (!tls.ok) {
    return probeError(host, id, key, title, tls);
  }
  const protocol = tls.value.protocol;
  const modern = protocol === 'TLSv1.3' || protocol === 'TLSv1.2';
  return result(
    host,
    id,
    key,
    title,
    modern ? 'ok' : 'issue',
    modern
      ? `The server negotiated ${protocol}. Older protocol versions still need a manual check (for example with SSL Labs).`
      : `The server negotiated ${protocol ?? 'an unknown protocol'}.`,
    { protocol },
  );
}

/** Scheme and authority of a `Location` header, resolved against an `http://` request. */
export function parseRedirectLocation(
  location: string | null,
): { readonly scheme: string; readonly authority: string | null } | null {
  if (!location) {
    return null;
  }
  const absolute = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i.exec(location.trim());
  if (absolute) {
    return { scheme: absolute[1]!.toLowerCase(), authority: absolute[2]!.toLowerCase() };
  }
  const schemeRelative = /^\/\/([^/?#]*)/.exec(location.trim());
  if (schemeRelative) {
    return { scheme: 'http', authority: schemeRelative[1]!.toLowerCase() };
  }
  return { scheme: 'http', authority: null };
}

function evaluateHttpRedirect(
  host: string,
  probe: PassiveHostObservation['httpRedirect'],
): PassiveCheckResult {
  const id = 'http.redirect';
  const key = PASSIVE_CHECK_ITEM_KEYS.https;
  const title = 'Plain HTTP redirects to HTTPS';
  if (!probe.ok) {
    if (probe.error === 'connection_refused') {
      return result(host, id, key, title, 'ok', 'Port 80 does not accept connections.', {
        port80: 'closed',
      });
    }
    return probeError(host, id, key, title, probe);
  }
  const { status, headers } = probe.value;
  const location = headers['location'] ?? null;
  const target = parseRedirectLocation(location);
  const isRedirect = [301, 302, 303, 307, 308].includes(status);
  const toHttps = target?.scheme === 'https';
  const details = { status, location, permanent: status === 301 || status === 308 };
  if (isRedirect && toHttps) {
    return result(
      host,
      id,
      key,
      title,
      'ok',
      `http://${host}/ answers ${status} and redirects to https://${target!.authority}.`,
      details,
    );
  }
  return result(
    host,
    id,
    key,
    title,
    'issue',
    isRedirect
      ? `http://${host}/ redirects, but not to HTTPS.`
      : `http://${host}/ answers ${status} without redirecting to HTTPS.`,
    details,
  );
}

function parseMaxAge(hsts: string): number | null {
  const match = /max-age\s*=\s*"?(\d+)"?/i.exec(hsts);
  return match ? Number(match[1]) : null;
}

function evaluateHsts(host: string, probe: PassiveHostObservation['homePage']): PassiveCheckResult {
  const id = 'headers.hsts';
  const key = PASSIVE_CHECK_ITEM_KEYS.hsts;
  const title = 'Strict-Transport-Security header';
  if (!probe.ok) {
    return probeError(host, id, key, title, probe);
  }
  const value = probe.value.response.headers['strict-transport-security'] ?? null;
  if (!value) {
    return result(host, id, key, title, 'issue', 'The HSTS header is missing.', { header: null });
  }
  const maxAge = parseMaxAge(value);
  const details = {
    header: value,
    maxAgeSeconds: maxAge,
    includeSubDomains: /includesubdomains/i.test(value),
    preload: /preload/i.test(value),
  };
  if (maxAge === null || maxAge < PASSIVE_CHECK_LIMITS.hstsMinMaxAgeSeconds) {
    return result(
      host,
      id,
      key,
      title,
      'issue',
      `HSTS is set, but max-age is ${maxAge ?? 'missing'} (one year or more is recommended).`,
      details,
    );
  }
  return result(host, id, key, title, 'ok', `HSTS is set with max-age ${maxAge}.`, details);
}

function cspDirective(csp: string | null, name: string): string | null {
  if (!csp) {
    return null;
  }
  for (const part of csp.split(';')) {
    const trimmed = part.trim();
    const [directive, ...rest] = trimmed.split(/\s+/);
    if (directive?.toLowerCase() === name) {
      return rest.join(' ');
    }
  }
  return null;
}

function evaluateSecurityHeaders(
  host: string,
  probe: PassiveHostObservation['homePage'],
): PassiveCheckResult[] {
  const key = PASSIVE_CHECK_ITEM_KEYS.securityHeaders;
  const checks: { id: string; title: string }[] = [
    { id: 'headers.csp', title: 'Content-Security-Policy header' },
    { id: 'headers.nosniff', title: 'X-Content-Type-Options: nosniff' },
    { id: 'headers.framing', title: 'Framing protection (frame-ancestors or X-Frame-Options)' },
    { id: 'headers.referrer', title: 'Referrer-Policy header' },
    { id: 'headers.permissions', title: 'Permissions-Policy header' },
  ];
  if (!probe.ok) {
    return checks.map((c) => probeError(host, c.id, key, c.title, probe));
  }
  const headers = probe.value.response.headers;
  const csp = headers['content-security-policy'] ?? null;
  const out: PassiveCheckResult[] = [];

  out.push(
    csp
      ? result(
          host,
          'headers.csp',
          key,
          checks[0]!.title,
          /'unsafe-inline'|'unsafe-eval'/.test(cspDirective(csp, 'script-src') ?? '')
            ? 'issue'
            : 'ok',
          /'unsafe-inline'|'unsafe-eval'/.test(cspDirective(csp, 'script-src') ?? '')
            ? 'A CSP is set, but script-src allows unsafe-inline or unsafe-eval.'
            : 'A CSP is set. Review its directives.',
          { header: csp },
        )
      : result(host, 'headers.csp', key, checks[0]!.title, 'issue', 'No CSP header is set.', {
          header: null,
          reportOnly: headers['content-security-policy-report-only'] ?? null,
        }),
  );

  const nosniff = headers['x-content-type-options'] ?? null;
  out.push(
    result(
      host,
      'headers.nosniff',
      key,
      checks[1]!.title,
      nosniff?.trim().toLowerCase() === 'nosniff' ? 'ok' : 'issue',
      nosniff?.trim().toLowerCase() === 'nosniff'
        ? 'X-Content-Type-Options is nosniff.'
        : 'X-Content-Type-Options: nosniff is missing.',
      { header: nosniff },
    ),
  );

  const frameAncestors = cspDirective(csp, 'frame-ancestors');
  const xfo = headers['x-frame-options'] ?? null;
  const xfoOk = xfo !== null && /^(deny|sameorigin)$/i.test(xfo.trim());
  out.push(
    result(
      host,
      'headers.framing',
      key,
      checks[2]!.title,
      frameAncestors !== null || xfoOk ? 'ok' : 'issue',
      frameAncestors !== null
        ? `CSP frame-ancestors is ${frameAncestors || "'none'"}.`
        : xfoOk
          ? `X-Frame-Options is ${xfo!.trim().toUpperCase()}.`
          : 'Neither CSP frame-ancestors nor X-Frame-Options protects against framing.',
      { frameAncestors, xFrameOptions: xfo },
    ),
  );

  const referrer = headers['referrer-policy'] ?? null;
  const weakReferrer = referrer !== null && /unsafe-url/i.test(referrer);
  out.push(
    result(
      host,
      'headers.referrer',
      key,
      checks[3]!.title,
      referrer && !weakReferrer ? 'ok' : 'issue',
      !referrer
        ? 'Referrer-Policy is missing.'
        : weakReferrer
          ? 'Referrer-Policy is unsafe-url, which leaks full URLs.'
          : `Referrer-Policy is ${referrer}.`,
      { header: referrer },
    ),
  );

  const permissions = headers['permissions-policy'] ?? null;
  out.push(
    result(
      host,
      'headers.permissions',
      key,
      checks[4]!.title,
      permissions ? 'ok' : 'issue',
      permissions ? 'Permissions-Policy is set.' : 'Permissions-Policy is missing.',
      { header: permissions },
    ),
  );
  return out;
}

export interface ParsedCookieAttributes {
  readonly name: string;
  readonly secure: boolean;
  readonly httpOnly: boolean;
  readonly sameSite: string | null;
}

/** Name and attributes of a `Set-Cookie` line. The value is dropped on purpose. */
export function parseSetCookieAttributes(line: string): ParsedCookieAttributes | null {
  const [nameValue, ...attributes] = line.split(';');
  const eq = nameValue?.indexOf('=') ?? -1;
  const name = eq > 0 ? nameValue!.slice(0, eq).trim() : '';
  if (name.length === 0) {
    return null;
  }
  let secure = false;
  let httpOnly = false;
  let sameSite: string | null = null;
  for (const attribute of attributes) {
    const [attrName = '', ...rest] = attribute.trim().split('=');
    const lower = attrName.trim().toLowerCase();
    if (lower === 'secure') {
      secure = true;
    } else if (lower === 'httponly') {
      httpOnly = true;
    } else if (lower === 'samesite') {
      sameSite = rest.join('=').trim() || null;
    }
  }
  return { name: name.slice(0, 128), secure, httpOnly, sameSite };
}

function evaluateCookies(
  host: string,
  probe: PassiveHostObservation['homePage'],
): PassiveCheckResult {
  const id = 'cookies.flags';
  const key = PASSIVE_CHECK_ITEM_KEYS.cookies;
  const title = 'Cookie flags (Secure, HttpOnly, SameSite)';
  if (!probe.ok) {
    return probeError(host, id, key, title, probe);
  }
  const cookies = probe.value.response.setCookies
    .map(parseSetCookieAttributes)
    .filter((c): c is ParsedCookieAttributes => c !== null);
  if (cookies.length === 0) {
    return result(
      host,
      id,
      key,
      title,
      'ok',
      'The home page sets no cookies. Check cookies after sign-in manually.',
      { cookies: [] },
    );
  }
  const weak = cookies.filter(
    (c) => !c.secure || !c.httpOnly || c.sameSite === null || /^none$/i.test(c.sameSite ?? ''),
  );
  return result(
    host,
    id,
    key,
    title,
    weak.length === 0 ? 'ok' : 'issue',
    weak.length === 0
      ? `All ${cookies.length} cookies set on the home page are Secure, HttpOnly and SameSite.`
      : `${weak.length} of ${cookies.length} cookies lack Secure, HttpOnly or a strict SameSite value: ${weak
          .map((c) => c.name)
          .join(', ')}.`,
    { cookies },
  );
}

function evaluateSecurityTxt(
  host: string,
  probe: PassiveHostObservation['securityTxt'],
  now: Date,
): PassiveCheckResult {
  const id = 'security-txt';
  const key = PASSIVE_CHECK_ITEM_KEYS.securityTxt;
  const title = 'security.txt published (RFC 9116)';
  if (!probe.ok) {
    return probeError(host, id, key, title, probe);
  }
  const { status, headers, bodyPrefix } = probe.value;
  const contentType = headers['content-type'] ?? null;
  const isText = contentType !== null && /^text\/plain/i.test(contentType);
  const contacts = [...bodyPrefix.matchAll(/^\s*contact\s*:\s*(\S+)/gim)].map((m) => m[1]!);
  const expiresMatch = /^\s*expires\s*:\s*(\S+)/im.exec(bodyPrefix);
  const expires = expiresMatch ? expiresMatch[1]! : null;
  const details = { status, contentType, contacts, expires };
  if (status !== 200 || !isText || contacts.length === 0) {
    return result(
      host,
      id,
      key,
      title,
      'issue',
      status === 200
        ? '/.well-known/security.txt answers, but is not a text file with a Contact line.'
        : `/.well-known/security.txt answers ${status}.`,
      details,
    );
  }
  if (!expires) {
    return result(host, id, key, title, 'issue', 'security.txt has no Expires line.', details);
  }
  const expiresMs = Date.parse(expires);
  if (Number.isFinite(expiresMs) && expiresMs < now.getTime()) {
    return result(host, id, key, title, 'issue', 'security.txt has expired.', details);
  }
  return result(
    host,
    id,
    key,
    title,
    'ok',
    `security.txt lists ${contacts.length} contact${contacts.length === 1 ? '' : 's'}.`,
    details,
  );
}

function looksLikeExposedFile(path: PassiveCheckExposedFilePath, response: PassiveHttpResponse) {
  if (response.status !== 200) {
    return false;
  }
  const contentType = response.headers['content-type'] ?? '';
  if (/html/i.test(contentType)) {
    return false;
  }
  const body = response.bodyPrefix.replace(/^\uFEFF/, '');
  if (path === '/.git/HEAD') {
    return /^ref:\s*refs\//.test(body) || /^[0-9a-f]{40}\s*$/.test(body);
  }
  return /^\s*[A-Za-z_][A-Za-z0-9_]*\s*=/m.test(body);
}

function evaluateExposedFiles(
  host: string,
  probes: PassiveHostObservation['exposedFiles'],
): PassiveCheckResult {
  const id = 'exposed-files';
  const key = PASSIVE_CHECK_ITEM_KEYS.exposedFiles;
  const title = 'Common sensitive files are not exposed';
  const files: { path: string; status: number | null; exposed: boolean; error: string | null }[] =
    [];
  for (const path of PASSIVE_CHECK_EXPOSED_FILE_PATHS) {
    const probe = probes[path];
    if (!probe.ok) {
      files.push({ path, status: null, exposed: false, error: probe.message });
      continue;
    }
    // Body content is never copied into evidence: an exposed .env holds secrets.
    files.push({
      path,
      status: probe.value.status,
      exposed: looksLikeExposedFile(path, probe.value),
      error: null,
    });
  }
  const exposed = files.filter((f) => f.exposed);
  if (exposed.length > 0) {
    return result(
      host,
      id,
      key,
      title,
      'issue',
      `${exposed.map((f) => f.path).join(' and ')} appear${exposed.length === 1 ? 's' : ''} to be publicly readable. Contents were not stored.`,
      { files },
    );
  }
  if (files.every((f) => f.error !== null)) {
    return result(host, id, key, title, 'error', 'Could not request the files.', { files });
  }
  return result(
    host,
    id,
    key,
    title,
    'ok',
    `${PASSIVE_CHECK_EXPOSED_FILE_PATHS.join(' and ')} are not served. Other paths need a manual check.`,
    { files },
  );
}

/** Turns one host's observations into check results. */
export function evaluatePassiveHostObservation(
  observation: PassiveHostObservation,
  now: Date,
): PassiveCheckResult[] {
  const host = observation.host;
  return [
    evaluateCertificate(host, observation.tls, now),
    evaluateHttpRedirect(host, observation.httpRedirect),
    evaluateTlsVersion(host, observation.tls),
    evaluateHsts(host, observation.homePage),
    ...evaluateSecurityHeaders(host, observation.homePage),
    evaluateCookies(host, observation.homePage),
    evaluateSecurityTxt(host, observation.securityTxt, now),
    evaluateExposedFiles(host, observation.exposedFiles),
  ];
}

export interface PassiveHostRefusal {
  readonly host: string;
  readonly reason: string;
}

export interface PassiveCheckEvidenceDocument {
  readonly kind: 'auditdeck.passive-checks';
  readonly version: 1;
  readonly itemKey: string;
  readonly ranAt: string;
  readonly notice: string;
  readonly counts: Readonly<Record<PassiveCheckOutcome, number>>;
  readonly results: readonly PassiveCheckResult[];
  readonly refusedHosts: readonly PassiveHostRefusal[];
}

/** Groups results by checklist item, in a stable order. */
export function groupPassiveResultsByItem(
  results: readonly PassiveCheckResult[],
): Map<string, PassiveCheckResult[]> {
  const grouped = new Map<string, PassiveCheckResult[]>();
  for (const r of results) {
    const list = grouped.get(r.itemKey) ?? [];
    list.push(r);
    grouped.set(r.itemKey, list);
  }
  return grouped;
}

/** The JSON evidence file attached to one checklist item. */
export function buildPassiveCheckEvidenceDocument(options: {
  readonly itemKey: string;
  readonly ranAt: Date;
  readonly results: readonly PassiveCheckResult[];
  readonly refusedHosts?: readonly PassiveHostRefusal[];
}): PassiveCheckEvidenceDocument {
  const counts: Record<PassiveCheckOutcome, number> = { ok: 0, issue: 0, error: 0 };
  for (const r of options.results) {
    counts[r.outcome] += 1;
  }
  return {
    kind: 'auditdeck.passive-checks',
    version: 1,
    itemKey: options.itemKey,
    ranAt: options.ranAt.toISOString(),
    notice:
      'Automated passive observations from one request per check. An auditor must review them before choosing a result.',
    counts,
    results: options.results,
    refusedHosts: options.refusedHosts ?? [],
  };
}

export const RunPassiveChecksInputSchema = z.strictObject({
  /** Restrict the run to one of the audit's targets. Defaults to every web target. */
  targetId: z.string().trim().min(1).max(64).optional(),
});
export type RunPassiveChecksInput = z.infer<typeof RunPassiveChecksInputSchema>;
