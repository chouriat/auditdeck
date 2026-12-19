import 'server-only';

import { randomBytes } from 'node:crypto';

export const CSP_NONCE_HEADER = 'x-nonce';

/**
 * Canonical Better Auth cookie prefix shared between `createAuthInstance()` (`advanced.cookiePrefix`)
 * and cookie-CSRF / 2FA cookie parsers so renaming it in one place cannot silently bypass checks.
 */
export const BETTER_AUTH_COOKIE_PREFIX = 'better-auth';

export const PERMISSIONS_POLICY_VALUE =
  'camera=(), microphone=(), geolocation=(), payment=(), usb=()';

export const HSTS_HEADER_VALUE = 'max-age=63072000; includeSubDomains';

export const REFERRER_POLICY_VALUE = 'strict-origin-when-cross-origin';

const SAFE_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export interface BuildCspOptions {
  readonly nonce: string;
  readonly nodeEnv: 'development' | 'test' | 'production' | string;
  readonly connectSrcOrigins?: readonly string[];
}

const SAFE_CSP_ORIGIN_REGEX = /^https?:\/\/[A-Za-z0-9._:[\]-]+$/;

function isIpLiteralHostname(hostname: string): boolean {
  return (
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':') || hostname.startsWith('[')
  );
}

/**
 * Resolves exact `connect-src` origin(s) required for direct browser presigned `PUT` uploads
 * to the configured private S3/MinIO/R2 bucket (`SPEC §7.3`, `PLAN 4.4`, `NFR-1`).
 * Never emits wildcard `*` origins.
 */
export function resolveS3ConnectSrcOrigins(options: {
  readonly s3Endpoint: string;
  readonly s3Bucket: string;
  readonly s3ForcePathStyle: boolean;
}): readonly string[] {
  const trimmedEndpoint = options.s3Endpoint.trim();
  if (trimmedEndpoint.length === 0) {
    return Object.freeze([]);
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmedEndpoint);
  } catch {
    return Object.freeze([]);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return Object.freeze([]);
  }

  const origins = new Set<string>();
  const cleanBucket = options.s3Bucket.trim();

  if (
    !options.s3ForcePathStyle &&
    cleanBucket.length > 0 &&
    /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/i.test(cleanBucket) &&
    !isIpLiteralHostname(parsed.hostname)
  ) {
    const virtualOrigin = `${parsed.protocol}//${cleanBucket}.${parsed.host}`;
    if (SAFE_CSP_ORIGIN_REGEX.test(virtualOrigin)) {
      origins.add(virtualOrigin);
    }
  } else if (SAFE_CSP_ORIGIN_REGEX.test(parsed.origin)) {
    origins.add(parsed.origin);
  }

  return Object.freeze([...origins]);
}

export interface StaticSecurityHeaderOptions {
  readonly nodeEnv: 'development' | 'test' | 'production' | string;
  readonly appUrl: string;
}

export type CsrfRejectionReason = 'foreign_origin' | 'missing_origin';

export type CsrfDecision =
  { readonly allowed: true } | { readonly allowed: false; readonly reason: CsrfRejectionReason };

export function generateCspNonce(): string {
  return randomBytes(16).toString('base64');
}

/**
 * Builds the per-request Content-Security-Policy header (NFR-1 / PLAN 2.4):
 * - Nonce-gated `script-src` with `'strict-dynamic'`
 * - `'unsafe-eval'` included ONLY when `NODE_ENV === 'development'`
 * - `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`
 */
export function buildContentSecurityPolicy(options: BuildCspOptions): string {
  const cleanNonce = options.nonce.trim();
  if (cleanNonce.length === 0) {
    throw new Error('CSP nonce must not be empty');
  }

  const extraConnectOrigins = [
    ...new Set(
      (options.connectSrcOrigins ?? [])
        .map((origin) => origin.trim())
        .filter((origin) => SAFE_CSP_ORIGIN_REGEX.test(origin)),
    ),
  ];
  const connectSrcSuffix =
    extraConnectOrigins.length > 0 ? ` ${extraConnectOrigins.join(' ')}` : '';
  const devEval = options.nodeEnv === 'development' ? " 'unsafe-eval'" : '';
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${cleanNonce}' 'strict-dynamic'${devEval}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    `connect-src 'self'${connectSrcSuffix}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/**
 * Decides HSTS strictly from `NODE_ENV` and `APP_URL` (never `request.url`, which is `http://`
 * behind a TLS-terminating reverse proxy). Does not set `preload` by default.
 */
export function shouldSendHsts(options: StaticSecurityHeaderOptions): boolean {
  return options.nodeEnv === 'production' && options.appUrl.trim().startsWith('https://');
}

export function buildStaticSecurityHeaders(
  options: StaticSecurityHeaderOptions,
): Readonly<Record<string, string>> {
  const headers: Record<string, string> = {
    'X-Content-Type-Options': 'nosniff',
    // Legacy twin of CSP `frame-ancestors 'none'` for scanners and old browsers (PLAN 7.1 self-audit).
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': REFERRER_POLICY_VALUE,
    'Permissions-Policy': PERMISSIONS_POLICY_VALUE,
  };

  if (shouldSendHsts(options)) {
    headers['Strict-Transport-Security'] = HSTS_HEADER_VALUE;
  }

  return Object.freeze(headers);
}

export function applySecurityHeaders(
  targetHeaders: Headers,
  options: StaticSecurityHeaderOptions & { readonly csp?: string | undefined },
): void {
  const preserveNoReferrer =
    targetHeaders.get('Referrer-Policy')?.trim().toLowerCase() === 'no-referrer';
  const staticHeaders = buildStaticSecurityHeaders(options);
  for (const [name, value] of Object.entries(staticHeaders)) {
    if (name === 'Referrer-Policy' && preserveNoReferrer) {
      targetHeaders.set('Referrer-Policy', 'no-referrer');
      continue;
    }
    targetHeaders.set(name, value);
  }
  if (options.csp !== undefined) {
    targetHeaders.set('Content-Security-Policy', options.csp);
  }
  // Explicitly omit deprecated X-XSS-Protection (PLAN 2.4).
  targetHeaders.delete('X-XSS-Protection');
}

/**
 * Computes the set of trusted application origins from `APP_URL` (and optional `authUrl`),
 * adding `localhost` <-> `127.0.0.1` loopback aliases on the same port outside production.
 * Never trusts the incoming request `Host` header.
 */
export function buildAllowedAppOrigins(
  appUrl: string,
  nodeEnv: string,
  additionalUrls: readonly string[] = [],
): ReadonlySet<string> {
  const origins = new Set<string>();

  for (const rawUrl of [appUrl, ...additionalUrls]) {
    const trimmed = rawUrl.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const parsed = new URL(trimmed);
    origins.add(parsed.origin);

    if (nodeEnv !== 'production') {
      if (parsed.hostname === 'localhost') {
        const loopback = new URL(parsed.origin);
        loopback.hostname = '127.0.0.1';
        origins.add(loopback.origin);
      } else if (parsed.hostname === '127.0.0.1') {
        const localhost = new URL(parsed.origin);
        localhost.hostname = 'localhost';
        origins.add(localhost.origin);
      }
    }
  }

  return origins;
}

function stripCookieSecurityPrefix(cookieName: string): string {
  if (cookieName.startsWith('__Secure-')) {
    return cookieName.slice('__Secure-'.length);
  }
  if (cookieName.startsWith('__Host-')) {
    return cookieName.slice('__Host-'.length);
  }
  return cookieName;
}

/**
 * Detects whether a `Cookie` header carries a Better Auth session or 2FA challenge cookie.
 * Checked independently of `Authorization: Bearer` so a request carrying a session cookie
 * is ALWAYS subject to CSRF origin verification even if a Bearer header is also present.
 */
export function hasBetterAuthSessionCookie(
  cookieHeader: string | null | undefined,
  cookiePrefix: string = BETTER_AUTH_COOKIE_PREFIX,
): boolean {
  if (!cookieHeader || cookieHeader.trim().length === 0) {
    return false;
  }

  const sessionTokenCookie = `${cookiePrefix}.session_token`;
  const twoFactorCookie = `${cookiePrefix}.two_factor`;
  const sessionDataCookie = `${cookiePrefix}.session_data`;
  const sessionDataChunkPrefix = `${cookiePrefix}.session_data.`;

  for (const rawPair of cookieHeader.split(';')) {
    const eqIndex = rawPair.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const rawName = rawPair.slice(0, eqIndex).trim();
    const rawValue = rawPair.slice(eqIndex + 1).trim();
    if (rawValue.length === 0) {
      continue;
    }
    const baseName = stripCookieSecurityPrefix(rawName);
    if (
      baseName === sessionTokenCookie ||
      baseName === twoFactorCookie ||
      baseName === sessionDataCookie ||
      baseName.startsWith(sessionDataChunkPrefix)
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Evaluates CSRF protection for mutating requests carrying Better Auth session cookies (PLAN 2.4):
 * - Safe methods (`GET`, `HEAD`, `OPTIONS`) are allowed.
 * - Requests without a Better Auth session/2FA cookie (e.g. pure `Bearer` mobile clients) are allowed.
 * - Cookie-authenticated mutations must carry an `Origin` matching `APP_URL` (plus non-prod loopback alias),
 *   or if `Origin` is absent, `Sec-Fetch-Site: same-origin`; otherwise rejected (`403`).
 */
export function evaluateCookieCsrf(input: {
  readonly method: string;
  readonly headers: Headers;
  readonly appUrl: string;
  readonly nodeEnv: string;
  readonly additionalTrustedUrls?: readonly string[];
}): CsrfDecision {
  const upperMethod = input.method.trim().toUpperCase();
  if (SAFE_HTTP_METHODS.has(upperMethod)) {
    return { allowed: true };
  }

  if (!hasBetterAuthSessionCookie(input.headers.get('cookie'))) {
    return { allowed: true };
  }

  const allowedOrigins = buildAllowedAppOrigins(
    input.appUrl,
    input.nodeEnv,
    input.additionalTrustedUrls,
  );

  const rawOrigin = input.headers.get('origin')?.trim();
  if (rawOrigin && rawOrigin.length > 0) {
    return allowedOrigins.has(rawOrigin)
      ? { allowed: true }
      : { allowed: false, reason: 'foreign_origin' };
  }

  const secFetchSite = input.headers.get('sec-fetch-site')?.trim().toLowerCase();
  if (secFetchSite === 'same-origin') {
    return { allowed: true };
  }

  return { allowed: false, reason: 'missing_origin' };
}
