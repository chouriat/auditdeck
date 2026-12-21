import 'server-only';

import { BETTER_AUTH_COOKIE_PREFIX } from './security-headers';

/**
 * Mobile sign-in over bearer tokens (PLAN 9.1, SPEC §7.3).
 *
 * The Expo app never keeps cookies: it sends `X-AuditDeck-Client: mobile` on `/api/auth/*` and
 * `Authorization: Bearer <token>` on `/api/v1/*`. Better Auth's two-factor step, however, reads
 * its pending challenge from a signed `two_factor` cookie. For mobile requests this module:
 *
 * - removes every `Set-Cookie` from the response, so nothing lands in the native cookie jar
 *   (EH-06: secrets only in Keychain/Keystore);
 * - returns the signed two-factor challenge in the sign-in JSON body as `challengeToken`;
 * - turns `X-AuditDeck-Two-Factor-Token` back into that cookie for `/two-factor/verify-*`.
 *
 * A browser page on another origin cannot send these custom headers without a CORS preflight,
 * which the app never grants, so this does not reopen the CSRF surface `evaluateCookieCsrf`
 * closes. A mobile request that carries a `Cookie` header is refused outright.
 */
export const MOBILE_CLIENT_HEADER = 'x-auditdeck-client';
export const MOBILE_CLIENT_VALUE = 'mobile';
export const MOBILE_TWO_FACTOR_TOKEN_HEADER = 'x-auditdeck-two-factor-token';

const TWO_FACTOR_VERIFY_SUBPATHS = new Set([
  '/two-factor/verify-totp',
  '/two-factor/verify-backup-code',
]);

/** Signed Better Auth cookie values: base64url payload, a dot, a signature; URL-encoded. */
const CHALLENGE_TOKEN_PATTERN = /^[A-Za-z0-9._~%+/=-]{16,1024}$/;

export function isMobileAuthRequest(request: Request): boolean {
  return request.headers.get(MOBILE_CLIENT_HEADER)?.trim().toLowerCase() === MOBILE_CLIENT_VALUE;
}

export function twoFactorCookieName(useSecureCookies: boolean): string {
  return `${useSecureCookies ? '__Secure-' : ''}${BETTER_AUTH_COOKIE_PREFIX}.two_factor`;
}

function jsonError(status: number, code: string, message: string): Response {
  return new Response(JSON.stringify({ code, message, error: { code, message } }), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

/**
 * Validates a mobile auth request and, for the two-factor step, rebuilds it with the challenge
 * cookie Better Auth expects. Returns a `Response` when the request must be refused.
 */
export function prepareMobileAuthRequest(
  request: Request,
  subpath: string,
  config: { readonly appUrl: string; readonly useSecureCookies: boolean },
): Request | Response {
  if ((request.headers.get('cookie') ?? '').trim().length > 0) {
    return jsonError(400, 'BAD_REQUEST', 'Mobile requests must not send cookies');
  }

  const rawChallenge = request.headers.get(MOBILE_TWO_FACTOR_TOKEN_HEADER)?.trim() ?? '';
  if (!TWO_FACTOR_VERIFY_SUBPATHS.has(subpath)) {
    if (rawChallenge.length > 0) {
      return jsonError(400, 'BAD_REQUEST', 'Two-factor token is only accepted on verification');
    }
    return request;
  }

  if (rawChallenge.length === 0) {
    // No challenge: Better Auth answers with its own "invalid two factor cookie" 401.
    return request;
  }
  if (!CHALLENGE_TOKEN_PATTERN.test(rawChallenge)) {
    return jsonError(400, 'BAD_REQUEST', 'Malformed two-factor token');
  }

  const headers = new Headers(request.headers);
  headers.delete(MOBILE_TWO_FACTOR_TOKEN_HEADER);
  headers.set('cookie', `${twoFactorCookieName(config.useSecureCookies)}=${rawChallenge}`);
  // The synthesized cookie came from a custom header, not from a browser's cookie jar, so the
  // request is same-party by construction; give it the app origin Better Auth checks for.
  headers.set('origin', new URL(config.appUrl).origin);
  headers.delete('sec-fetch-site');

  return new Request(request.url, {
    method: request.method,
    headers,
    body: request.body,
    duplex: 'half',
  } as RequestInit & { duplex: 'half' });
}

function readCookieValue(setCookies: readonly string[], cookieName: string): string | null {
  for (const raw of setCookies) {
    const firstPart = raw.split(';')[0] ?? '';
    const eq = firstPart.indexOf('=');
    if (eq <= 0) {
      continue;
    }
    if (firstPart.slice(0, eq).trim() !== cookieName) {
      continue;
    }
    const value = firstPart.slice(eq + 1).trim();
    const expired = /;\s*max-age=(0|-)/i.test(raw);
    return value.length > 0 && !expired ? value : null;
  }
  return null;
}

/**
 * Strips cookies from a mobile auth response and moves the two-factor challenge into the body.
 */
export async function finalizeMobileAuthResponse(
  upstream: Response,
  subpath: string,
  config: { readonly useSecureCookies: boolean },
): Promise<Response> {
  const headers = new Headers(upstream.headers);
  const setCookies = upstream.headers.getSetCookie();
  headers.delete('set-cookie');

  if (subpath === '/sign-in/email' && upstream.ok) {
    const rawText = await upstream.text();
    let body: unknown;
    try {
      body = JSON.parse(rawText) as unknown;
    } catch {
      body = null;
    }
    if (
      typeof body === 'object' &&
      body !== null &&
      (body as { twoFactorRedirect?: unknown }).twoFactorRedirect === true
    ) {
      const challengeToken = readCookieValue(
        setCookies,
        twoFactorCookieName(config.useSecureCookies),
      );
      headers.delete('content-length');
      return new Response(JSON.stringify({ ...(body as object), challengeToken }), {
        status: upstream.status,
        statusText: upstream.statusText,
        headers,
      });
    }
    return new Response(rawText, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers,
    });
  }

  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}
