import 'server-only';

import { ActivityAction } from '@auditdeck/core';

import { env } from '../env';
import {
  recordAccountOrAnonymousSecurityEvent,
  recordKnownUserEventByEmail,
  recordTwoFactorChallengeEvent,
  recordUserAuthActivity,
} from './activity-log';
import { getAuth } from './auth';
import {
  finalizeMobileAuthResponse,
  isMobileAuthRequest,
  prepareMobileAuthRequest,
} from './mobile-auth';
import {
  extractClientIp,
  getLoginRateLimiter,
  getPasswordResetRateLimiter,
  getSignUpRateLimiter,
} from './rate-limit';
import {
  applySecurityHeaders,
  buildContentSecurityPolicy,
  evaluateCookieCsrf,
  generateCspNonce,
} from './security-headers';

function applyAuthResponseSecurityHeaders(headers: Headers): void {
  headers.set('Cache-Control', 'no-store');
  const existingCsp = headers.get('Content-Security-Policy');
  const csp =
    existingCsp && existingCsp.trim().length > 0
      ? existingCsp
      : buildContentSecurityPolicy({ nonce: generateCspNonce(), nodeEnv: env.NODE_ENV });

  applySecurityHeaders(headers, {
    nodeEnv: env.NODE_ENV,
    appUrl: env.APP_URL,
    csp,
  });
}

function createAuthJsonErrorResponse(
  status: number,
  code: string,
  message: string,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json',
    ...extraHeaders,
  });
  applyAuthResponseSecurityHeaders(headers);

  return new Response(
    JSON.stringify({
      code,
      message,
      error: {
        code,
        message,
      },
    }),
    {
      status,
      headers,
    },
  );
}

function createAuthRateLimitResponse(retryAfterSeconds: number, message: string): Response {
  const cleanRetry = Math.max(1, Math.ceil(retryAfterSeconds));
  return createAuthJsonErrorResponse(429, 'RATE_LIMITED', message, {
    'Retry-After': String(cleanRetry),
  });
}

function getAuthSubpath(urlString: string): string {
  const rawPathname = new URL(urlString).pathname;
  let decodedPathname: string;
  try {
    decodedPathname = decodeURIComponent(rawPathname);
  } catch {
    return '/__malformed__';
  }

  const pathname = decodedPathname.replace(/\/{2,}/g, '/').replace(/\/+$/, '');
  const prefix = '/api/auth';
  if (pathname === prefix) {
    return '/';
  }
  return pathname.startsWith(`${prefix}/`) ? pathname.slice(prefix.length) : pathname;
}

async function tryReadNormalizedEmail(request: Request): Promise<string | null> {
  const contentType = request.headers.get('content-type') ?? '';
  if (!contentType.includes('application/json')) {
    return null;
  }
  try {
    const parsed = (await request.clone().json()) as unknown;
    if (typeof parsed === 'object' && parsed !== null && 'email' in parsed) {
      const rawEmail = (parsed as { email?: unknown }).email;
      if (typeof rawEmail === 'string') {
        const normalized = rawEmail.trim().toLowerCase();
        return normalized.length > 0 ? normalized.slice(0, 320) : null;
      }
    }
    return null;
  } catch {
    return null;
  }
}

async function tryResolveExistingSessionUserId(request: Request): Promise<string | null> {
  const rawCookie = request.headers.get('cookie')?.trim();
  const rawAuth = request.headers.get('authorization')?.trim();
  if ((!rawCookie || rawCookie.length === 0) && (!rawAuth || rawAuth.length === 0)) {
    return null;
  }
  try {
    const session = await getAuth().api.getSession({ headers: request.headers });
    return session?.user?.id ?? null;
  } catch {
    return null;
  }
}

async function tryReadResponseUserId(response: Response): Promise<string | null> {
  try {
    const parsed = (await response.clone().json()) as unknown;
    if (typeof parsed === 'object' && parsed !== null && 'user' in parsed) {
      const userObj = (parsed as { user?: unknown }).user;
      if (typeof userObj === 'object' && userObj !== null && 'id' in userObj) {
        const id = (userObj as { id?: unknown }).id;
        return typeof id === 'string' && id.trim().length > 0 ? id : null;
      }
    }
    return null;
  } catch {
    return null;
  }
}

function withAuthSecurityResponse(upstream: Response): Response {
  const headers = new Headers(upstream.headers);
  applyAuthResponseSecurityHeaders(headers);
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}

/**
 * Handles all `/api/auth/[...all]` requests, wrapping Better Auth with:
 * - Cookie-mutation CSRF origin verification (defense in depth alongside `proxy.ts`, PLAN 2.4)
 * - Pre-consumed token-bucket rate limiting on sign-up, login, 2FA verification, and password reset (FR-5)
 * - Append-only `ActivityLog` fan-out across all user organizations + hashed unknown-account warnings (NFR-1)
 * - Security headers and `Cache-Control: no-store`
 * - Cookie-free sign-in for the mobile app (`X-AuditDeck-Client: mobile`, PLAN 9.1)
 */
export async function handleAuthRequest(request: Request): Promise<Response> {
  if (!isMobileAuthRequest(request)) {
    return handleBrowserAuthRequest(request);
  }
  const subpath = getAuthSubpath(request.url);
  const useSecureCookies = env.BETTER_AUTH_URL.startsWith('https://');
  const prepared = prepareMobileAuthRequest(request, subpath, {
    appUrl: env.APP_URL,
    useSecureCookies,
  });
  if (prepared instanceof Response) {
    return withAuthSecurityResponse(prepared);
  }
  const upstream = await handleBrowserAuthRequest(prepared);
  return finalizeMobileAuthResponse(upstream, subpath, { useSecureCookies });
}

async function handleBrowserAuthRequest(request: Request): Promise<Response> {
  const csrf = evaluateCookieCsrf({
    method: request.method,
    headers: request.headers,
    appUrl: env.APP_URL,
    nodeEnv: env.NODE_ENV,
    additionalTrustedUrls: [env.BETTER_AUTH_URL],
  });
  if (!csrf.allowed) {
    return createAuthJsonErrorResponse(403, 'FORBIDDEN', 'Cross-origin request blocked');
  }

  const method = request.method.toUpperCase();
  const subpath = getAuthSubpath(request.url);
  const ip = extractClientIp(request.headers);

  if (subpath === '/__malformed__') {
    return createAuthJsonErrorResponse(400, 'BAD_REQUEST', 'Malformed request path');
  }

  // Organizations, members and invitations are managed only through `/api/v1/org/*`, which
  // enforce the MFA gate, `can()`, the signed invite token, the last-Owner guard and ActivityLog.
  // Better Auth's own organization plugin endpoints would bypass all of that (e.g. accepting an
  // invitation by its bare id), so they are not exposed over HTTP.
  if (subpath === '/organization' || subpath.startsWith('/organization/')) {
    return createAuthJsonErrorResponse(404, 'NOT_FOUND', 'Not found');
  }

  if (method === 'POST' && subpath === '/sign-up/email') {
    const limiter = getSignUpRateLimiter();
    const email = await tryReadNormalizedEmail(request);

    // Pre-consume tokens BEFORE calling Better Auth so concurrent requests cannot race past limits.
    const ipDecision = await limiter.consume(`signup:ip:${ip}`);
    const acctDecision = email ? await limiter.consume(`signup:acct:${email}`) : null;
    if (!ipDecision.allowed || (acctDecision && !acctDecision.allowed)) {
      const retryAfter = Math.max(
        ipDecision.retryAfterSeconds,
        acctDecision?.retryAfterSeconds ?? 0,
      );
      await recordAccountOrAnonymousSecurityEvent({
        email,
        action: ActivityAction.AUTH_RATE_LIMITED,
        clientIp: ip,
        meta: { endpoint: subpath },
      });
      return createAuthRateLimitResponse(
        retryAfter,
        'Too many sign-up attempts. Please wait before trying again.',
      );
    }

    const upstream = await getAuth().handler(request);
    return withAuthSecurityResponse(upstream);
  }

  if (method === 'POST' && subpath === '/sign-in/email') {
    const limiter = getLoginRateLimiter();
    const email = await tryReadNormalizedEmail(request);
    const ipKey = `login:ip:${ip}`;
    const acctKey = email ? `login:acct:${email}` : null;

    // Take the tokens BEFORE calling Better Auth so parallel attempts can't all pass a
    // read-only check (FR-5). A successful login gives them back.
    const ipDecision = await limiter.consume(ipKey);
    const acctDecision = acctKey ? await limiter.consume(acctKey) : null;
    if (!ipDecision.allowed || (acctDecision && !acctDecision.allowed)) {
      const retryAfter = Math.max(
        ipDecision.retryAfterSeconds,
        acctDecision?.retryAfterSeconds ?? 0,
      );
      await recordAccountOrAnonymousSecurityEvent({
        email,
        action: ActivityAction.AUTH_RATE_LIMITED,
        clientIp: ip,
        meta: { endpoint: subpath },
      });
      return createAuthRateLimitResponse(
        retryAfter,
        'Too many login attempts. Please wait before trying again.',
      );
    }

    const upstream = await getAuth().handler(request);
    if (upstream.status < 400) {
      await limiter.refund(ipKey);
      if (acctKey) {
        await limiter.reset(acctKey);
      }
    } else {
      await recordAccountOrAnonymousSecurityEvent({
        email,
        action: ActivityAction.AUTH_LOGIN_FAILED,
        clientIp: ip,
        meta: { endpoint: subpath },
      });
    }
    return withAuthSecurityResponse(upstream);
  }

  if (
    method === 'POST' &&
    (subpath === '/two-factor/verify-totp' || subpath === '/two-factor/verify-backup-code')
  ) {
    const mfaMethod = subpath === '/two-factor/verify-totp' ? 'totp' : 'backup_code';
    const preSessionUserId = await tryResolveExistingSessionUserId(request);
    const cookieHeader = request.headers.get('cookie');

    // Per-IP budget; Better Auth's twoFactor plugin also locks the account after 10 failures.
    const limiter = getLoginRateLimiter();
    const ipKey = `mfa:ip:${ip}`;
    const ipDecision = await limiter.consume(ipKey);
    if (!ipDecision.allowed) {
      await recordTwoFactorChallengeEvent({
        sessionUserId: preSessionUserId,
        cookieHeader,
        action: ActivityAction.AUTH_RATE_LIMITED,
        clientIp: ip,
        meta: { endpoint: subpath, method: mfaMethod },
      });
      return createAuthRateLimitResponse(
        ipDecision.retryAfterSeconds,
        'Too many verification attempts. Please wait before trying again.',
      );
    }

    const upstream = await getAuth().handler(request);
    if (upstream.status < 400) {
      await limiter.refund(ipKey);
      if (preSessionUserId) {
        // TODO: once step-up MFA re-verification exists for already-enrolled sessions,
        // distinguish initial MFA enrollment (`AUTH_MFA_ENABLED`) from step-up verification.
        await recordUserAuthActivity({
          userId: preSessionUserId,
          action: ActivityAction.AUTH_MFA_ENABLED,
          clientIp: ip,
          meta: { method: mfaMethod },
        });
      } else {
        const verifiedUserId = await tryReadResponseUserId(upstream);
        if (verifiedUserId) {
          await recordUserAuthActivity({
            userId: verifiedUserId,
            action: ActivityAction.AUTH_LOGIN_SUCCEEDED,
            clientIp: ip,
            meta: { mfaVerified: true, method: mfaMethod },
          });
        }
      }
    } else {
      await recordTwoFactorChallengeEvent({
        sessionUserId: preSessionUserId,
        cookieHeader,
        action: ActivityAction.AUTH_MFA_CHALLENGE_FAILED,
        clientIp: ip,
        meta: { endpoint: subpath, method: mfaMethod },
      });
    }
    return withAuthSecurityResponse(upstream);
  }

  if (method === 'POST' && subpath === '/two-factor/disable') {
    const preSessionUserId = await tryResolveExistingSessionUserId(request);
    const upstream = await getAuth().handler(request);
    if (upstream.status < 400 && preSessionUserId) {
      await recordUserAuthActivity({
        userId: preSessionUserId,
        action: ActivityAction.AUTH_MFA_DISABLED,
        clientIp: ip,
      });
    }
    return withAuthSecurityResponse(upstream);
  }

  if (method === 'POST' && subpath === '/two-factor/generate-backup-codes') {
    const preSessionUserId = await tryResolveExistingSessionUserId(request);
    const upstream = await getAuth().handler(request);
    if (upstream.status < 400 && preSessionUserId) {
      await recordUserAuthActivity({
        userId: preSessionUserId,
        action: ActivityAction.AUTH_MFA_BACKUP_CODES_REGENERATED,
        clientIp: ip,
      });
    }
    return withAuthSecurityResponse(upstream);
  }

  if (method === 'POST' && subpath === '/sign-out') {
    const preSessionUserId = await tryResolveExistingSessionUserId(request);
    const upstream = await getAuth().handler(request);
    if (upstream.status < 400 && preSessionUserId) {
      await recordUserAuthActivity({
        userId: preSessionUserId,
        action: ActivityAction.AUTH_LOGOUT,
        clientIp: ip,
      });
    }
    return withAuthSecurityResponse(upstream);
  }

  if (
    method === 'POST' &&
    (subpath === '/request-password-reset' || subpath === '/reset-password')
  ) {
    const limiter = getPasswordResetRateLimiter();
    const email =
      subpath === '/request-password-reset' ? await tryReadNormalizedEmail(request) : null;

    const ipDecision = await limiter.consume(`reset:ip:${ip}`);
    const acctDecision = email ? await limiter.consume(`reset:acct:${email}`) : null;

    if (!ipDecision.allowed || (acctDecision && !acctDecision.allowed)) {
      const retryAfter = Math.max(
        ipDecision.retryAfterSeconds,
        acctDecision?.retryAfterSeconds ?? 0,
      );
      await recordAccountOrAnonymousSecurityEvent({
        email,
        action: ActivityAction.AUTH_RATE_LIMITED,
        clientIp: ip,
        meta: { endpoint: subpath },
      });
      return createAuthRateLimitResponse(
        retryAfter,
        'Too many password reset requests. Please wait before trying again.',
      );
    }

    const upstream = await getAuth().handler(request);
    if (upstream.status < 400 && subpath === '/request-password-reset' && email) {
      await recordKnownUserEventByEmail({
        email,
        action: ActivityAction.AUTH_PASSWORD_RESET_REQUESTED,
        clientIp: ip,
      });
    }
    return withAuthSecurityResponse(upstream);
  }

  const upstream = await getAuth().handler(request);
  return withAuthSecurityResponse(upstream);
}
