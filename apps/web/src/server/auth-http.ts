import 'server-only';

import { getAuth } from './auth';
import { extractClientIp, getLoginRateLimiter, getPasswordResetRateLimiter } from './rate-limit';

function createAuthRateLimitResponse(retryAfterSeconds: number, message: string): Response {
  const cleanRetry = Math.max(1, Math.ceil(retryAfterSeconds));
  return new Response(
    JSON.stringify({
      code: 'RATE_LIMITED',
      message,
      error: {
        code: 'RATE_LIMITED',
        message,
      },
    }),
    {
      status: 429,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Retry-After': String(cleanRetry),
      },
    },
  );
}

function getAuthSubpath(urlString: string): string {
  const pathname = new URL(urlString).pathname.replace(/\/+$/, '');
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

function withNoStoreResponse(upstream: Response): Response {
  const headers = new Headers(upstream.headers);
  headers.set('Cache-Control', 'no-store');
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}

/**
 * Handles all `/api/auth/[...all]` requests, wrapping Better Auth with FR-5 / PLAN 2.3
 * token-bucket rate limiting on login, 2FA verification, and password-reset endpoints
 * and enforcing `Cache-Control: no-store`.
 */
export async function handleAuthRequest(request: Request): Promise<Response> {
  const method = request.method.toUpperCase();
  const subpath = getAuthSubpath(request.url);
  const ip = extractClientIp(request.headers);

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
    }
    return withNoStoreResponse(upstream);
  }

  if (
    method === 'POST' &&
    (subpath === '/two-factor/verify-totp' || subpath === '/two-factor/verify-backup-code')
  ) {
    // Per-IP budget; Better Auth's twoFactor plugin also locks the account after 10 failures.
    const limiter = getLoginRateLimiter();
    const ipKey = `mfa:ip:${ip}`;
    const ipDecision = await limiter.consume(ipKey);
    if (!ipDecision.allowed) {
      return createAuthRateLimitResponse(
        ipDecision.retryAfterSeconds,
        'Too many verification attempts. Please wait before trying again.',
      );
    }

    const upstream = await getAuth().handler(request);
    if (upstream.status < 400) {
      await limiter.refund(ipKey);
    }
    return withNoStoreResponse(upstream);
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
      return createAuthRateLimitResponse(
        retryAfter,
        'Too many password reset requests. Please wait before trying again.',
      );
    }

    const upstream = await getAuth().handler(request);
    return withNoStoreResponse(upstream);
  }

  const upstream = await getAuth().handler(request);
  return withNoStoreResponse(upstream);
}
