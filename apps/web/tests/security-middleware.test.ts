import { createHmac } from 'node:crypto';

import { NextRequest } from 'next/server';
import { beforeAll, describe, expect, it } from 'vitest';

import { proxy } from '../src/proxy';
import {
  extractVerifiedTwoFactorIdentifier,
  sanitizeActivityMeta,
} from '../src/server/activity-log';
import { getAuth } from '../src/server/auth';
import {
  applySecurityHeaders,
  BETTER_AUTH_COOKIE_PREFIX,
  buildAllowedAppOrigins,
  buildContentSecurityPolicy,
  buildStaticSecurityHeaders,
  CSP_NONCE_HEADER,
  evaluateCookieCsrf,
  generateCspNonce,
  hasBetterAuthSessionCookie,
  HSTS_HEADER_VALUE,
  PERMISSIONS_POLICY_VALUE,
  REFERRER_POLICY_VALUE,
  resolveS3ConnectSrcOrigins,
  shouldSendHsts,
} from '../src/server/security-headers';

const TEST_SECRET = 's'.repeat(48);

describe('Security headers & CSP nonce builder (NFR-1 / PLAN 2.4)', () => {
  beforeAll(() => {
    process.env.APP_NAME ??= 'AuditDeck';
    process.env.APP_URL ??= 'http://127.0.0.1:3000';
    process.env.BETTER_AUTH_URL ??= 'http://127.0.0.1:3000';
    process.env.BETTER_AUTH_SECRET ??= TEST_SECRET;
    process.env.DATABASE_URL ??= 'postgresql://postgres@127.0.0.1:5432/auditdeck';
    process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
    process.env.S3_REGION ??= 'us-east-1';
    process.env.S3_BUCKET ??= 'evidence';
    process.env.S3_ACCESS_KEY_ID ??= 'k'.repeat(16);
    process.env.S3_SECRET_ACCESS_KEY ??= 'p'.repeat(24);
    process.env.S3_FORCE_PATH_STYLE ??= 'true';
    process.env.SMTP_HOST ??= '127.0.0.1';
    process.env.SMTP_PORT ??= '1025';
    process.env.EMAIL_FROM ??= 'noreply@example.test';
  });

  it('generates distinct cryptographic Base64 nonces and includes unsafe-eval only in development', () => {
    const nonceA = generateCspNonce();
    const nonceB = generateCspNonce();
    expect(nonceA).not.toBe(nonceB);
    expect(nonceA).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);

    const prodCsp = buildContentSecurityPolicy({ nonce: nonceA, nodeEnv: 'production' });
    expect(prodCsp).toContain("default-src 'self'");
    expect(prodCsp).toContain(`script-src 'self' 'nonce-${nonceA}' 'strict-dynamic'`);
    expect(prodCsp).not.toContain("'unsafe-eval'");
    expect(prodCsp).toContain("style-src 'self' 'unsafe-inline'");
    expect(prodCsp).toContain("img-src 'self' data: blob:");
    expect(prodCsp).toContain("font-src 'self'");
    expect(prodCsp).toContain("connect-src 'self'");
    expect(prodCsp).toContain("object-src 'none'");
    expect(prodCsp).toContain("base-uri 'self'");
    expect(prodCsp).toContain("form-action 'self'");
    expect(prodCsp).toContain("frame-ancestors 'none'");

    const testCsp = buildContentSecurityPolicy({ nonce: nonceA, nodeEnv: 'test' });
    expect(testCsp).not.toContain("'unsafe-eval'");

    const devCsp = buildContentSecurityPolicy({ nonce: nonceA, nodeEnv: 'development' });
    expect(devCsp).toContain(`script-src 'self' 'nonce-${nonceA}' 'strict-dynamic' 'unsafe-eval'`);

    expect(
      resolveS3ConnectSrcOrigins({
        s3Endpoint: 'http://127.0.0.1:9000',
        s3Bucket: 'evidence',
        s3ForcePathStyle: true,
      }),
    ).toEqual(['http://127.0.0.1:9000']);
    expect(
      resolveS3ConnectSrcOrigins({
        s3Endpoint: 'https://s3.eu-west-1.amazonaws.com',
        s3Bucket: 'evidence',
        s3ForcePathStyle: false,
      }),
    ).toEqual(['https://evidence.s3.eu-west-1.amazonaws.com']);

    const s3Csp = buildContentSecurityPolicy({
      nonce: nonceA,
      nodeEnv: 'production',
      connectSrcOrigins: ['https://evidence.s3.eu-west-1.amazonaws.com'],
    });
    expect(s3Csp).toContain("connect-src 'self' https://evidence.s3.eu-west-1.amazonaws.com");
  });

  it('decides HSTS strictly from NODE_ENV=production and https:// APP_URL without preload, omitting X-XSS-Protection', () => {
    expect(shouldSendHsts({ nodeEnv: 'production', appUrl: 'https://audit.example.com' })).toBe(
      true,
    );
    expect(shouldSendHsts({ nodeEnv: 'production', appUrl: 'http://127.0.0.1:3000' })).toBe(false);
    expect(shouldSendHsts({ nodeEnv: 'development', appUrl: 'https://audit.example.com' })).toBe(
      false,
    );

    const prodHeaders = buildStaticSecurityHeaders({
      nodeEnv: 'production',
      appUrl: 'https://audit.example.com/workspace',
    });
    expect(prodHeaders['Strict-Transport-Security']).toBe(HSTS_HEADER_VALUE);
    expect(prodHeaders['Strict-Transport-Security']).not.toContain('preload');
    expect(prodHeaders['X-Content-Type-Options']).toBe('nosniff');
    expect(prodHeaders['X-Frame-Options']).toBe('DENY');
    expect(prodHeaders['Referrer-Policy']).toBe(REFERRER_POLICY_VALUE);
    expect(prodHeaders['Permissions-Policy']).toBe(PERMISSIONS_POLICY_VALUE);
    expect(prodHeaders['X-XSS-Protection']).toBeUndefined();

    const target = new Headers({ 'X-XSS-Protection': '1; mode=block' });
    applySecurityHeaders(target, {
      nodeEnv: 'production',
      appUrl: 'https://audit.example.com',
      csp: "frame-ancestors 'none'",
    });
    expect(target.get('x-xss-protection')).toBeNull();
    expect(target.get('strict-transport-security')).toBe(HSTS_HEADER_VALUE);
  });
});

describe('Cookie-authenticated CSRF origin check and Next.js proxy (PLAN 2.4)', () => {
  it('detects Better Auth session cookies independently of Authorization headers and compares Origin against APP_URL', () => {
    // Pin Better Auth's configured cookiePrefix to the exact prefix checked by CSRF middleware
    expect(getAuth().options.advanced?.cookiePrefix).toBe(BETTER_AUTH_COOKIE_PREFIX);

    expect(hasBetterAuthSessionCookie(null)).toBe(false);
    expect(hasBetterAuthSessionCookie('theme=dark; locale=en')).toBe(false);
    expect(hasBetterAuthSessionCookie(`${BETTER_AUTH_COOKIE_PREFIX}.session_token=`)).toBe(false);
    expect(hasBetterAuthSessionCookie(`${BETTER_AUTH_COOKIE_PREFIX}.session_token=abc.sig`)).toBe(
      true,
    );
    expect(
      hasBetterAuthSessionCookie(`__Secure-${BETTER_AUTH_COOKIE_PREFIX}.session_token=abc.sig`),
    ).toBe(true);
    expect(hasBetterAuthSessionCookie(`${BETTER_AUTH_COOKIE_PREFIX}.two_factor=2fa-123.sig`)).toBe(
      true,
    );
    expect(hasBetterAuthSessionCookie('custom-prefix.session_token=abc.sig', 'custom-prefix')).toBe(
      true,
    );

    // Request carrying BOTH session cookie AND Bearer token MUST still undergo CSRF check
    const dualAuthForeign = evaluateCookieCsrf({
      method: 'PATCH',
      headers: new Headers({
        Cookie: '__Secure-better-auth.session_token=tok.sig',
        Authorization: 'Bearer mobile-token',
        Host: 'evil.example',
        Origin: 'https://evil.example',
      }),
      appUrl: 'https://audit.example.com',
      nodeEnv: 'production',
    });
    expect(dualAuthForeign).toEqual({ allowed: false, reason: 'foreign_origin' });

    // Pure Bearer request without session cookie is allowed without Origin
    const pureBearer = evaluateCookieCsrf({
      method: 'PATCH',
      headers: new Headers({
        Authorization: 'Bearer mobile-token',
      }),
      appUrl: 'https://audit.example.com',
      nodeEnv: 'production',
    });
    expect(pureBearer).toEqual({ allowed: true });

    // Missing Origin falls back to Sec-Fetch-Site === 'same-origin'
    const sameOriginFetchSite = evaluateCookieCsrf({
      method: 'POST',
      headers: new Headers({
        Cookie: 'better-auth.session_token=tok.sig',
        'Sec-Fetch-Site': 'same-origin',
      }),
      appUrl: 'https://audit.example.com',
      nodeEnv: 'production',
    });
    expect(sameOriginFetchSite).toEqual({ allowed: true });

    const crossSiteFetchSite = evaluateCookieCsrf({
      method: 'POST',
      headers: new Headers({
        Cookie: 'better-auth.session_token=tok.sig',
        'Sec-Fetch-Site': 'cross-site',
      }),
      appUrl: 'https://audit.example.com',
      nodeEnv: 'production',
    });
    expect(crossSiteFetchSite).toEqual({ allowed: false, reason: 'missing_origin' });

    const noOriginNoFetchSite = evaluateCookieCsrf({
      method: 'DELETE',
      headers: new Headers({
        Cookie: 'better-auth.session_token=tok.sig',
      }),
      appUrl: 'https://audit.example.com',
      nodeEnv: 'production',
    });
    expect(noOriginNoFetchSite).toEqual({ allowed: false, reason: 'missing_origin' });

    // Loopback alias enabled outside production, disabled in production
    expect(
      buildAllowedAppOrigins('http://localhost:3000', 'development').has('http://127.0.0.1:3000'),
    ).toBe(true);
    expect(
      buildAllowedAppOrigins('http://localhost:3000', 'production').has('http://127.0.0.1:3000'),
    ).toBe(false);
  });

  it('stamps per-request CSP + static security headers in proxy() and returns 403 on foreign-Origin cookie mutations', async () => {
    const homeResponse = proxy(new NextRequest('http://127.0.0.1:3000/'));
    expect(homeResponse.status).toBe(200);
    const homeCsp = homeResponse.headers.get('content-security-policy') ?? '';
    expect(homeCsp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/]+=*' 'strict-dynamic'/);
    expect(homeCsp).toContain("frame-ancestors 'none'");
    expect(homeResponse.headers.get('x-content-type-options')).toBe('nosniff');
    expect(homeResponse.headers.get('referrer-policy')).toBe(REFERRER_POLICY_VALUE);
    expect(homeResponse.headers.get('permissions-policy')).toBe(PERMISSIONS_POLICY_VALUE);
    expect(homeResponse.headers.get('x-xss-protection')).toBeNull();
    // Forwarded x-nonce header reaches downstream Server Components
    expect(homeResponse.headers.get(`x-middleware-request-${CSP_NONCE_HEADER}`)).toBeTruthy();

    const csrfBlocked = proxy(
      new NextRequest('http://127.0.0.1:3000/api/v1/me', {
        method: 'PATCH',
        headers: {
          Cookie: 'better-auth.session_token=tok.sig',
          Origin: 'https://attacker.example',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Pwned' }),
      }),
    );
    expect(csrfBlocked.status).toBe(403);
    expect(csrfBlocked.headers.get('cache-control')).toBe('no-store');
    expect(csrfBlocked.headers.get('x-content-type-options')).toBe('nosniff');
    expect(csrfBlocked.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    await expect(csrfBlocked.json()).resolves.toMatchObject({
      error: { code: 'FORBIDDEN' },
    });
  });

  it('redacts sensitive keys and hashes client IPs in ActivityLog metadata while verifying 2FA challenge cookies', () => {
    const meta = sanitizeActivityMeta(
      {
        method: 'totp',
        endpoint: '/sign-in/email',
        password: 'never',
        resetToken: 'never',
        totpSecret: 'never',
        backupCodes: ['never'],
        rawIp: '203.0.113.5',
        nested: {
          allowedFlag: true,
          cookieHeader: 'never',
        },
      },
      '203.0.113.5',
    );

    expect(meta).toBeDefined();
    expect(meta?.['method']).toBe('totp');
    expect(meta?.['endpoint']).toBe('/sign-in/email');
    expect(meta?.['ipHash']).toMatch(/^[0-9a-f]{16}$/);
    expect(JSON.stringify(meta)).not.toContain('203.0.113.5');
    expect(JSON.stringify(meta)).not.toContain('never');
    expect((meta?.['nested'] as Record<string, unknown>)['allowedFlag']).toBe(true);

    const val = '2fa-challenge987654';
    const sig = createHmac('sha256', TEST_SECRET).update(val).digest('base64');
    const validCookie = `better-auth.two_factor=${encodeURIComponent(`${val}.${sig}`)}`;
    expect(extractVerifiedTwoFactorIdentifier(validCookie, TEST_SECRET)).toBe(val);
    expect(
      extractVerifiedTwoFactorIdentifier(
        'better-auth.two_factor=2fa-challenge987654.bad',
        TEST_SECRET,
      ),
    ).toBeNull();
  });
});
