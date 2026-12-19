import { expect, test } from '@playwright/test';

import { APP_NAME } from '@auditdeck/core';

function extractNonceFromCsp(cspHeader: string | undefined): string | null {
  if (!cspHeader) {
    return null;
  }
  const match = /'nonce-([A-Za-z0-9+/]+={0,2})'/.exec(cspHeader);
  return match?.[1] ?? null;
}

test.describe('Home page & security headers (NFR-1 / PLAN 2.4)', () => {
  test('renders accessible product heading and sets per-request CSP nonce + security headers on /, /api/v1/me, and static assets', async ({
    page,
    request,
  }) => {
    let staticAssetHeaders: Record<string, string> | null = null;
    page.on('response', (res) => {
      if (!staticAssetHeaders && res.url().includes('/_next/static/')) {
        staticAssetHeaders = res.headers();
      }
    });

    const response = await page.goto('/');
    expect(response).not.toBeNull();
    expect(response?.status()).toBe(200);

    const headers = response!.headers();
    expect(headers['x-powered-by']).toBeUndefined();
    expect(headers['x-xss-protection']).toBeUndefined();
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['referrer-policy']).toBe('strict-origin-when-cross-origin');
    expect(headers['permissions-policy']).toBe(
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    );

    const csp = headers['content-security-policy'];
    expect(csp).toBeDefined();
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("'strict-dynamic'");
    expect(csp).toContain("style-src 'self' 'unsafe-inline'");
    expect(csp).toContain("img-src 'self' data: blob:");
    expect(csp).toContain("font-src 'self'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    if (process.env.CI) {
      // Production build (`next start`) must never include 'unsafe-eval'
      expect(csp).not.toContain("'unsafe-eval'");
    }
    const firstNonce = extractNonceFromCsp(csp);
    expect(firstNonce).toBeTruthy();

    await expect(page).toHaveTitle(APP_NAME);
    await expect(page.getByRole('heading', { level: 1, name: APP_NAME })).toBeVisible();

    // Second request to `/` receives a distinct per-request CSP nonce
    const secondHome = await request.get('/');
    const secondNonce = extractNonceFromCsp(secondHome.headers()['content-security-policy']);
    expect(secondNonce).toBeTruthy();
    expect(secondNonce).not.toBe(firstNonce);

    // `/api/v1/me` carries the full security header set + Cache-Control: no-store
    const apiMe = await request.get('/api/v1/me');
    expect(apiMe.status()).toBe(401);
    const apiHeaders = apiMe.headers();
    expect(apiHeaders['cache-control']).toBe('no-store');
    expect(apiHeaders['x-content-type-options']).toBe('nosniff');
    expect(apiHeaders['referrer-policy']).toBe('strict-origin-when-cross-origin');
    expect(apiHeaders['permissions-policy']).toBe(
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    );
    expect(apiHeaders['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(apiHeaders['x-xss-protection']).toBeUndefined();

    // Excluded `/_next/static/*` assets still receive static security headers from next.config.ts
    expect(staticAssetHeaders).not.toBeNull();
    expect(staticAssetHeaders!['x-content-type-options']).toBe('nosniff');
    expect(staticAssetHeaders!['referrer-policy']).toBe('strict-origin-when-cross-origin');
    expect(staticAssetHeaders!['permissions-policy']).toBe(
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    );
    expect(staticAssetHeaders!['content-security-policy']).toContain("frame-ancestors 'none'");
  });
});
