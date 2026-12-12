import { randomUUID } from 'node:crypto';

import { expect, test } from '@playwright/test';
import { generate as generateTotp } from 'otplib';

declare global {
  interface Window {
    __auditdeckCspViolations?: string[];
  }
}

test.describe('Authentication, mandatory Owner TOTP MFA, and CSP/CSRF enforcement (PLAN 2.3 & 2.4)', () => {
  test('signs up an organization owner, enforces MFA setup, shows 10 recovery codes once, signs out, signs back in with TOTP with zero CSP violations, and rejects foreign-Origin cookie mutations with 403', async ({
    page,
  }) => {
    const consoleCspErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error' && msg.text().toLowerCase().includes('content security policy')) {
        consoleCspErrors.push(msg.text());
      }
    });

    await page.addInitScript(() => {
      window.__auditdeckCspViolations = [];
      document.addEventListener('securitypolicyviolation', (event) => {
        window.__auditdeckCspViolations?.push(
          `${event.violatedDirective}:${event.blockedURI || 'inline'}`,
        );
      });
    });

    async function assertZeroCspViolations() {
      const domViolations = await page.evaluate(() => window.__auditdeckCspViolations ?? []);
      expect(domViolations).toEqual([]);
      expect(consoleCspErrors).toEqual([]);
    }

    const runId = randomUUID().slice(0, 8);
    const fullName = `Ada Auditor ${runId}`;
    const orgName = `Sentinel Audits ${runId}`;
    const email = `ada-${runId}@example.test`;
    const password = `AuditDeck!${runId}#2026`;

    // 1. Sign up on /sign-up
    await page.goto('/sign-up');
    await expect(
      page.getByRole('heading', { level: 1, name: 'Create your workspace' }),
    ).toBeVisible();
    await assertZeroCspViolations();

    await page.getByLabel('Full name').fill(fullName);
    await page.getByLabel('Organization name').fill(orgName);
    await page.getByLabel('Work email').fill(email);
    await page.getByLabel('Password').fill(password);
    await page.getByRole('button', { name: 'Create account' }).click();

    // 2. Owner is redirected to /mfa/setup, and /api/v1/me returns 403 MFA_REQUIRED until setup completes
    await expect(page).toHaveURL(/\/mfa\/setup$/);
    await expect(
      page.getByRole('heading', { level: 1, name: 'Multi-factor authentication' }),
    ).toBeVisible();
    await assertZeroCspViolations();

    const preMfaApi = await page.request.get('/api/v1/me');
    expect(preMfaApi.status()).toBe(403);
    const preMfaBody = (await preMfaApi.json()) as { error: { code: string } };
    expect(preMfaBody.error.code).toBe('MFA_REQUIRED');

    // Visiting `/` as an OWNER without MFA redirects back to `/mfa/setup` (PLAN 2.3)
    await page.goto('/');
    await expect(page).toHaveURL(/\/mfa\/setup$/);

    // 3. Confirm password & enable TOTP MFA using `otplib` (data: QR image must pass img-src CSP)
    await page.getByLabel('Confirm account password').fill(password);
    await page.getByRole('button', { name: 'Generate authenticator key' }).click();

    await expect(page.getByAltText('Scan this QR code in your authenticator app')).toBeVisible();
    await assertZeroCspViolations();

    const secretLocator = page.getByTestId('totp-secret');
    await expect(secretLocator).toBeVisible();
    const totpSecret = (await secretLocator.textContent())?.trim() ?? '';
    expect(totpSecret.length).toBeGreaterThan(10);

    const setupTotpCode = await generateTotp({ secret: totpSecret });
    await page.getByLabel('6-digit verification code').fill(setupTotpCode);
    await page.getByRole('button', { name: 'Verify and enable MFA' }).click();

    // 4. Verify 10 single-use recovery codes are displayed once, then continue to workspace
    const recoveryCodeItems = page.getByTestId('recovery-code');
    await expect(recoveryCodeItems).toHaveCount(10);
    await assertZeroCspViolations();
    await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();

    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByText(orgName)).toBeVisible();
    await expect(page.getByText('MFA enabled')).toBeVisible();
    await assertZeroCspViolations();

    const postMfaApi = await page.request.get('/api/v1/me');
    expect(postMfaApi.status()).toBe(200);

    // Cookie-authenticated mutating request with foreign Origin -> 403 (PLAN 2.4 Verify)
    const foreignOriginMutation = await page.request.patch('/api/v1/me', {
      headers: {
        Origin: 'https://evil.example',
      },
      data: { name: 'CSRF Blocked' },
    });
    expect(foreignOriginMutation.status()).toBe(403);
    const foreignBody = (await foreignOriginMutation.json()) as { error: { code: string } };
    expect(foreignBody.error.code).toBe('FORBIDDEN');

    // 5. Sign out -> redirected to /sign-in
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page).toHaveURL(/\/sign-in$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Sign in' })).toBeVisible();
    await assertZeroCspViolations();

    // 6. Sign back in with email + password -> challenged for TOTP on /mfa/verify
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Password').fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();

    await expect(page).toHaveURL(/\/mfa\/verify$/);
    await expect(
      page.getByRole('heading', { level: 1, name: 'Two-factor verification' }),
    ).toBeVisible();
    await assertZeroCspViolations();

    const loginTotpCode = await generateTotp({ secret: totpSecret });
    await page.getByLabel('6-digit authenticator code').fill(loginTotpCode);
    await page.getByRole('button', { name: 'Verify and sign in' }).click();

    // 7. Authenticated workspace session active with zero CSP violations across the entire journey
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByText(orgName)).toBeVisible();
    await expect(page.getByText('MFA enabled')).toBeVisible();
    await assertZeroCspViolations();
  });
});
