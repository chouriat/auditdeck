import { randomUUID } from 'node:crypto';

import { expect, test, type Page } from '@playwright/test';
import { generate as generateTotp } from 'otplib';

declare global {
  interface Window {
    __auditdeckCspViolations?: string[];
  }
}

async function attachCspViolationMonitor(page: Page, consoleErrors: string[]): Promise<void> {
  page.on('console', (msg) => {
    if (msg.type() === 'error' && msg.text().toLowerCase().includes('content security policy')) {
      consoleErrors.push(msg.text());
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
}

async function assertZeroCspViolations(page: Page, consoleErrors: string[]): Promise<void> {
  const domViolations = await page.evaluate(() => window.__auditdeckCspViolations ?? []);
  expect(domViolations).toEqual([]);
  expect(consoleErrors).toEqual([]);
}

test.describe('Auditees and targets management (FR-10, FR-92 / PLAN 3.1)', () => {
  test('owner verifies self-auditee delete guard, creates a supplier auditee, verifies dynamic target identifier fields, and creates a WEBSITE target', async ({
    page,
  }) => {
    const cspErrors: string[] = [];
    await attachCspViolationMonitor(page, cspErrors);

    const ipOctet = (Math.floor(Math.random() * 200) + 20).toString();
    await page.context().setExtraHTTPHeaders({
      'x-forwarded-for': `203.0.113.${ipOctet}`,
    });

    const runId = randomUUID().slice(0, 8);
    const ownerName = `Nadia Owner ${runId}`;
    const orgName = `Bastion Labs ${runId}`;
    const ownerEmail = `owner-targets-${runId}@example.test`;
    const ownerPassword = `OwnerPass!${runId}#2026`;
    const supplierName = `CloudVault Payments ${runId}`;

    // 1. Owner signs up and completes mandatory TOTP MFA setup
    await page.goto('/sign-up');
    await page.getByLabel('Full name').fill(ownerName);
    await page.getByLabel('Organization name').fill(orgName);
    await page.getByLabel('Work email').fill(ownerEmail);
    await page.getByLabel('Password').fill(ownerPassword);
    await page.getByRole('button', { name: 'Create account' }).click();

    await expect(page).toHaveURL(/\/mfa\/setup$/);
    await page.getByLabel('Confirm account password').fill(ownerPassword);
    await page.getByRole('button', { name: 'Generate authenticator key' }).click();

    const totpSecret = (await page.getByTestId('totp-secret').textContent())?.trim() ?? '';
    expect(totpSecret.length).toBeGreaterThan(10);

    const setupTotpCode = await generateTotp({ secret: totpSecret });
    await page.getByLabel('6-digit verification code').fill(setupTotpCode);
    await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
    await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();

    await expect(page).toHaveURL(/\/$/);
    await assertZeroCspViolations(page, cspErrors);

    // 2. Navigate to Auditees & targets and verify the bootstrapped isSelf auditee cannot be deleted
    await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
    await expect(page).toHaveURL(/\/auditees$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Auditees & targets' })).toBeVisible();
    await expect(page.getByTestId('auditees-list')).toContainText(orgName);
    await expect(page.getByTestId('auditees-list')).toContainText('Own organization');

    await page.getByRole('link', { name: orgName }).click();
    await expect(page).toHaveURL(/\/auditees\/[^/]+$/);
    await expect(page.getByRole('button', { name: 'Delete auditee' })).toBeDisabled();
    await expect(page.getByTestId('self-auditee-delete-guard')).toBeVisible();
    await assertZeroCspViolations(page, cspErrors);

    // 3. Return to directory and create a supplier auditee
    await page.getByRole('link', { name: 'Back to auditees & targets' }).click();
    await expect(page).toHaveURL(/\/auditees$/);

    await page.getByLabel('Auditee name').fill(supplierName);
    await page.getByLabel('Primary contact name (optional)').fill('Samira Haddad');
    await page.getByLabel('Primary contact email (optional)').fill('samira@cloudvault.example');
    await page.getByLabel('Primary contact role (optional)').fill('CISO');
    await page.getByRole('button', { name: 'Create auditee' }).click();

    await expect(page.getByText(`Created auditee "${supplierName}".`)).toBeVisible();
    await expect(page.getByTestId('auditees-list')).toContainText(supplierName);
    await expect(page.getByTestId('auditees-list')).toContainText('Supplier / client');

    // 4. Open supplier detail page and verify dynamic identifier fields change with TargetType
    await page.getByRole('link', { name: supplierName }).click();
    await expect(page).toHaveURL(/\/auditees\/[^/]+$/);
    await expect(page.getByRole('heading', { level: 1, name: supplierName })).toBeVisible();

    await page.getByRole('button', { name: 'Add target' }).click();

    // ORGANIZATION hides all technical identifier textareas
    await page.getByLabel('Target type').selectOption('ORGANIZATION');
    await expect(page.getByTestId('organization-target-identifiers-notice')).toBeVisible();
    await expect(page.getByLabel('Website URLs')).toHaveCount(0);
    await expect(page.getByLabel('Bundle IDs')).toHaveCount(0);
    await expect(page.getByLabel('IP ranges / CIDRs')).toHaveCount(0);

    // MOBILE_IOS shows Bundle IDs + App Store links
    await page.getByLabel('Target type').selectOption('MOBILE_IOS');
    await expect(page.getByLabel('Bundle IDs')).toBeVisible();
    await expect(page.getByLabel('App Store links')).toBeVisible();
    await expect(page.getByLabel('Domains')).toHaveCount(0);
    await expect(page.getByLabel('IP ranges / CIDRs')).toHaveCount(0);

    // INFRASTRUCTURE shows IP ranges / CIDRs + Cloud accounts
    await page.getByLabel('Target type').selectOption('INFRASTRUCTURE');
    await expect(page.getByLabel('IP ranges / CIDRs')).toBeVisible();
    await expect(page.getByLabel('Cloud accounts')).toBeVisible();
    await expect(page.getByLabel('Bundle IDs')).toHaveCount(0);

    // WEBSITE shows Website URLs + Domains
    await page.getByLabel('Target type').selectOption('WEBSITE');
    await expect(page.getByLabel('Website URLs')).toBeVisible();
    await expect(page.getByLabel('Domains')).toBeVisible();
    await expect(page.getByLabel('IP ranges / CIDRs')).toHaveCount(0);

    // 5. Create a WEBSITE target for the supplier auditee
    await page.getByLabel('Target name').fill('CloudVault Checkout Portal');
    await page.getByLabel('Environment').fill('production');
    await page.getByLabel('Website URLs').fill('https://pay.cloudvault.example');
    await page.getByLabel('Domains').fill('pay.cloudvault.example');
    await page.getByLabel('Technologies (optional)').fill('Next.js, PostgreSQL');
    await page.getByLabel('Owner name').fill('Alex Martin');
    await page.getByLabel('Owner email').fill('alex@cloudvault.example');
    await page.getByLabel('Owner role').fill('Platform Lead');
    await page.getByRole('button', { name: 'Create target' }).click();

    await expect(page.getByText('Added target "CloudVault Checkout Portal".')).toBeVisible();

    const targetsList = page.getByTestId('auditee-targets-list');
    await expect(targetsList).toContainText('CloudVault Checkout Portal');
    await expect(targetsList).toContainText('Website');
    await expect(targetsList).toContainText('production');
    await expect(targetsList).toContainText('https://pay.cloudvault.example');
    await expect(targetsList).toContainText('pay.cloudvault.example');
    await expect(targetsList).toContainText('Next.js, PostgreSQL');
    await expect(targetsList).toContainText('Alex Martin');

    // 6. Edit target environment and verify update persists
    await page.getByRole('button', { name: 'Edit target' }).click();
    await page.getByLabel('Environment').fill('pre-production');
    await page.getByRole('button', { name: 'Save target' }).click();

    await expect(page.getByText('Updated target "CloudVault Checkout Portal".')).toBeVisible();
    await expect(targetsList).toContainText('pre-production');

    // 7. Return to auditees directory and verify supplier target preview is visible
    await page.getByRole('link', { name: 'Back to auditees & targets' }).click();
    await expect(page).toHaveURL(/\/auditees$/);
    await expect(page.getByTestId('auditees-list')).toContainText('CloudVault Checkout Portal');
    await expect(page.getByTestId('auditees-list')).toContainText('pre-production');
    await assertZeroCspViolations(page, cspErrors);
  });
});
