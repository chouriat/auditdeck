import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { generate as generateTotp } from 'otplib';

import { startS3TestServer } from './helpers/s3-test-server';
import { startSmtpTestInbox } from './helpers/smtp-inbox';

declare global {
  interface Window {
    __auditdeckCspViolations?: string[];
  }
}

const zapFixture = readFileSync(
  path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../../packages/core/tests/fixtures/scanners/zap.json',
  ),
);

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

async function assertZeroAxeViolations(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(results.violations).toEqual([]);
}

async function createInternalWebsiteAuditFromWizard(page: Page): Promise<string> {
  await page.getByRole('link', { name: 'New audit', exact: true }).click();
  await expect(page).toHaveURL(/\/audits\/new$/);
  await page.getByRole('button', { name: '3. Profile details' }).click();
  await page
    .getByTestId('profile-field-block-purpose')
    .getByRole('combobox')
    .selectOption('ROUTINE_CONTROL_CHECK');
  await page
    .getByTestId('profile-field-block-independenceNote')
    .getByRole('textbox')
    .fill('Security audit team is independent from engineering.');
  await page.getByRole('button', { name: '5. Scope & authorization' }).click();
  await page.getByLabel('Record engagement authorization now').uncheck();
  await page.getByRole('button', { name: '6. Review & create' }).click();
  await page.getByRole('button', { name: 'Create audit' }).click();
  await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);
  return /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url())![1]!;
}

test.describe('Automation page (PLAN 8.1 to 8.3)', () => {
  test('gates passive checks on authorization, imports ZAP output as draft findings, and saves an overview with AI drafts off, with zero Axe or CSP violations', async ({
    page,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();
    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${Math.floor(Math.random() * 170) + 50}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const orgName = `Halden Security ${runId}`;
      const password = `OwnerPass!${runId}#2026`;

      await page.goto('/sign-up');
      await page.getByLabel('Full name').fill(`Ines Owner ${runId}`);
      await page.getByLabel('Organization name').fill(orgName);
      await page.getByLabel('Work email').fill(`owner-m8-${runId}@example.test`);
      await page.getByLabel('Password').fill(password);
      await page.getByRole('button', { name: 'Create account' }).click();
      await expect(page).toHaveURL(/\/mfa\/setup$/);
      await page.getByLabel('Confirm account password').fill(password);
      await page.getByRole('button', { name: 'Generate authenticator key' }).click();
      const secret = (await page.getByTestId('totp-secret').textContent())?.trim() ?? '';
      await page.getByLabel('6-digit verification code').fill(await generateTotp({ secret }));
      await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(page).toHaveURL(/\/$/);

      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(`${orgName} Portal`);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://portal.halden.example');
      await page.getByRole('button', { name: 'Create target' }).click();
      await expect(page.getByText(`Added target "${orgName} Portal".`)).toBeVisible();

      const auditId = await createInternalWebsiteAuditFromWizard(page);
      await page.goto(`/audits/${auditId}/automation`);
      await expect(page.getByRole('heading', { level: 1, name: 'Automation' })).toBeVisible();

      // 8.1: no authorization record yet, so passive checks cannot run.
      const passive = page.getByTestId('passive-checks-panel');
      await expect(passive.getByRole('button', { name: 'Run passive checks' })).toBeDisabled();

      // 8.2: preview, then import, the ZAP fixture.
      const scanner = page.getByTestId('scanner-import-panel');
      await scanner.getByLabel('Scanner file').setInputFiles({
        name: 'zap.json',
        mimeType: 'application/json',
        buffer: zapFixture,
      });
      await scanner.getByRole('button', { name: 'Preview findings' }).click();
      await expect(page.getByTestId('scanner-import-preview')).toBeVisible();
      await assertZeroAxeViolations(page);
      await scanner.getByRole('button', { name: /^Create 2 draft findings/ }).click();
      await expect(page.getByTestId('scanner-import-result')).toContainText(
        '2 draft findings created: F-001, F-002.',
      );

      // 8.3: AI drafts are off until an owner switches them on; a person can still write text.
      const ai = page.getByTestId('ai-drafts-panel');
      await expect(page.getByTestId('ai-drafts-unavailable')).toContainText('switched off');
      await ai.getByLabel('Summary overview').fill('Two web issues need attention before launch.');
      await ai.getByRole('button', { name: 'Save overview' }).click();
      await expect(ai.getByRole('status')).toHaveText('Overview saved.');
      await expect(page.getByTestId('ai-draft-badge')).toHaveCount(0);
      await assertZeroAxeViolations(page);

      await page.goto('/settings/organization');
      await page.getByLabel('Let AI draft summary and remediation text').check();
      await page.getByRole('button', { name: 'Save settings' }).click();
      await expect(page.getByText('Organization settings saved.')).toBeVisible();

      await page.goto(`/audits/${auditId}/automation`);
      await expect(page.getByTestId('ai-drafts-unavailable')).toContainText(
        'not set up on this server',
      );
      await expect(page.getByTestId('ai-summary-overview')).toHaveValue(
        'Two web issues need attention before launch.',
      );

      expect(await page.evaluate(() => window.__auditdeckCspViolations ?? [])).toEqual([]);
      expect(cspErrors).toEqual([]);
    } finally {
      await smtpInbox.close();
      await s3Server.close();
    }
  });
});
