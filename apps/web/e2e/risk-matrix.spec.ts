import { randomUUID } from 'node:crypto';

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { generate as generateTotp } from 'otplib';

import { startSmtpTestInbox } from './helpers/smtp-inbox';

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

async function assertZeroAxeViolations(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(results.violations).toEqual([]);
}

test.describe('5×5 Risk matrix view, cell drill-down & accessible table fallback (FR-42 / PLAN 5.3)', () => {
  test('renders 5×5 open-finding counts & legend, drills down from cell (4,4) and accessible table fallback into filtered findings, and passes Axe & CSP checks', async ({
    page,
  }) => {
    const smtpInbox = await startSmtpTestInbox();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 170) + 55;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Maya Owner ${runId}`;
      const orgName = `Vanguard Audit ${runId}`;
      const ownerEmail = `owner-t53-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;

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
      const ownerTotpSecret = (await page.getByTestId('totp-secret').textContent())?.trim() ?? '';
      await page
        .getByLabel('6-digit verification code')
        .fill(await generateTotp({ secret: ownerTotpSecret }));
      await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(page).toHaveURL(/\/$/);

      // 2. Create a WEBSITE target and an internal website security audit
      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(`${orgName} Web App`);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://app.vanguard.example');
      await page.getByRole('button', { name: 'Create target' }).click();
      await expect(page.getByText(`Added target "${orgName} Web App".`)).toBeVisible();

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
        .fill('Internal security audit function is independent from engineering.');
      await page.getByRole('button', { name: '5. Scope & authorization' }).click();
      await page.getByLabel('Record engagement authorization now').uncheck();
      await page.getByRole('button', { name: '6. Review & create' }).click();
      await page.getByRole('button', { name: 'Create audit' }).click();

      await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);

      // 3. Mark IG-03 (defaultSeverity HIGH -> 4×4) FAIL and create High finding F-001 (SPEC §11.3)
      await page.getByTestId('workspace-item-row-IG-03').click();
      await page.getByTestId('item-result-btn-FAIL').click();
      await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');
      await page.getByTestId('create-finding-prompt-btn').click();
      await expect(page.getByTestId('finding-live-risk-badge')).toContainText(
        'High · Score 16 (4×4)',
      );
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-001');

      // Create Critical finding F-002 (5×5) and a second 4×4 finding F-003 marked FIXED (non-open)
      await page.getByTestId('new-finding-btn').click();
      await page
        .getByTestId('finding-title-input')
        .fill('Vertical access control bypass on /admin/users');
      await page.getByTestId('finding-area-select').selectOption('AC');
      await page.getByTestId('finding-likelihood-select').selectOption('5');
      await page.getByTestId('finding-impact-select').selectOption('5');
      await page
        .getByTestId('finding-description-input')
        .fill('Standard user can invoke administrative user management endpoints.');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-002');

      await page.getByTestId('new-finding-btn').click();
      await page
        .getByTestId('finding-title-input')
        .fill('Already-fixed HSTS preload header omission');
      await page.getByTestId('finding-area-select').selectOption('SC');
      await page.getByTestId('finding-likelihood-select').selectOption('4');
      await page.getByTestId('finding-impact-select').selectOption('4');
      await page
        .getByTestId('finding-description-input')
        .fill('HSTS header was patched and deployed during testing.');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-003');

      await page.getByTestId('finding-status-select').selectOption('FIXED');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('finding-form-notice')).toContainText(
        'Saved changes to F-003.',
      );

      // 4. Open Risk Matrix view: verify cell (4,4) = 1 open (excludes FIXED F-003), cell (5,5) = 1 open, legend, table fallback, and Axe WCAG 2.2 AA
      await page.getByTestId('workspace-tab-risk-matrix').click();
      await expect(page.getByTestId('workspace-top-view-risk-matrix')).toBeVisible();
      await expect(page.getByTestId('risk-matrix-count-4-4')).toHaveText('1');
      await expect(page.getByTestId('risk-matrix-count-5-5')).toHaveText('1');
      await expect(page.getByTestId('risk-matrix-count-3-3')).toHaveText('0');
      await expect(page.getByTestId('risk-matrix-legend-CRITICAL')).toContainText('1 open');
      await expect(page.getByTestId('risk-matrix-legend-HIGH')).toContainText('1 open');
      await expect(page.getByTestId('risk-matrix-totals-summary')).toHaveText(
        '2 open of 3 total recorded findings',
      );
      await expect(page.getByTestId('risk-matrix-table-fallback')).toBeVisible();
      await expect(page.getByTestId('risk-matrix-grand-total')).toHaveText('2');

      await assertZeroAxeViolations(page);

      // 5. Click cell (4,4) -> switches to Findings list filtered to open (4,4) findings (F-001 only!)
      await page.getByTestId('risk-matrix-cell-4-4').click();
      await expect(page.getByTestId('workspace-top-view-findings')).toBeVisible();
      await expect(page.getByTestId('findings-cell-filter-banner')).toContainText(
        'Filtered by Risk Matrix cell (4,4)',
      );
      await expect(page.getByTestId('finding-row-F-001')).toBeVisible();
      await expect(page.getByTestId('finding-row-F-002')).toHaveCount(0);
      await expect(page.getByTestId('finding-row-F-003')).toHaveCount(0);

      await assertZeroAxeViolations(page);

      // Return directly via "← Back to risk matrix" button and drill down via the accessible table fallback button for cell (5,5)
      await page.getByTestId('back-to-risk-matrix-btn').click();
      await expect(page.getByTestId('workspace-top-view-risk-matrix')).toBeVisible();
      await page.getByTestId('risk-matrix-table-btn-5-5').click();
      await expect(page.getByTestId('findings-cell-filter-banner')).toContainText(
        'Filtered by Risk Matrix cell (5,5)',
      );
      await expect(page.getByTestId('finding-row-F-002')).toBeVisible();
      await expect(page.getByTestId('finding-row-F-001')).toHaveCount(0);

      // Clear cell filter -> all 3 findings appear again
      await page.getByTestId('clear-cell-filter-btn').click();
      await expect(page.getByTestId('findings-cell-filter-banner')).toHaveCount(0);
      await expect(page.getByTestId('finding-row-F-001')).toBeVisible();
      await expect(page.getByTestId('finding-row-F-002')).toBeVisible();
      await expect(page.getByTestId('finding-row-F-003')).toBeVisible();

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await smtpInbox.close();
    }
  });
});
