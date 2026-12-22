import { randomUUID } from 'node:crypto';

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

// Minimal valid 1x1 transparent PNG (67 bytes)
const VALID_PNG_BUFFER = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
]);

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
  const match = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url());
  expect(match).not.toBeNull();
  return match![1]!;
}

test.describe('Findings CRUD, AC-03 CRITICAL 5×5 pre-fill, live risk badge, CVSS 4.0 & evidence (FR-34, FR-40 / PLAN 5.1)', () => {
  test('creating from failed item AC-03 links the item and pre-fills CRITICAL 5×5, updates live risk badge & publish blockers, attaches evidence, persists edits/deletes, and passes Axe & CSP checks', async ({
    page,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 170) + 50;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Nadia Owner ${runId}`;
      const orgName = `Aegis Assurance ${runId}`;
      const ownerEmail = `owner-t51-${runId}@example.test`;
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

      // 2. Create a WEBSITE target and an internal website audit (web-app-security-audit)
      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(`${orgName} Admin Portal`);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://portal.aegis.example');
      await page.getByRole('button', { name: 'Create target' }).click();
      await expect(page.getByText(`Added target "${orgName} Admin Portal".`)).toBeVisible();

      const auditId = await createInternalWebsiteAuditFromWizard(page);
      await page.goto(`/audits/${auditId}`);
      await expect(page.getByTestId('workspace-tab-findings')).toHaveText('Findings 0');

      // 3. Navigate to Area AC, select AC-03, mark FAIL, and click "Create finding"
      await page.getByTestId('workspace-area-btn-AC').click();
      await page.getByTestId('workspace-item-row-AC-03').click();
      await expect(page.getByTestId('detail-item-key')).toHaveText('AC-03');

      await page.getByTestId('item-result-btn-FAIL').click();
      await expect(page.getByTestId('create-finding-prompt')).toBeVisible();
      await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');

      await page.getByTestId('create-finding-prompt-btn').click();

      // 4. PLAN 5.1 Verify: creating from item AC-03 links the item and pre-fills CRITICAL 5×5
      await expect(page.getByTestId('workspace-top-view-findings')).toBeVisible();
      await expect(page.getByTestId('finding-prefill-banner')).toContainText('AC-03');
      await expect(page.getByTestId('finding-title-input')).toHaveValue(
        'Role and permission enforcement (vertical access control)',
      );
      await expect(page.getByTestId('finding-area-select')).toHaveValue('AC');
      await expect(page.getByTestId('finding-likelihood-select')).toHaveValue('5');
      await expect(page.getByTestId('finding-impact-select')).toHaveValue('5');
      await expect(page.getByTestId('finding-live-risk-badge')).toContainText(
        'Critical · Score 25 (5×5)',
      );
      await expect(page.getByTestId('finding-link-item-AC-03')).toBeChecked();
      await expect(page.getByTestId('finding-remediation-input')).toHaveValue(
        'Centralize authorization checks; deny by default.',
      );
      await expect(page.getByTestId('finding-references-input')).toContainText('ASVS 5.0 V8');

      // Run WCAG 2.2 AA Axe audit on the pre-filled finding create editor
      const axeCreateScan = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
        .analyze();
      expect(axeCreateScan.violations).toEqual([]);

      // 5. Verify live risk badge updates reactively when likelihood/impact selects change
      await page.getByTestId('finding-likelihood-select').selectOption('4');
      await page.getByTestId('finding-impact-select').selectOption('4');
      await expect(page.getByTestId('finding-live-risk-badge')).toContainText(
        'High · Score 16 (4×4)',
      );

      // Restore 5×5 CRITICAL and verify CVSS 4.0 regex validation rejects CVSS 3.1 vector
      await page.getByTestId('finding-likelihood-select').selectOption('5');
      await page.getByTestId('finding-impact-select').selectOption('5');
      await expect(page.getByTestId('finding-live-risk-badge')).toContainText(
        'Critical · Score 25 (5×5)',
      );

      await page
        .getByTestId('finding-cvss-vector-input')
        .fill('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('finding-form-error')).toContainText('CVSS 4.0 vector');

      // Enter valid CVSS 4.0 vector (server computes score 8.6 High) and save F-001
      const validCvss4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N';
      await page.getByTestId('finding-cvss-vector-input').fill(validCvss4);
      await expect(page.getByTestId('finding-cvss-live-score')).toContainText('CVSS 8.6 · High');
      await expect(page.getByTestId('finding-cvss-risk-mismatch-note')).toBeVisible();
      await page
        .getByTestId('finding-affected-asset-input')
        .fill('https://portal.aegis.example/admin/roles');
      await page.getByTestId('save-finding-btn').click();

      await expect(page.getByTestId('finding-form-notice')).toContainText('Created finding F-001.');
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-001');
      await expect(page.getByTestId('finding-row-F-001')).toBeVisible();
      await expect(page.getByTestId('finding-row-risk-F-001')).toContainText('Critical · 25 (5×5)');
      await expect(page.getByTestId('finding-row-cvss-F-001')).toContainText('CVSS 8.6 · High');
      await expect(page.getByTestId('workspace-tab-findings')).toHaveText('Findings 1');

      // Live publish-gate sync: unverified Critical finding F-001 immediately appears in publish blockers
      await expect(page.getByTestId('workspace-publish-blockers-list')).toContainText(
        'High and Critical findings must be manually verified before publishing (unverified: F-001).',
      );

      // 6. Attach a PNG screenshot directly to F-001 and verify Axe WCAG 2.2 AA in edit mode
      await page.getByTestId('finding-evidence-file-input').setInputFiles({
        name: 'ac03-admin-bypass.png',
        mimeType: 'image/png',
        buffer: VALID_PNG_BUFFER,
      });
      await expect(page.getByTestId('finding-evidence-list')).toContainText(
        'ac03-admin-bypass.png',
      );

      const axeEditScan = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
        .analyze();
      expect(axeEditScan.violations).toEqual([]);

      // 7. Edit F-001 status -> IN_REMEDIATION, reload page to verify DB persistence, and check AC-03 chip
      await page.getByTestId('finding-status-select').selectOption('IN_REMEDIATION');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('finding-form-notice')).toContainText(
        'Saved changes to F-001.',
      );

      await page.reload();
      await page.getByTestId('workspace-area-btn-AC').click();
      await page.getByTestId('workspace-item-row-AC-03').click();
      await expect(page.getByTestId('workspace-item-findings-AC-03')).toHaveText('1 finding');
      await expect(page.getByTestId('item-finding-link-F-001')).toContainText(
        'F-001 · Critical (5×5)',
      );

      // Click the linked finding chip on AC-03 to jump straight back to F-001
      await page.getByTestId('item-finding-link-F-001').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-001');
      await expect(page.getByTestId('finding-status-select')).toHaveValue('IN_REMEDIATION');
      await expect(page.getByTestId('finding-cvss-vector-input')).toHaveValue(validCvss4);
      await expect(page.getByTestId('finding-cvss-live-score')).toContainText('CVSS 8.6 · High');

      // 8. Create a second Low finding F-002 (2×2) and delete it with confirmation
      await page.getByTestId('new-finding-btn').click();
      await page
        .getByTestId('finding-title-input')
        .fill('Missing Referrer-Policy header on static landing page');
      await page.getByTestId('finding-area-select').selectOption('SC');
      await page.getByTestId('finding-likelihood-select').selectOption('2');
      await page.getByTestId('finding-impact-select').selectOption('2');
      await expect(page.getByTestId('finding-live-risk-badge')).toContainText(
        'Low · Score 4 (2×2)',
      );
      await page
        .getByTestId('finding-description-input')
        .fill('Static landing page omits an explicit Referrer-Policy header.');
      await page.getByTestId('save-finding-btn').click();

      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-002');
      await expect(page.getByTestId('workspace-tab-findings')).toHaveText('Findings 2');

      await page.getByTestId('delete-finding-btn').click();
      await page.getByTestId('confirm-delete-finding-btn').click();
      await expect(page.getByTestId('finding-form-notice')).toContainText('Deleted finding F-002.');
      await expect(page.getByTestId('finding-row-F-002')).toHaveCount(0);
      await expect(page.getByTestId('workspace-tab-findings')).toHaveText('Findings 1');

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await smtpInbox.close();
      await s3Server.close();
    }
  });
});
