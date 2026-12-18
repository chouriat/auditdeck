import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';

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

test.describe('Task 6.2: Report preview, publish, and .md / .pdf downloads (FR-60, FR-61 / PLAN 6.2 Verify)', () => {
  test('previews report, enforces publish blockers, publishes ReportSnapshot v1, downloads both .md and .pdf formats, and passes Axe WCAG 2.2 AA & CSP checks', async ({
    page,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 170) + 40;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Claire Owner ${runId}`;
      const orgName = `Aegis Assurance ${runId}`;
      const ownerEmail = `owner-t62-${runId}@example.test`;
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
      expect(ownerTotpSecret.length).toBeGreaterThan(8);

      const totpCode = await generateTotp({ secret: ownerTotpSecret });
      await page.getByLabel('6-digit verification code').fill(totpCode);
      await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(page).toHaveURL(/\/$/);

      // 2. Create a WEBSITE target and an Internal Vulnerability & Configuration audit without authorization initially
      const targetName = `${orgName} Portal`;
      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(targetName);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://portal.acme.example');
      await page.getByRole('button', { name: 'Create target' }).click();
      await expect(page.getByText(`Added target "${targetName}".`)).toBeVisible();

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
      const auditId = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url())![1]!;

      // 3. Fail AC-04 and create a High finding (4×4 = 16)
      await page.getByTestId('workspace-area-btn-AC').click();
      await page.getByTestId('workspace-item-row-AC-04').click();
      await page.getByTestId('item-result-btn-FAIL').click();
      await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');
      await page.getByTestId('create-finding-prompt-btn').click();

      await expect(page.getByTestId('workspace-top-view-findings')).toBeVisible();
      await page
        .getByTestId('finding-description-input')
        .fill('GET /api/v1/invoices/:id returns records across customer accounts.');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-001');

      // 4. Open Report tab while DRAFT -> shows status gate + publish blockers and disables Publish report button
      await page.getByTestId('workspace-tab-report').click();
      await expect(page.getByTestId('workspace-top-view-report')).toBeVisible();
      await expect(page.getByTestId('report-publish-status-gate')).toBeVisible();
      await expect(page.getByTestId('report-publish-blockers')).toBeVisible();
      await expect(page.getByTestId('publish-report-btn')).toBeDisabled();
      await expect(page.getByTestId('report-preview-title')).toContainText(
        `Website Security Audit Checklist for ${targetName}`,
      );

      // 5. Resolve blockers & follow FR-31 status flow: verify High finding, record authorization,
      //    transition DRAFT -> IN_PROGRESS -> IN_REVIEW, and generate Next Steps
      await page.getByTestId('workspace-tab-findings').click();
      await page.getByTestId('finding-row-F-001').click();
      await page.getByTestId('verify-finding-btn').click();
      await expect(page.getByTestId('finding-verification-status')).toContainText(
        'Manually verified',
      );

      await page.getByTestId('toggle-record-authorization-btn').click();
      await page.getByTestId('workspace-auth-name-input').fill('Claire Moreau');
      await page.getByTestId('workspace-auth-role-input').fill('CISO');
      await page.getByTestId('workspace-auth-date-input').fill('2026-12-15');
      await page.getByTestId('save-authorization-btn').click();
      await expect(page.getByTestId('missing-authorization-banner')).toBeHidden();

      await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In progress');

      await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

      await page.getByTestId('workspace-tab-next-steps').click();
      await expect(page.getByTestId('workspace-top-view-next-steps')).toBeVisible();
      await page.getByTestId('generate-actions-btn').click();
      await expect(page.getByTestId('actions-table')).toBeVisible();

      // 6. Visit standalone preview page `/audits/:id/report`, run Axe WCAG 2.2 AA scan, publish, and download .md + .pdf
      await page.goto(`/audits/${auditId}/report`);
      await expect(page.getByTestId('workspace-top-view-report')).toBeVisible();
      await expect(page.getByTestId('report-publish-ready')).toBeVisible();
      await expect(page.getByTestId('publish-report-btn')).toBeEnabled();

      const prePublishAxe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
        .analyze();
      expect(prePublishAxe.violations).toEqual([]);

      await page.getByTestId('publish-report-btn').click();
      await expect(page.getByTestId('report-publish-success')).toBeVisible();
      await expect(page.getByTestId('published-snapshots-panel')).toBeVisible();
      await expect(page.getByTestId('report-snapshot-row-v1')).toBeVisible();

      const postPublishAxe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
        .analyze();
      expect(postPublishAxe.violations).toEqual([]);

      // Download Markdown (.md) and assert required format
      const [mdDownload] = await Promise.all([
        page.waitForEvent('download'),
        page.getByTestId('download-latest-report-md').click(),
      ]);
      expect(mdDownload.suggestedFilename()).toMatch(/-v1\.md$/);
      const mdPath = await mdDownload.path();
      expect(mdPath).toBeTruthy();
      const mdContent = readFileSync(mdPath!, 'utf8');
      expect(
        mdContent.startsWith(`🔒 **Website Security Audit Checklist for ${targetName}**`),
      ).toBe(true);
      expect(mdContent).toContain('## Audit Summary');
      expect(mdContent).toContain('## Next Steps');
      expect(mdContent).toContain('F-001');

      // Download PDF (.pdf) rendered via Playwright Chromium -> S3 and assert valid PDF header
      const [pdfDownload] = await Promise.all([
        page.waitForEvent('download'),
        page.getByTestId('download-latest-report-pdf').click(),
      ]);
      expect(pdfDownload.suggestedFilename()).toMatch(/-v1\.pdf$/);
      const pdfPath = await pdfDownload.path();
      expect(pdfPath).toBeTruthy();
      const pdfContent = readFileSync(pdfPath!);
      expect(pdfContent.byteLength).toBeGreaterThan(1000);
      expect(pdfContent.subarray(0, 5).toString('ascii')).toBe('%PDF-');

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await smtpInbox.close();
      await s3Server.close();
    }
  });
});
