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

test.describe('Evidence presign/upload/confirm/download & internalOnly toggle (FR-33, NFR-1, SPEC §7.3 / PLAN 4.4)', () => {
  test('rejects an .png that is really HTML, uploads and downloads real PNG evidence via 60s attachment GET, blocks viewer download of internal evidence with 404, strips ipHash from activity, and passes Axe & CSP checks', async ({
    browser,
    page,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();
    const viewerContext = await browser.newContext();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 170) + 40;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });
      await viewerContext.setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase + 1}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Elena Owner ${runId}`;
      const orgName = `Bastion Security ${runId}`;
      const ownerEmail = `owner-t44-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;

      const viewerName = `Victor Viewer ${runId}`;
      const viewerEmail = `viewer-t44-${runId}@example.test`;
      const viewerPassword = `ViewerPass!${runId}#2026`;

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

      // 2. Invite a VIEWER member and accept in viewerContext
      await page.getByRole('link', { name: 'Organization settings', exact: true }).click();
      await expect(page).toHaveURL(/\/settings\/organization$/);
      await page.getByLabel('Invite email address').fill(viewerEmail);
      await page.getByLabel('Invite role').selectOption('VIEWER');
      await page.getByRole('button', { name: 'Send invitation' }).click();

      const invitePath = await smtpInbox.waitForInvitePath(viewerEmail);
      const viewerPage = await viewerContext.newPage();
      const viewerCspErrors: string[] = [];
      await attachCspViolationMonitor(viewerPage, viewerCspErrors);

      await viewerPage.goto(invitePath);
      await expect(viewerPage.getByLabel('Invited email')).toHaveValue(viewerEmail);
      await viewerPage.getByLabel('Full name').fill(viewerName);
      await viewerPage.getByLabel('Password').fill(viewerPassword);
      await viewerPage
        .getByRole('button', { name: 'Create account and accept invitation' })
        .click();
      await expect(viewerPage).toHaveURL(/\/$/);

      // 3. Owner creates a WEBSITE target and an internal website audit
      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(`${orgName} Portal`);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://portal.bastion.example');
      await page.getByRole('button', { name: 'Create target' }).click();
      await expect(page.getByText(`Added target "${orgName} Portal".`)).toBeVisible();

      const auditId = await createInternalWebsiteAuditFromWizard(page);
      await page.goto(`/audits/${auditId}`);
      await expect(page.getByTestId('item-evidence-panel')).toBeVisible();

      const firstItemKey = ((await page.getByTestId('detail-item-key').textContent()) ?? '').trim();
      expect(firstItemKey.length).toBeGreaterThan(0);

      // 4. PLAN 4.4 Verify #1: Uploading an `.png` that is really HTML is rejected!
      const fileInput = page.getByTestId('workspace-item-evidence-file');
      await fileInput.setInputFiles({
        name: 'disguised-html.png',
        mimeType: 'image/png',
        buffer: Buffer.from(
          '<!DOCTYPE html><html><body><script>alert(document.cookie)</script></body></html>',
          'utf8',
        ),
      });

      const errorAlert = page.getByTestId('item-evidence-error');
      await expect(errorAlert).toBeVisible();
      await expect(errorAlert).toContainText('PNG magic-byte');
      await expect(page.getByTestId(`workspace-item-evidence-${firstItemKey}`)).toHaveText(
        'Evidence: 0',
      );
      await expect(page.getByTestId('item-evidence-list')).toHaveCount(0);

      // 5. Upload a real PNG screenshot, toggle `internalOnly`, verify persistence, and download attachment
      const validFileName = `headers-proof-${runId}.png`;
      await fileInput.setInputFiles({
        name: validFileName,
        mimeType: 'image/png',
        buffer: VALID_PNG_BUFFER,
      });

      const evidenceList = page.getByTestId('item-evidence-list');
      await expect(evidenceList).toBeVisible();
      await expect(evidenceList).toContainText(validFileName);
      await expect(evidenceList).toContainText('External-safe');
      await expect(page.getByTestId(`workspace-item-evidence-${firstItemKey}`)).toHaveText(
        'Evidence: 1',
      );

      // Extract the created evidenceId from `data-testid="item-evidence-row-<id>"`
      const evidenceRow = evidenceList.locator('li').first();
      const rowTestId = (await evidenceRow.getAttribute('data-testid')) ?? '';
      const evidenceId = rowTestId.replace(/^item-evidence-row-/, '');
      expect(evidenceId.length).toBeGreaterThan(0);

      // Toggle `internalOnly` -> true
      await page.getByTestId(`evidence-toggle-internal-${evidenceId}`).click();
      await expect(page.getByTestId(`evidence-visibility-badge-${evidenceId}`)).toContainText(
        'Internal only',
      );

      // Reload page to prove SSR initialEvidence & internalOnly state persist cleanly
      await page.reload();
      await expect(page.getByTestId(`evidence-visibility-badge-${evidenceId}`)).toContainText(
        'Internal only',
      );

      // Run Axe WCAG 2.2 AA check with evidence row + visibility badge + controls rendered
      const checklistAxe = await new AxeBuilder({ page }).analyze();
      expect(checklistAxe.violations).toEqual([]);

      // Click Download -> browser receives 60s presigned GET with Content-Disposition: attachment
      const downloadPromise = page.waitForEvent('download');
      await page.getByTestId(`evidence-download-btn-${evidenceId}`).click();
      const download = await downloadPromise;
      expect(download.suggestedFilename()).toBe(validFileName);

      // 6. PLAN 4.4 Verify #2: Viewer cannot download internal evidence (404)!
      const viewerDownloadRes = await viewerPage.request.get(
        `/api/v1/evidence/${encodeURIComponent(evidenceId)}/download`,
      );
      expect(viewerDownloadRes.status()).toBe(404);
      await assertZeroCspViolations(viewerPage, viewerCspErrors);

      // 7. Verify Activity tab shows evidence upload, visibility update, and download, and API omits ipHash
      await page.getByTestId('workspace-tab-activity').click();
      const activityFeed = page.getByTestId('workspace-activity-feed');
      await expect(activityFeed).toBeVisible();
      await expect(activityFeed).toContainText(
        `${ownerName} uploaded evidence ${validFileName} on item ${firstItemKey}`,
      );
      await expect(activityFeed).toContainText(
        `${ownerName} marked evidence ${validFileName} as internal-only`,
      );
      await expect(activityFeed).toContainText(`${ownerName} downloaded evidence ${validFileName}`);

      const activityApiRes = await page.request.get(
        `/api/v1/audits/${encodeURIComponent(auditId)}/activity`,
      );
      expect(activityApiRes.status()).toBe(200);
      const activityJson = (await activityApiRes.json()) as {
        entries: ReadonlyArray<{ meta: Record<string, unknown> }>;
      };
      expect(JSON.stringify(activityJson.entries)).not.toContain('ipHash');

      const activityAxe = await new AxeBuilder({ page }).analyze();
      expect(activityAxe.violations).toEqual([]);
      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await viewerContext.close();
      await smtpInbox.close();
      await s3Server.close();
    }
  });
});
