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

test.describe('Viewer portal & expiring report share links (FR-62 / PLAN 6.4)', () => {
  test('enforces draft audit 404 for Viewer, creates & revokes expiring share links (revoked -> 404), lets shared Viewer view report & update assigned action status, and passes Axe & CSP checks', async ({
    browser,
    page,
  }) => {
    const smtpInbox = await startSmtpTestInbox();
    const s3Server = await startS3TestServer();
    const viewerContext = await browser.newContext();
    const anonContext = await browser.newContext();

    try {
      const ownerCspErrors: string[] = [];
      await attachCspViolationMonitor(page, ownerCspErrors);

      const ipBase = Math.floor(Math.random() * 140) + 60;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });
      await viewerContext.setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase + 1}`,
      });
      await anonContext.setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase + 2}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Elena Owner ${runId}`;
      const orgName = `Aegis Assurance ${runId}`;
      const ownerEmail = `owner-t64-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;
      const viewerName = `Marcus Client ${runId}`;
      const viewerEmail = `viewer-t64-${runId}@example.test`;
      const viewerPassword = `ViewerPass!${runId}#2026`;
      const targetName = `${orgName} Billing Portal`;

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

      // 2. Owner invites a VIEWER member; Viewer accepts and lands on the Client (Viewer) Portal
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
      await viewerPage.getByLabel('Full name').fill(viewerName);
      await viewerPage.getByLabel('Password').fill(viewerPassword);
      await viewerPage
        .getByRole('button', { name: 'Create account and accept invitation' })
        .click();
      await expect(viewerPage).toHaveURL(/\/$/);
      await expect(viewerPage.getByTestId('viewer-portal-empty')).toBeVisible();
      await assertZeroAxeViolations(viewerPage);
      await assertZeroCspViolations(viewerPage, viewerCspErrors);

      const viewerMeRes = await viewerPage.request.get('/api/v1/me');
      expect(viewerMeRes.status()).toBe(200);
      const viewerUserId = ((await viewerMeRes.json()) as { user: { id: string } }).user.id;

      // 3. Owner creates WEBSITE target, one DRAFT audit, and one audit to publish
      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(targetName);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://billing.aegis.example');
      await page.getByRole('button', { name: 'Create target' }).click();
      await expect(page.getByText(`Added target "${targetName}".`)).toBeVisible();

      async function createAuditViaWizard(): Promise<string> {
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
          .fill('Independent internal assurance review.');
        await page.getByRole('button', { name: '5. Scope & authorization' }).click();
        await page.getByLabel('Authorizer name *').fill('Claire Moreau');
        await page.getByLabel('Authorizer role *').fill('CISO');
        await page.getByLabel('Authorization date *').fill('2026-12-15');
        await page.getByRole('button', { name: '6. Review & create' }).click();
        await page.getByRole('button', { name: 'Create audit' }).click();
        await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);
        return /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url())![1]!;
      }

      const draftAuditId = await createAuditViaWizard();

      // PLAN 6.4 Verify: Viewer cannot see draft audit (404 on both page and API)
      const draftNavResponse = await viewerPage.goto(`/audits/${draftAuditId}`);
      expect(draftNavResponse?.status()).toBe(404);
      const draftPortalResponse = await viewerPage.goto(`/portal/audits/${draftAuditId}`);
      expect(draftPortalResponse?.status()).toBe(404);

      // 4. Owner creates second audit, records 2 findings + 2 actions (Action 1 assigned to Viewer, Action 2 assigned to Owner), and publishes
      const publishedAuditId = await createAuditViaWizard();

      await page.getByTestId('workspace-area-btn-AC').click();
      await page.getByTestId('workspace-item-row-AC-04').click();
      await page.getByTestId('item-result-btn-FAIL').click();
      await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');
      await page.getByTestId('create-finding-prompt-btn').click();
      await page
        .getByTestId('finding-description-input')
        .fill('Cross-tenant invoice PDF endpoint omitted orgId predicate.');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-001');
      await page.getByTestId('verify-finding-btn').click();
      await expect(page.getByTestId('finding-verification-status')).toContainText(
        'Manually verified',
      );

      await page.getByTestId('new-finding-btn').click();
      await page.getByTestId('finding-title-input').fill('Missing Referrer-Policy on portal login');
      await page.getByTestId('finding-area-select').selectOption('SC');
      await page.getByTestId('finding-likelihood-select').selectOption('3');
      await page.getByTestId('finding-impact-select').selectOption('3');
      await page
        .getByTestId('finding-description-input')
        .fill('Login response omitted explicit Referrer-Policy header.');
      await page
        .getByTestId('finding-remediation-input')
        .fill('Add Referrer-Policy: strict-origin-when-cross-origin.');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-002');

      await page.getByTestId('workspace-tab-next-steps').click();
      await page.getByTestId('generate-actions-btn').click();
      const actionRows = page.locator('[data-testid^="action-row-"]');
      await expect(actionRows).toHaveCount(2);

      const actionId1 = ((await actionRows.nth(0).getAttribute('data-testid')) ?? '').replace(
        /^action-row-/,
        '',
      );
      const actionId2 = ((await actionRows.nth(1).getAttribute('data-testid')) ?? '').replace(
        /^action-row-/,
        '',
      );

      // Assign Action 1 to the Viewer member; assign Action 2 to Owner
      await page.getByTestId(`action-owner-kind-${actionId1}`).selectOption('member');
      await page.getByTestId(`action-owner-member-${actionId1}`).selectOption(viewerUserId);
      await page.getByTestId(`save-action-btn-${actionId1}`).click();
      await expect(page.getByTestId(`action-saved-badge-${actionId1}`)).toBeVisible();

      await page.getByTestId(`action-owner-kind-${actionId2}`).selectOption('member');
      await page.getByTestId(`save-action-btn-${actionId2}`).click();
      await expect(page.getByTestId(`action-saved-badge-${actionId2}`)).toBeVisible();

      await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In progress');
      await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

      await page.getByTestId('workspace-tab-report').click();
      await expect(page.getByTestId('report-publish-ready')).toBeVisible();
      await page.getByTestId('publish-report-btn').click();
      await expect(page.getByTestId('report-publish-success')).toBeVisible();
      await expect(page.getByTestId('report-sharing-section')).toBeVisible();

      await assertZeroAxeViolations(page);

      // 5. Expiring Share Link: Owner creates link -> Anonymous browser views report -> Owner revokes -> Anonymous reload gets 404
      await page.getByTestId('share-link-expiry-days-input').fill('14');
      await page.getByTestId('create-share-link-btn').click();
      await expect(page.getByTestId('created-share-link-banner')).toBeVisible();
      const shareUrlValue = await page.getByTestId('created-share-link-url').inputValue();
      const sharePath = new URL(shareUrlValue).pathname;

      const anonPage = await anonContext.newPage();
      const anonCspErrors: string[] = [];
      await attachCspViolationMonitor(anonPage, anonCspErrors);

      const anonOpenRes = await anonPage.goto(sharePath);
      expect(anonOpenRes?.status()).toBe(200);
      await expect(anonPage.getByTestId('public-shared-report-view')).toBeVisible();
      await expect(anonPage.getByTestId('public-shared-report-view')).toContainText(
        'Cross-tenant invoice PDF endpoint omitted orgId predicate.',
      );
      await assertZeroAxeViolations(anonPage);
      await assertZeroCspViolations(anonPage, anonCspErrors);

      const shareLinkRow = page.locator('[data-testid^="share-link-row-"]').first();
      const shareLinkId = ((await shareLinkRow.getAttribute('data-testid')) ?? '').replace(
        /^share-link-row-/,
        '',
      );
      await page.getByTestId(`revoke-share-link-btn-${shareLinkId}`).click();
      await expect(page.getByTestId(`share-link-status-${shareLinkId}`)).toHaveText('Revoked');

      // PLAN 6.4 Verify: revoked link -> 404
      const anonRevokedRes = await anonPage.goto(sharePath);
      expect(anonRevokedRes?.status()).toBe(404);

      // 6. Owner shares published report with Viewer member -> Viewer sees report & updates assigned action status to DONE
      await page.getByTestId(`share-viewer-checkbox-${viewerUserId}`).check();
      await page.getByTestId('save-audit-viewers-btn').click();
      await expect(page.getByTestId('audit-viewers-saved')).toBeVisible();

      await viewerPage.goto('/');
      await expect(viewerPage.getByTestId('viewer-shared-reports-count')).toHaveText('1');
      await expect(viewerPage.getByTestId('viewer-assigned-actions-count')).toHaveText('1');
      await expect(
        viewerPage.getByTestId(`viewer-shared-report-card-${publishedAuditId}`),
      ).toBeVisible();
      await assertZeroAxeViolations(viewerPage);

      // Action 1 (assigned to Viewer) has editable status select; Action 2 (assigned to Owner) does not
      await expect(
        viewerPage.getByTestId(`viewer-action-status-select-${actionId1}`),
      ).toBeVisible();
      await expect(viewerPage.getByTestId(`viewer-action-status-select-${actionId2}`)).toHaveCount(
        0,
      );

      await viewerPage.getByTestId(`viewer-action-status-select-${actionId1}`).selectOption('DONE');
      await viewerPage.getByTestId(`viewer-action-save-btn-${actionId1}`).click();
      await expect(viewerPage.getByTestId(`viewer-action-saved-${actionId1}`)).toBeVisible();
      await expect(viewerPage.getByTestId(`viewer-action-status-badge-${actionId1}`)).toHaveText(
        'Done',
      );

      // Open full report detail view in Viewer Portal
      await viewerPage.getByTestId(`viewer-open-report-link-${publishedAuditId}`).click();
      await expect(viewerPage).toHaveURL(new RegExp(`/portal/audits/${publishedAuditId}$`));
      await expect(viewerPage.getByTestId('portal-published-report-document')).toBeVisible();
      await expect(viewerPage.getByTestId(`portal-detail-action-select-${actionId1}`)).toHaveValue(
        'DONE',
      );

      await assertZeroAxeViolations(viewerPage);
      await assertZeroCspViolations(viewerPage, viewerCspErrors);
      await assertZeroCspViolations(page, ownerCspErrors);
    } finally {
      await anonContext.close();
      await viewerContext.close();
      await smtpInbox.close();
      await s3Server.close();
    }
  });
});
