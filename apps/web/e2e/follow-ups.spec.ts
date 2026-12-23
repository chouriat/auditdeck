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

test.describe('Follow-up scheduling & follow-up audit wizard prefill (FR-52 / PLAN 6.3)', () => {
  test('creates RETEST and PERIODIC follow-ups on publish, persists date edits, pre-fills wizard with same target and highlighted failed items, and passes Axe & CSP checks', async ({
    page,
  }) => {
    const smtpInbox = await startSmtpTestInbox();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 160) + 60;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Nadia Owner ${runId}`;
      const orgName = `Vanguard Audit ${runId}`;
      const ownerEmail = `owner-t63-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;
      const targetName = `${orgName} Customer Portal`;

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

      // 2. Register a WEBSITE target and create an authorized internal vulnerability audit
      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(targetName);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://portal.vanguard.example');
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
        .fill('Internal security review independent from application delivery team.');
      await page.getByRole('button', { name: '5. Scope & authorization' }).click();
      await page.getByLabel('Authorizer name *').fill('Claire Moreau');
      await page.getByLabel('Authorizer role *').fill('CISO');
      await page.getByLabel('Authorization date *').fill('2026-12-15');
      await page.getByRole('button', { name: '6. Review & create' }).click();
      await page.getByRole('button', { name: 'Create audit' }).click();

      await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);
      const sourceAuditId = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url())![1]!;

      // 3. Pass IG-01, fail AC-04, create & verify High finding F-001, transition to IN_REVIEW, and publish
      await page.getByTestId('workspace-item-row-IG-01').click();
      await page.getByTestId('item-result-btn-PASS').click();
      await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');

      await page.getByTestId('workspace-area-btn-AC').click();
      await page.getByTestId('workspace-item-row-AC-04').click();
      await page.getByTestId('item-result-btn-FAIL').click();
      await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');
      await page.getByTestId('create-finding-prompt-btn').click();

      await expect(page.getByTestId('workspace-top-view-findings')).toBeVisible();
      await page
        .getByTestId('finding-description-input')
        .fill('Cross-account invoice records returned without organization scoping.');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-001');
      await page.getByTestId('verify-finding-btn').click();
      await expect(page.getByTestId('finding-verification-status')).toContainText(
        'Manually verified',
      );

      await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In progress');
      await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

      await page.getByTestId('workspace-tab-report').click();
      await expect(page.getByTestId('report-publish-ready')).toBeVisible();
      await page.getByTestId('publish-report-btn').click();
      await expect(page.getByTestId('report-publish-success')).toBeVisible();

      // 4. Open Next Steps -> verify RETEST & PERIODIC rows exist, edit RETEST date, reload & verify persistence
      await page.getByTestId('workspace-tab-next-steps').click();
      await expect(page.getByTestId('follow-ups-table')).toBeVisible();
      await expect(page.getByTestId('follow-up-row-RETEST')).toBeVisible();
      await expect(page.getByTestId('follow-up-row-PERIODIC')).toBeVisible();

      await assertZeroAxeViolations(page);

      await page.getByTestId('follow-up-due-input-RETEST').fill('2027-04-10');
      await page.getByTestId('save-follow-up-due-btn-RETEST').click();
      await expect(page.getByTestId('follow-up-saved-notice-RETEST')).toBeVisible();

      await page.reload();
      await page.getByTestId('workspace-tab-next-steps').click();
      await expect(page.getByTestId('follow-up-due-input-RETEST')).toHaveValue('2027-04-10');

      // 5. Verify Dashboard shows 2 upcoming follow-ups and start the RETEST follow-up audit
      await page.goto('/');
      await expect(page.getByTestId('dashboard-upcoming-followups-count')).toHaveText('2');
      await expect(page.getByTestId('dashboard-follow-ups-list')).toBeVisible();
      await expect(page.getByTestId('dashboard-follow-up-row-RETEST')).toContainText('2027-04-10');
      await expect(page.getByTestId('dashboard-follow-up-row-RETEST')).toContainText(targetName);

      await assertZeroAxeViolations(page);

      await page.getByTestId('dashboard-start-follow-up-btn-RETEST').click();
      await expect(page).toHaveURL(/\/audits\/new\?followUpId=/);

      // 6. Verify wizard pre-fills the exact target and highlights failed AC-04 (excluding passed IG-01)
      await expect(page.getByTestId('wizard-followup-banner')).toBeVisible();
      await expect(page.getByTestId('wizard-followup-targets')).toContainText(targetName);
      await expect(page.getByTestId('wizard-followup-failed-items')).toBeVisible();
      await expect(page.getByTestId('wizard-failed-item-AC-04')).toBeVisible();
      await expect(page.getByTestId('wizard-failed-item-IG-01')).toHaveCount(0);

      // Area AC in Step 6 summary is highlighted with the failed item badge
      await expect(page.getByTestId('wizard-step-6')).toBeVisible();
      await expect(page.getByTestId('wizard-summary-targets')).toContainText(targetName);
      await expect(page.getByTestId('summary-area-failed-badge-AC')).toContainText(
        '1 failed in prior audit',
      );
      await expect(page.getByTestId('summary-failed-item-AC-04')).toBeVisible();

      await assertZeroAxeViolations(page);

      // Step 2 target checkbox is pre-selected
      await page.getByRole('button', { name: '2. Auditee & targets' }).click();
      await expect(
        page.getByTestId('wizard-targets-list').getByRole('checkbox', { checked: true }),
      ).toHaveCount(1);
      await page.getByRole('button', { name: '6. Review & create' }).click();

      // 7. Create the follow-up audit -> redirects to new audit with AC-04 highlighted & updates source audit + dashboard
      await page.getByRole('button', { name: 'Create audit' }).click();
      await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);
      const followUpAuditId = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url())![1]!;
      expect(followUpAuditId).not.toBe(sourceAuditId);

      await expect(page.getByTestId('workspace-followup-origin-banner')).toContainText('AC-04');
      await expect(page.getByTestId('workspace-top-view-retest')).toBeVisible();
      await page.getByTestId('workspace-tab-checklist').click();
      await page.getByTestId('workspace-area-btn-AC').click();
      await expect(page.getByTestId('workspace-prior-failed-badge-AC-04')).toBeVisible();

      await page.goto(`/audits/${sourceAuditId}`);
      await page.getByTestId('workspace-tab-next-steps').click();
      await expect(page.getByTestId('view-follow-up-audit-link-RETEST')).toBeVisible();

      await page.goto('/');
      await expect(page.getByTestId('dashboard-upcoming-followups-count')).toHaveText('1');

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await smtpInbox.close();
    }
  });
});
