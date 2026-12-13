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

test.describe('Custom items, item comments, and audit activity feed (FR-35, FR-36 / PLAN 4.3)', () => {
  test('custom item appears only in that audit, item comments are visible to team colleagues, and the activity feed lists result changes with zero Axe or CSP violations', async ({
    browser,
    page,
  }) => {
    const smtpInbox = await startSmtpTestInbox();
    const colleagueContext = await browser.newContext();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 180) + 20;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });
      await colleagueContext.setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase + 1}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Nora Owner ${runId}`;
      const orgName = `Citadel Audit ${runId}`;
      const ownerEmail = `owner-t43-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;

      const leadName = `Tariq Lead ${runId}`;
      const leadEmail = `lead-t43-${runId}@example.test`;
      const leadPassword = `LeadPass!${runId}#2026`;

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

      // 2. Invite a Lead Auditor colleague so we can verify multi-user comment visibility
      await page.getByRole('link', { name: 'Organization settings', exact: true }).click();
      await expect(page).toHaveURL(/\/settings\/organization$/);
      await page.getByLabel('Invite email address').fill(leadEmail);
      await page.getByLabel('Invite role').selectOption('LEAD_AUDITOR');
      await page.getByRole('button', { name: 'Send invitation' }).click();

      const invitePath = await smtpInbox.waitForInvitePath(leadEmail);
      const colleaguePage = await colleagueContext.newPage();
      const colleagueCspErrors: string[] = [];
      await attachCspViolationMonitor(colleaguePage, colleagueCspErrors);

      await colleaguePage.goto(invitePath);
      await expect(colleaguePage.getByLabel('Invited email')).toHaveValue(leadEmail);
      await colleaguePage.getByLabel('Full name').fill(leadName);
      await colleaguePage.getByLabel('Password').fill(leadPassword);
      await colleaguePage
        .getByRole('button', { name: 'Create account and accept invitation' })
        .click();

      await expect(colleaguePage).toHaveURL(/\/mfa\/setup$/);
      await colleaguePage.getByLabel('Confirm account password').fill(leadPassword);
      await colleaguePage.getByRole('button', { name: 'Generate authenticator key' }).click();
      const leadTotpSecret =
        (await colleaguePage.getByTestId('totp-secret').textContent())?.trim() ?? '';
      await colleaguePage
        .getByLabel('6-digit verification code')
        .fill(await generateTotp({ secret: leadTotpSecret }));
      await colleaguePage.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await colleaguePage.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(colleaguePage).toHaveURL(/\/$/);

      // 3. Create a WEBSITE target and two separate audits (Audit 1 & Audit 2) from the same template
      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(`${orgName} API Gateway`);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://gateway.citadel.example');
      await page.getByRole('button', { name: 'Create target' }).click();
      await expect(page.getByText(`Added target "${orgName} API Gateway".`)).toBeVisible();

      const audit1Id = await createInternalWebsiteAuditFromWizard(page);
      const audit2Id = await createInternalWebsiteAuditFromWizard(page);
      expect(audit2Id).not.toBe(audit1Id);

      // 4. Open Audit 1, add a custom item (`CUST-01`), mark it FAIL, and post an item comment
      await page.goto(`/audits/${audit1Id}`);
      await expect(page.getByTestId('workspace-center-pane')).toBeVisible();

      const customCheckTitle = `Disable GraphQL introspection in prod ${runId}`;
      await page.getByTestId('open-custom-item-form-btn').click();
      await expect(page.getByTestId('custom-item-form')).toBeVisible();
      await page.getByLabel('Custom check title *').fill(customCheckTitle);
      await page.getByLabel('Default severity').selectOption('HIGH');
      await page
        .getByLabel('Why it matters (optional)')
        .fill('Exposing GraphQL schema introspection leaks internal mutations.');
      await page
        .getByLabel('How to test (one step per line, optional)')
        .fill('Send __schema query to /graphql.\nVerify 400 or disabled error.');
      await page
        .getByLabel('Pass criteria (optional)')
        .fill('Introspection queries rejected in production.');
      await page.getByTestId('submit-custom-item-btn').click();

      await expect(page.getByTestId('workspace-item-row-CUST-01')).toBeVisible();
      await expect(page.getByTestId('workspace-item-row-CUST-01')).toContainText('◆ Custom');
      await expect(page.getByTestId('workspace-item-row-CUST-01')).toContainText(customCheckTitle);
      await expect(page.getByTestId('detail-item-key')).toHaveText('CUST-01');

      // Mark CUST-01 as FAIL and wait for `Saved`
      await page.getByTestId('item-result-btn-FAIL').click();
      await expect(page.getByTestId('workspace-item-chip-CUST-01')).toContainText('Fail');
      await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');

      // Post item-level comment on CUST-01
      const ownerComment = `Confirmed /graphql returns full __schema on gateway (${runId}).`;
      await page.getByLabel('Add comment on CUST-01').fill(ownerComment);
      await page.getByTestId('post-item-comment-btn').click();
      await expect(page.getByTestId('item-comments-list')).toContainText(ownerComment);
      await expect(page.getByTestId('item-comments-list')).toContainText(ownerName);

      // Run Axe WCAG accessibility check with custom item + comments rendered
      const checklistAxe = await new AxeBuilder({ page }).analyze();
      expect(checklistAxe.violations).toEqual([]);

      // 5. Verify CUST-01 appears ONLY in Audit 1 (not in Audit 2 and not in Template Library) (PLAN 4.3 Verify)
      await page.goto(`/audits/${audit2Id}`);
      await expect(page.getByTestId('workspace-center-pane')).toBeVisible();
      await expect(page.getByTestId('workspace-item-row-CUST-01')).toHaveCount(0);
      await expect(page.getByTestId('workspace-center-pane')).not.toContainText(customCheckTitle);

      // 6. Colleague opens Audit 1, sees CUST-01 and Owner's comment, and posts a reply (PLAN 4.3 Verify)
      await colleaguePage.goto(`/audits/${audit1Id}`);
      await colleaguePage.getByTestId('workspace-item-row-CUST-01').click();
      await expect(colleaguePage.getByTestId('item-comments-list')).toContainText(ownerComment);

      const colleagueReply = `Reproduced on gateway node 2; drafting finding now (${runId}).`;
      await colleaguePage.getByLabel('Add comment on CUST-01').fill(colleagueReply);
      await colleaguePage.getByTestId('post-item-comment-btn').click();
      await expect(colleaguePage.getByTestId('item-comments-list')).toContainText(colleagueReply);
      await assertZeroCspViolations(colleaguePage, colleagueCspErrors);

      // 7. Owner opens Audit 1's Activity tab and verifies result changes, custom item, and comments appear (PLAN 4.3 Verify)
      await page.goto(`/audits/${audit1Id}`);
      await page.getByTestId('workspace-tab-activity').click();
      const activityFeed = page.getByTestId('workspace-activity-feed');
      await expect(activityFeed).toBeVisible();
      await expect(activityFeed).toContainText(
        `${ownerName} marked item CUST-01 as FAIL (was NOT_STARTED)`,
      );
      await expect(activityFeed).toContainText(`${ownerName} added custom item CUST-01 in area IG`);
      await expect(activityFeed).toContainText(`${ownerName} commented on item CUST-01`);
      await expect(activityFeed).toContainText(`${leadName} commented on item CUST-01`);

      const activityAxe = await new AxeBuilder({ page }).analyze();
      expect(activityAxe.violations).toEqual([]);
      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await colleagueContext.close();
      await smtpInbox.close();
    }
  });
});
