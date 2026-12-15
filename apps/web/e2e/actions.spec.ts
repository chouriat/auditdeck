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

test.describe('Next steps & remediation actions inline table & generation (FR-50, FR-51 / PLAN 6.1)', () => {
  test('generates draft actions from open findings, persists inline member and external owner edits across reload, supports add/delete, and passes Axe & CSP checks', async ({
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
      const ownerName = `Elena Owner ${runId}`;
      const orgName = `Bastion Security ${runId}`;
      const ownerEmail = `owner-t61-${runId}@example.test`;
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
      await page.getByLabel('Target name').fill(`${orgName} Portal`);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://portal.bastion.example');
      await page.getByRole('button', { name: 'Create target' }).click();
      await expect(page.getByText(`Added target "${orgName} Portal".`)).toBeVisible();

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
        .fill('Internal security audit function is independent from product engineering.');
      await page.getByRole('button', { name: '5. Scope & authorization' }).click();
      await page.getByLabel('Record engagement authorization now').uncheck();
      await page.getByRole('button', { name: '6. Review & create' }).click();
      await page.getByRole('button', { name: 'Create audit' }).click();

      await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);

      // 3. Create High finding F-001 (4×4 -> 30d SLA) and Medium finding F-002 (3×3 -> 90d SLA)
      await page.getByTestId('workspace-item-row-IG-03').click();
      await page.getByTestId('item-result-btn-FAIL').click();
      await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');
      await page.getByTestId('create-finding-prompt-btn').click();
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-001');

      await page.getByTestId('new-finding-btn').click();
      await page
        .getByTestId('finding-title-input')
        .fill('Session cookie omits explicit SameSite=Lax attribute');
      await page.getByTestId('finding-area-select').selectOption('SM');
      await page.getByTestId('finding-likelihood-select').selectOption('3');
      await page.getByTestId('finding-impact-select').selectOption('3');
      await page
        .getByTestId('finding-description-input')
        .fill('Authentication session cookie does not set an explicit SameSite attribute.');
      await page
        .getByTestId('finding-remediation-input')
        .fill('Set SameSite=Lax; Secure; HttpOnly on all session cookies.');
      await page.getByTestId('save-finding-btn').click();
      await expect(page.getByTestId('editor-finding-code')).toHaveText('F-002');

      // 4. Open Next steps tab and generate draft actions (FR-51 / PLAN 6.1)
      await page.getByTestId('workspace-tab-next-steps').click();
      await expect(page.getByTestId('workspace-top-view-next-steps')).toBeVisible();
      await expect(page.getByTestId('actions-empty-state')).toBeVisible();
      await expect(page.getByTestId('actions-uncovered-summary')).toHaveText(
        '2 of 2 open findings without a linked action',
      );

      await page.getByTestId('generate-actions-btn').click();
      await expect(page.getByTestId('actions-panel-notice')).toContainText(
        'Generated 2 draft actions from open findings.',
      );
      await expect(page.getByTestId('actions-uncovered-summary')).toHaveText(
        'All 2 open findings covered',
      );
      await expect(page.getByTestId('workspace-tab-next-steps')).toHaveText('Next steps (2)');

      const rows = page.locator('[data-testid^="action-row-"]');
      await expect(rows).toHaveCount(2);

      // WCAG 2.2 AA scan on the populated inline-editable Next Steps table
      await assertZeroAxeViolations(page);

      const row1TestId = (await rows.nth(0).getAttribute('data-testid')) ?? '';
      const row2TestId = (await rows.nth(1).getAttribute('data-testid')) ?? '';
      const actionId1 = row1TestId.replace(/^action-row-/, '');
      const actionId2 = row2TestId.replace(/^action-row-/, '');

      // 5. Inline edit Row 1 (External owner, custom title, resources, status IN_PROGRESS)
      await page
        .getByTestId(`action-title-input-${actionId1}`)
        .fill('Audit and reclaim dangling DNS CNAME records');
      await page.getByTestId(`action-owner-kind-${actionId1}`).selectOption('external');
      await page.getByTestId(`action-owner-ext-name-${actionId1}`).fill('Cloud DNS Team');
      await page.getByTestId(`action-owner-ext-email-${actionId1}`).fill('dns-ops@bastion.example');
      await page
        .getByTestId(`action-resources-${actionId1}`)
        .fill('1 Cloud Infrastructure Engineer (2 days)');
      await page.getByTestId(`action-status-${actionId1}`).selectOption('IN_PROGRESS');
      await page.getByTestId(`save-action-btn-${actionId1}`).click();
      await expect(page.getByTestId(`action-saved-badge-${actionId1}`)).toBeVisible();

      // Inline edit Row 2 (Member owner, resources, status DONE)
      await page.getByTestId(`action-owner-kind-${actionId2}`).selectOption('member');
      await page
        .getByTestId(`action-resources-${actionId2}`)
        .fill('Auth Backend Engineer (0.5 day)');
      await page.getByTestId(`action-status-${actionId2}`).selectOption('DONE');
      await page.getByTestId(`save-action-btn-${actionId2}`).click();
      await expect(page.getByTestId(`action-saved-badge-${actionId2}`)).toBeVisible();

      // 6. Reload page and verify all inline edits persisted (PLAN 6.1 Verify)
      await page.reload();
      await page.getByTestId('workspace-tab-next-steps').click();
      await expect(page.getByTestId('actions-table')).toBeVisible();

      await expect(page.getByTestId(`action-title-input-${actionId1}`)).toHaveValue(
        'Audit and reclaim dangling DNS CNAME records',
      );
      await expect(page.getByTestId(`action-owner-kind-${actionId1}`)).toHaveValue('external');
      await expect(page.getByTestId(`action-owner-ext-name-${actionId1}`)).toHaveValue(
        'Cloud DNS Team',
      );
      await expect(page.getByTestId(`action-owner-ext-email-${actionId1}`)).toHaveValue(
        'dns-ops@bastion.example',
      );
      await expect(page.getByTestId(`action-resources-${actionId1}`)).toHaveValue(
        '1 Cloud Infrastructure Engineer (2 days)',
      );
      await expect(page.getByTestId(`action-status-${actionId1}`)).toHaveValue('IN_PROGRESS');

      await expect(page.getByTestId(`action-owner-kind-${actionId2}`)).toHaveValue('member');
      await expect(page.getByTestId(`action-resources-${actionId2}`)).toHaveValue(
        'Auth Backend Engineer (0.5 day)',
      );
      await expect(page.getByTestId(`action-status-${actionId2}`)).toHaveValue('DONE');

      // 7. Add a custom action via "+ Add action" (verifying WCAG 2.2 AA on open form), then delete it
      await page.getByTestId('toggle-add-action-btn').click();
      await expect(page.getByTestId('create-action-form')).toBeVisible();
      await assertZeroAxeViolations(page);

      await page
        .getByTestId('new-action-title-input')
        .fill('Schedule DNS takeover regression check in CI');
      await page.getByTestId('new-action-finding-checkbox-F-001').check();
      await page.getByTestId('submit-new-action-btn').click();

      await expect(page.getByTestId('workspace-tab-next-steps')).toHaveText('Next steps (3)');
      await expect(rows).toHaveCount(3);

      // Delete the newly created 3rd action
      for (let idx = 0; idx < 3; idx += 1) {
        const rowId = ((await rows.nth(idx).getAttribute('data-testid')) ?? '').replace(
          /^action-row-/,
          '',
        );
        if (rowId !== actionId1 && rowId !== actionId2) {
          await page.getByTestId(`delete-action-btn-${rowId}`).click();
          break;
        }
      }
      await expect(rows).toHaveCount(2);
      await expect(page.getByTestId('workspace-tab-next-steps')).toHaveText('Next steps (2)');

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await smtpInbox.close();
    }
  });
});
