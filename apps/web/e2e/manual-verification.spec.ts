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

test.describe('Manual verification & publish-gate E2E (FR-43 / PLAN 5.2 Verify)', () => {
  test('blocks publish with unverified Critical/High findings, requires a verification note for assigned Auditor, allows Owner without note, and unblocks publishing with zero Axe or CSP violations', async ({
    browser,
    page,
  }) => {
    const smtpInbox = await startSmtpTestInbox();
    const auditorContext = await browser.newContext();

    try {
      const ownerCspErrors: string[] = [];
      await attachCspViolationMonitor(page, ownerCspErrors);

      const ipBase = Math.floor(Math.random() * 170) + 40;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });
      await auditorContext.setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase + 1}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Clara Owner ${runId}`;
      const orgName = `Sentinel Assurance ${runId}`;
      const ownerEmail = `owner-t52-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;

      const auditorName = `Tariq Auditor ${runId}`;
      const auditorEmail = `auditor-t52-${runId}@example.test`;
      const auditorPassword = `AuditorPass!${runId}#2026`;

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

      // 2. Invite an AUDITOR colleague and accept in isolated browser context
      await page.getByRole('link', { name: 'Organization settings', exact: true }).click();
      await expect(page).toHaveURL(/\/settings\/organization$/);
      await page.getByLabel('Invite email address').fill(auditorEmail);
      await page.getByLabel('Invite role').selectOption('AUDITOR');
      await page.getByRole('button', { name: 'Send invitation' }).click();

      const invitePath = await smtpInbox.waitForInvitePath(auditorEmail);
      const auditorPage = await auditorContext.newPage();
      const auditorCspErrors: string[] = [];
      await attachCspViolationMonitor(auditorPage, auditorCspErrors);

      await auditorPage.goto(invitePath);
      await expect(auditorPage.getByLabel('Invited email')).toHaveValue(auditorEmail);
      await auditorPage.getByLabel('Full name').fill(auditorName);
      await auditorPage.getByLabel('Password').fill(auditorPassword);
      await auditorPage
        .getByRole('button', { name: 'Create account and accept invitation' })
        .click();
      await expect(auditorPage).toHaveURL(/\/$/);

      // 3. Owner creates a WEBSITE target and an authorized internal website audit
      await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
      await page.getByRole('link', { name: orgName }).click();
      await page.getByRole('button', { name: 'Add target' }).click();
      await page.getByLabel('Target type').selectOption('WEBSITE');
      await page.getByLabel('Target name').fill(`${orgName} Portal`);
      await page.getByLabel('Environment').fill('production');
      await page.getByLabel('Website URLs').fill('https://portal.sentinel.example');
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
        .fill('Internal security audit function reports independently to the Audit Committee.');
      await page.getByRole('button', { name: '5. Scope & authorization' }).click();
      await page.getByLabel('Authorizer name').fill('Claire Moreau');
      await page.getByLabel('Authorizer role').fill('CISO');
      await page.getByLabel('Authorization date').fill('2026-12-14');
      await page.getByRole('button', { name: '6. Review & create' }).click();
      await page.getByRole('button', { name: 'Create audit' }).click();

      await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);
      const auditId = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url())![1]!;
      const appOrigin = new URL(page.url()).origin;

      // Assign AUDITOR via inline Manage assignees panel
      await page.getByTestId('toggle-assignees-panel-btn').click();
      await page.getByTestId('audit-assignees-panel').getByLabel(new RegExp(auditorName)).check();
      await page.getByTestId('save-assignees-btn').click();
      await expect(page.getByTestId('audit-assignees-summary')).toContainText(auditorName);

      // Complete all non-AC-03 checklist items as PASS so only manual verification gates publish
      const itemsListRes = await page.request.get(`/api/v1/audits/${auditId}/items`);
      expect(itemsListRes.status()).toBe(200);
      const allItems = (
        (await itemsListRes.json()) as {
          items: Array<{ id: string; itemKey: string }>;
        }
      ).items;
      for (const item of allItems) {
        if (item.itemKey === 'AC-03') {
          continue;
        }
        const patchRes = await page.request.patch(`/api/v1/audits/${auditId}/items/${item.id}`, {
          headers: { origin: appOrigin },
          data: { result: 'PASS' },
        });
        expect(patchRes.status()).toBe(200);
      }

      // 4. Assigned AUDITOR fails AC-03, creates Critical finding F-001 (5×5) & High finding F-002 (4×4), and submits for review
      await auditorPage.goto(`/audits/${auditId}`);
      await auditorPage.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(auditorPage.getByTestId('audit-status-badge')).toHaveText('In progress');

      await auditorPage.getByTestId('workspace-area-btn-AC').click();
      await auditorPage.getByTestId('workspace-item-row-AC-03').click();
      await auditorPage.getByTestId('item-result-btn-FAIL').click();
      await expect(auditorPage.getByTestId('workspace-save-indicator')).toContainText('Saved');

      await auditorPage.getByTestId('create-finding-prompt-btn').click();
      await expect(auditorPage.getByTestId('finding-live-risk-badge')).toContainText(
        'Critical · Score 25 (5×5)',
      );
      await auditorPage.getByTestId('save-finding-btn').click();
      await expect(auditorPage.getByTestId('editor-finding-code')).toHaveText('F-001');
      await expect(auditorPage.getByTestId('finding-row-unverified-F-001')).toBeVisible();

      // Create second High finding F-002 (4×4) in area SM
      await auditorPage.getByTestId('new-finding-btn').click();
      await auditorPage
        .getByTestId('finding-title-input')
        .fill('Session identifier not rotated on privilege elevation');
      await auditorPage.getByTestId('finding-area-select').selectOption('SM');
      await auditorPage.getByTestId('finding-likelihood-select').selectOption('4');
      await auditorPage.getByTestId('finding-impact-select').selectOption('4');
      await auditorPage
        .getByTestId('finding-description-input')
        .fill('Session token remains identical before and after administrative elevation.');
      await auditorPage
        .getByTestId('finding-remediation-input')
        .fill('Regenerate session identifier on authentication and privilege changes.');
      await auditorPage.getByTestId('save-finding-btn').click();
      await expect(auditorPage.getByTestId('editor-finding-code')).toHaveText('F-002');

      // Move audit IN_PROGRESS -> IN_REVIEW
      await auditorPage.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(auditorPage.getByTestId('audit-status-badge')).toHaveText('In review');

      // 5. Owner reloads IN_REVIEW audit: publish is blocked by unverified F-001 & F-002
      await page.goto(`/audits/${auditId}`);
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');
      await expect(page.getByTestId('workspace-publish-blockers-list')).toContainText(
        'High and Critical findings must be manually verified before publishing (unverified: F-001, F-002).',
      );

      await page.getByTestId('audit-transition-btn-PUBLISHED').click();
      await expect(page.getByTestId('audit-transition-error')).toContainText('F-001, F-002');
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

      // 6. Assigned AUDITOR selects F-001: verifying without a note is rejected; verifying WITH a note records verifiedBy & note
      await auditorPage.getByTestId('finding-row-F-001').click();
      await expect(auditorPage.getByTestId('finding-verification-panel')).toBeVisible();
      await expect(auditorPage.getByTestId('finding-verification-status')).toContainText(
        'Verification required',
      );
      await assertZeroAxeViolations(auditorPage);

      await auditorPage.getByTestId('verify-finding-btn').click();
      await expect(auditorPage.getByTestId('finding-verification-error')).toContainText(
        'verification note is required',
      );

      await auditorPage
        .getByTestId('finding-verification-note-input')
        .fill('Confirmed role escalation via non-admin session POST /admin/roles.');
      await auditorPage.getByTestId('verify-finding-btn').click();

      await expect(auditorPage.getByTestId('finding-verification-status')).toContainText(
        'Manually verified',
      );
      await expect(auditorPage.getByTestId('finding-verified-by')).toContainText(auditorName);
      await expect(auditorPage.getByTestId('finding-row-verified-F-001')).toContainText(
        auditorName,
      );
      await expect(auditorPage.getByTestId('finding-comments-list')).toContainText(
        '[Manual verification] Confirmed role escalation via non-admin session POST /admin/roles.',
      );
      await expect(auditorPage.getByTestId('workspace-publish-blockers-list')).toContainText(
        'High and Critical findings must be manually verified before publishing (unverified: F-002).',
      );

      // 7. Owner reloads, opens Findings, verifies F-002 WITHOUT a note -> blockers clear -> Owner publishes audit!
      await page.reload();
      await expect(page.getByTestId('workspace-publish-blockers-list')).toContainText(
        'High and Critical findings must be manually verified before publishing (unverified: F-002).',
      );

      await page.getByTestId('workspace-tab-findings').click();
      await expect(page.getByTestId('finding-row-verified-F-001')).toContainText(auditorName);

      await page.getByTestId('finding-row-F-002').click();
      await expect(page.getByTestId('finding-verification-status')).toContainText(
        'Verification required',
      );
      await page.getByTestId('verify-finding-btn').click();

      await expect(page.getByTestId('finding-verification-status')).toContainText(
        'Manually verified',
      );
      await expect(page.getByTestId('finding-verified-by')).toContainText(ownerName);
      await expect(page.getByTestId('workspace-publish-blockers-panel')).toHaveCount(0);
      await expect(page.getByTestId('workspace-publish-blockers-summary')).toContainText(
        'No publish blockers',
      );
      await assertZeroAxeViolations(page);

      // Publish audit!
      await page.getByTestId('audit-transition-btn-PUBLISHED').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('Published');
      await expect(page.getByTestId('verify-finding-btn')).toHaveCount(0);

      await assertZeroCspViolations(page, ownerCspErrors);
      await assertZeroCspViolations(auditorPage, auditorCspErrors);
    } finally {
      await auditorContext.close();
      await smtpInbox.close();
    }
  });
});
