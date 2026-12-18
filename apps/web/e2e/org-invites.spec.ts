import { randomUUID } from 'node:crypto';

import { expect, test, type Page } from '@playwright/test';
import { generate as generateTotp } from 'otplib';

import { startSmtpTestInbox, type SmtpTestInbox } from './helpers/smtp-inbox';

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

test.describe('Organization settings, member invitations, and empty dashboard (FR-3 / PLAN 2.5)', () => {
  let inbox: SmtpTestInbox;

  test.beforeAll(async () => {
    inbox = await startSmtpTestInbox();
  });

  test.afterAll(async () => {
    await inbox.close();
  });

  test('owner updates org settings, invites an auditor by email, and the auditor accepts and sees an empty dashboard', async ({
    browser,
    page: ownerPage,
  }) => {
    const ownerCspErrors: string[] = [];
    await attachCspViolationMonitor(ownerPage, ownerCspErrors);

    const runId = randomUUID().slice(0, 8);
    const ownerName = `Grace Owner ${runId}`;
    const orgName = `Aegis Security ${runId}`;
    const ownerEmail = `owner-${runId}@example.test`;
    const ownerPassword = `OwnerPass!${runId}#2026`;

    const auditorName = `Liam Auditor ${runId}`;
    const auditorEmail = `auditor-${runId}@example.test`;
    const auditorPassword = `AuditorPass!${runId}#2026`;

    // 1. Owner signs up and completes mandatory TOTP MFA setup
    await ownerPage.goto('/sign-up');
    await ownerPage.getByLabel('Full name').fill(ownerName);
    await ownerPage.getByLabel('Organization name').fill(orgName);
    await ownerPage.getByLabel('Work email').fill(ownerEmail);
    await ownerPage.getByLabel('Password').fill(ownerPassword);
    await ownerPage.getByRole('button', { name: 'Create account' }).click();

    await expect(ownerPage).toHaveURL(/\/mfa\/setup$/);
    await ownerPage.getByLabel('Confirm account password').fill(ownerPassword);
    await ownerPage.getByRole('button', { name: 'Generate authenticator key' }).click();

    const totpSecret = (await ownerPage.getByTestId('totp-secret').textContent())?.trim() ?? '';
    expect(totpSecret.length).toBeGreaterThan(10);

    const setupTotpCode = await generateTotp({ secret: totpSecret });
    await ownerPage.getByLabel('6-digit verification code').fill(setupTotpCode);
    await ownerPage.getByRole('button', { name: 'Verify and enable MFA' }).click();
    await ownerPage.getByRole('button', { name: 'I have saved my recovery codes' }).click();

    await expect(ownerPage).toHaveURL(/\/$/);
    await expect(ownerPage.getByTestId('empty-dashboard')).toBeVisible();
    await assertZeroCspViolations(ownerPage, ownerCspErrors);

    // 2. Owner navigates to Organization settings, saves SLA/re-audit/retention policies, and verifies last-Owner guard
    await ownerPage.getByRole('link', { name: 'Organization settings' }).click();
    await expect(ownerPage).toHaveURL(/\/settings\/organization$/);
    await expect(
      ownerPage.getByRole('heading', { level: 1, name: 'Organization settings' }),
    ).toBeVisible();

    await ownerPage.getByLabel('Critical SLA (days)').fill('5');
    await ownerPage.getByLabel('Periodic re-audit interval (months)').fill('6');
    await ownerPage.getByLabel('Evidence retention policy').selectOption('days');
    await ownerPage.getByLabel('Evidence retention days').fill('365');
    await ownerPage.getByRole('button', { name: 'Save settings' }).click();

    await expect(ownerPage.getByText('Organization settings saved.')).toBeVisible();
    await expect(ownerPage.getByRole('button', { name: `Remove ${ownerName}` })).toBeDisabled();
    await assertZeroCspViolations(ownerPage, ownerCspErrors);

    // 3. Owner invites an Auditor by email (delivered via SMTP / Mailpit)
    await ownerPage.getByLabel('Invite email address').fill(auditorEmail);
    await ownerPage.getByLabel('Invite role').selectOption('AUDITOR');
    await ownerPage.getByRole('button', { name: 'Send invitation' }).click();

    await expect(
      ownerPage.getByText(`Invitation sent to ${auditorEmail} as Auditor.`),
    ).toBeVisible();
    await expect(ownerPage.getByTestId('pending-invitation-row')).toContainText(auditorEmail);

    const acceptInvitePath = await inbox.waitForInvitePath(auditorEmail);
    expect(acceptInvitePath).toMatch(/^\/accept-invite\?token=/);

    // 4. In an isolated browser context, the invited Auditor opens the email link, creates their account & accepts
    const auditorContext = await browser.newContext();
    const auditorPage = await auditorContext.newPage();
    const auditorCspErrors: string[] = [];
    await attachCspViolationMonitor(auditorPage, auditorCspErrors);

    await auditorPage.goto(acceptInvitePath);
    await expect(
      auditorPage.getByRole('heading', { level: 1, name: `Join ${orgName}` }),
    ).toBeVisible();
    await expect(auditorPage.getByLabel('Invited email')).toHaveValue(auditorEmail);

    await auditorPage.getByLabel('Full name').fill(auditorName);
    await auditorPage.getByLabel('Password').fill(auditorPassword);
    await auditorPage.getByRole('button', { name: 'Create account and accept invitation' }).click();

    // 5. Auditor lands directly on `/` in the Owner's organization and sees an empty dashboard (PLAN 2.5 Verify)
    await expect(auditorPage).toHaveURL(/\/$/);
    await expect(auditorPage.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
    await expect(auditorPage.getByText(orgName)).toBeVisible();
    await expect(auditorPage.getByText(`${orgName}, Auditor`)).toBeVisible();
    await expect(auditorPage.getByTestId('empty-dashboard')).toBeVisible();
    await expect(
      auditorPage.getByRole('heading', { level: 2, name: 'No audits yet' }),
    ).toBeVisible();
    await assertZeroCspViolations(auditorPage, auditorCspErrors);

    await auditorContext.close();

    // 6. Owner refreshes Organization settings, sees Auditor in Active members, and can change role
    await ownerPage.reload();
    await expect(ownerPage.getByTestId('member-row')).toHaveCount(2);
    await ownerPage.getByLabel(`Role for ${auditorName}`).selectOption('VIEWER');
    await expect(
      ownerPage.getByText(`Updated ${auditorName}'s role to Viewer (Client).`),
    ).toBeVisible();
    await assertZeroCspViolations(ownerPage, ownerCspErrors);
  });
});
