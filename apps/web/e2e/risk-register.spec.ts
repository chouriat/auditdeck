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

test.describe('Risk register & auditee asset inventory (FR-100 / PLAN 5.10)', () => {
  test('enforces ACCEPT by Auditor -> 403, blocks publish when risk above appetite lacks treatment, renders inherent & residual 5x5 matrices, and creates actions from mitigations (Axe WCAG 2.2 AA + strict CSP)', async ({
    page,
    browser,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 160) + 60;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Elena Owner ${runId}`;
      const orgName = `Sentinel Risk ${runId}`;
      const ownerEmail = `owner-t510-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;

      // 1. Owner signs up and completes TOTP MFA setup
      await page.goto('/sign-up');
      await page.getByLabel('Full name').fill(ownerName);
      await page.getByLabel('Organization name').fill(orgName);
      await page.getByLabel('Work email').fill(ownerEmail);
      await page.getByLabel('Password').fill(ownerPassword);
      await page.getByRole('button', { name: 'Create account' }).click();

      await expect(page).toHaveURL(/\/mfa\/setup$/);
      await page.getByLabel('Confirm account password').fill(ownerPassword);
      await page.getByRole('button', { name: 'Generate authenticator key' }).click();
      const ownerSecret = (await page.getByTestId('totp-secret').textContent())?.trim() ?? '';
      await page
        .getByLabel('6-digit verification code')
        .fill(await generateTotp({ secret: ownerSecret }));
      await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(page).toHaveURL(/\/$/);

      const meRes = await page.request.get('/api/v1/me');
      expect(meRes.status()).toBe(200);

      const csrfHeaders = { origin: 'http://127.0.0.1:3000' };

      // 2. Invite an AUDITOR member and complete sign-up in a second browser context
      const auditorEmail = `auditor-t510-${runId}@example.test`;
      const auditorPassword = `AuditorPass!${runId}#2026`;
      const inviteRes = await page.request.post('/api/v1/org/members', {
        headers: csrfHeaders,
        data: { email: auditorEmail, role: 'AUDITOR' },
      });
      expect(inviteRes.status()).toBe(201);

      const invitePath = await smtpInbox.waitForInvitePath(auditorEmail);

      const auditorContext = await browser.newContext({
        extraHTTPHeaders: { 'x-forwarded-for': `198.51.100.${ipBase + 1}` },
      });
      const auditorPage = await auditorContext.newPage();
      await auditorPage.goto(invitePath);
      await auditorPage.getByLabel('Full name').fill(`Alex Auditor ${runId}`);
      await auditorPage.getByLabel('Password').fill(auditorPassword);
      await auditorPage
        .getByRole('button', { name: 'Create account and accept invitation' })
        .click();
      await expect(auditorPage).toHaveURL(/\/$/);
      const auditorMeRes = await auditorPage.request.get('/api/v1/me');
      expect(auditorMeRes.status()).toBe(200);
      const auditorUserId = ((await auditorMeRes.json()) as { user: { id: string } }).user.id;

      // 3. Create target and INTERNAL x RISK_ASSESSMENT audit (riskAppetite = 9) via API, then open workspace UI
      const auditeesRes = await page.request.get('/api/v1/auditees');
      const selfAuditeeId = (
        (await auditeesRes.json()) as { auditees: Array<{ id: string; isSelf: boolean }> }
      ).auditees.find((a) => a.isSelf)!.id;

      const targetRes = await page.request.post('/api/v1/targets', {
        headers: csrfHeaders,
        data: {
          auditeeId: selfAuditeeId,
          name: `${orgName} Core Platform`,
          type: 'ORGANIZATION',
          environment: 'production',
        },
      });
      expect(targetRes.status()).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      const templatesRes = await page.request.get('/api/v1/templates');
      const tplId = ((await templatesRes.json()) as { templates: Array<{ id: string }> })
        .templates[0]!.id;
      const tplDetailRes = await page.request.get(`/api/v1/templates/${tplId}`);
      const templateVersionId = ((await tplDetailRes.json()) as { activeVersion: { id: string } })
        .activeVersion.id;

      const createAuditRes = await page.request.post('/api/v1/audits', {
        headers: csrfHeaders,
        data: {
          title: `Risk Assessment ${runId}`,
          auditeeId: selfAuditeeId,
          targetIds: [targetId],
          party: 'INTERNAL',
          objectives: ['RISK_ASSESSMENT'],
          partyDetails: {
            purpose: 'ROUTINE_CONTROL_CHECK',
            independenceNote: 'Independent internal risk function.',
          },
          objectiveDetails: {
            RISK_ASSESSMENT: {
              methodology: 'ISO_27005',
              riskAppetite: 9,
            },
          },
          templateVersionIds: [templateVersionId],
          scope: {
            inScope: [`${orgName} Core Platform`],
            outOfScope: [],
          },
          authorization: {
            name: 'Dana CRO',
            role: 'Chief Risk Officer',
            date: '2026-12-17',
          },
        },
      });
      expect(createAuditRes.status()).toBe(201);
      const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

      // Assign Auditor to the audit and start audit -> IN_PROGRESS, mark items PASS so only risk gate remains
      const assignRes = await page.request.put(`/api/v1/audits/${auditId}/assignees`, {
        headers: csrfHeaders,
        data: { assigneeIds: [auditorUserId] },
      });
      expect(assignRes.status()).toBe(200);

      await page.request.post(`/api/v1/audits/${auditId}/transition`, {
        headers: csrfHeaders,
        data: { status: 'IN_PROGRESS' },
      });
      const itemsRes = await page.request.get(`/api/v1/audits/${auditId}/items`);
      const items = ((await itemsRes.json()) as { items: Array<{ id: string }> }).items;
      for (const item of items) {
        await page.request.patch(`/api/v1/audits/${auditId}/items/${item.id}`, {
          headers: csrfHeaders,
          data: { result: 'PASS' },
        });
      }

      // 4. Open workspace UI, add an Asset in the Assets tab, and verify WCAG 2.2 AA
      await page.goto(`/audits/${auditId}`);
      await page.getByTestId('workspace-tab-assets').click();
      await expect(page.getByTestId('workspace-assets-panel')).toBeVisible();
      await assertZeroAxeViolations(page);

      await page.getByTestId('asset-name-input').fill('Customer Ledger DB');
      await page.getByTestId('asset-type-input').fill('Database');
      await page.getByTestId('asset-owner-input').fill('Payments Platform');
      await page.getByTestId('asset-confidentiality-select').selectOption('5');
      await page.getByTestId('asset-integrity-select').selectOption('5');
      await page.getByTestId('asset-availability-select').selectOption('4');
      await page.getByTestId('asset-submit-btn').click();
      await expect(page.getByTestId('assets-table')).toContainText('Customer Ledger DB');

      // 5. Switch to Risk register tab and add untreated above-appetite risk R-001 (5x5=25 -> 4x4=16 > 9)
      await page.getByTestId('workspace-tab-risk-register').click();
      await expect(page.getByTestId('workspace-risk-register-panel')).toBeVisible();

      await page
        .getByTestId('risk-title-input')
        .fill('Privileged database bastion lacks hardware MFA');
      await page.getByTestId('risk-threat-input').fill('Credential phishing of DBAs');
      await page.getByTestId('risk-vulnerability-input').fill('SMS OTP still enabled');
      await page.getByTestId('risk-inherent-likelihood-select').selectOption('5');
      await page.getByTestId('risk-inherent-impact-select').selectOption('5');
      await page.getByTestId('risk-residual-likelihood-select').selectOption('4');
      await page.getByTestId('risk-residual-impact-select').selectOption('4');
      await page.getByTestId('risk-treatment-select').selectOption('');
      await page.getByText('Customer Ledger DB (Database)').click();
      await page.getByTestId('risk-submit-btn').click();

      await expect(page.getByTestId('risk-row-R-001')).toBeVisible();
      await expect(page.getByTestId('risk-above-appetite-badge-R-001')).toContainText(
        'Above appetite',
      );

      // Verify inherent & residual 5x5 matrix counts in UI
      await expect(page.getByTestId('risk-inherent-count-5-5')).toHaveText('1');
      await expect(page.getByTestId('risk-residual-count-4-4')).toHaveText('1');
      await expect(page.getByTestId('risk-above-appetite-count')).toHaveText('1');
      await assertZeroAxeViolations(page);

      // PLAN 5.10 Verify #1: ACCEPT by an Auditor role -> 403
      const risksListRes = await auditorPage.request.get(`/api/v1/audits/${auditId}/risks`);
      expect(risksListRes.status()).toBe(200);
      const r1Id = ((await risksListRes.json()) as { risks: Array<{ id: string; code: string }> })
        .risks[0]!.id;

      const auditorAcceptRes = await auditorPage.request.patch(`/api/v1/risks/${r1Id}`, {
        headers: csrfHeaders,
        data: { treatment: 'ACCEPT' },
      });
      expect(auditorAcceptRes.status()).toBe(403);
      const auditorAcceptBody = (await auditorAcceptRes.json()) as {
        error: { message: string };
      };
      expect(auditorAcceptBody.error.message).toContain(
        'Only an Organization Owner or Lead Auditor may accept risks',
      );
      await auditorContext.close();

      // PLAN 5.10 Verify #2: Untreated risk above appetite shows publish blocker and blocks publish (422)
      await expect(
        page.getByTestId('publish-blocker-risks_above_appetite_have_treatment'),
      ).toContainText('R-001');

      await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

      const blockedPublishRes = await page.request.post(
        `/api/v1/audits/${auditId}/report/publish`,
        {
          headers: csrfHeaders,
        },
      );
      expect(blockedPublishRes.status()).toBe(422);

      // 6. Edit R-001 to MITIGATE, click "Create actions from mitigations", and verify Next steps action
      await page.getByTestId('risk-edit-btn-R-001').click();
      await page.getByTestId('risk-treatment-select').selectOption('MITIGATE');
      await page
        .getByTestId('risk-treatment-details-input')
        .fill('Mandate FIDO2 hardware security keys for all privileged DBAs.');
      await page.getByTestId('risk-owner-input').fill('IAM Engineering');
      await page.getByTestId('risk-due-date-input').fill('2027-02-15');
      await page.getByTestId('risk-submit-btn').click();

      await expect(page.getByTestId('workspace-publish-blockers-summary')).toContainText(
        'No publish blockers',
      );

      await page.getByTestId('create-actions-from-mitigations-btn').click();
      await expect(page.getByTestId('risk-register-notice')).toContainText(
        'Created 1 remediation action',
      );
      await expect(page.getByTestId('workspace-tab-next-steps')).toContainText('Next steps (1)');

      // Publish report and verify markdown contains risk register & matrices
      const previewRes = await page.request.get(`/api/v1/audits/${auditId}/report/preview`);
      expect(previewRes.status()).toBe(200);
      const previewMarkdown = ((await previewRes.json()) as { markdown: string }).markdown;
      expect(previewMarkdown).toContain('Customer Ledger DB');
      expect(previewMarkdown).toContain('Inherent vs. Residual Risk Matrices');
      expect(previewMarkdown).toContain('Risk Treatment Plan');

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await Promise.all([s3Server.close(), smtpInbox.close()]);
    }
  });
});
