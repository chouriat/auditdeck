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

test.describe('Second-party corrective action plans (FR-94 / PLAN 5.7)', () => {
  test('lead shares a finding, responder submits a CAP, lead accepts, and Next Steps action owned by the auditee with the CAP date appears (with Axe WCAG 2.2 AA + strict CSP)', async ({
    browser,
    page: leadPage,
  }) => {
    const smtpInbox = await startSmtpTestInbox();
    const responderContext = await browser.newContext();

    try {
      const leadCspErrors: string[] = [];
      const responderCspErrors: string[] = [];
      await attachCspViolationMonitor(leadPage, leadCspErrors);

      const ipBase = Math.floor(Math.random() * 130) + 60;
      await leadPage.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });
      await responderContext.setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase + 1}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const leadName = `Claire Lead ${runId}`;
      const orgName = `Customer Risk Assurance ${runId}`;
      const leadEmail = `lead-t57-${runId}@example.test`;
      const leadPassword = `LeadPass!${runId}#2026`;

      const supplierName = `Northwind Payments Ltd ${runId}`;
      const responderName = `Nadia Khelifi`;
      const responderEmail = `nadia-t57-${runId}@supplier.example`;
      const responderPassword = `ResponderPass!${runId}#2026`;
      const capTargetDate = '2026-09-18';
      const capPlannedAction =
        'Enforce HMAC-SHA256 signature verification on all inbound supplier webhooks';

      // 1. Lead/Owner signs up & completes mandatory TOTP MFA
      await leadPage.goto('/sign-up');
      await leadPage.getByLabel('Full name').fill(leadName);
      await leadPage.getByLabel('Organization name').fill(orgName);
      await leadPage.getByLabel('Work email').fill(leadEmail);
      await leadPage.getByLabel('Password').fill(leadPassword);
      await leadPage.getByRole('button', { name: 'Create account' }).click();

      await expect(leadPage).toHaveURL(/\/mfa\/setup$/);
      await leadPage.getByLabel('Confirm account password').fill(leadPassword);
      await leadPage.getByRole('button', { name: 'Generate authenticator key' }).click();

      const secretEl = leadPage.getByTestId('totp-secret');
      await expect(secretEl).toBeVisible();
      const totpSecret = ((await secretEl.textContent()) ?? '').trim();
      const totpCode = await generateTotp({ secret: totpSecret });
      await leadPage.getByLabel('6-digit verification code').fill(totpCode);
      await leadPage.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await leadPage.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(leadPage).toHaveURL(/\/$/);

      // 2. Seed Supplier Auditee, Target, Second-Party Audit A (invited) + Audit B (uninvited) + Finding F-001 (initially NOT shared)
      const baseOrigin = new URL(leadPage.url()).origin;
      const apiHeaders = { Origin: baseOrigin };

      const auditeeRes = await leadPage.request.post('/api/v1/auditees', {
        headers: apiHeaders,
        data: {
          name: supplierName,
          isSelf: false,
        },
      });
      expect(auditeeRes.status()).toBe(201);
      const supplierAuditeeId = ((await auditeeRes.json()) as { auditee: { id: string } }).auditee
        .id;

      const targetRes = await leadPage.request.post('/api/v1/targets', {
        headers: apiHeaders,
        data: {
          auditeeId: supplierAuditeeId,
          name: 'Supplier Webhook Gateway',
          type: 'WEB_API',
          environment: 'production',
          identifiers: {
            apiBaseUrls: ['https://webhooks.supplier.example'],
          },
        },
      });
      expect(targetRes.status()).toBe(201);
      const supplierTargetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      const templatesRes = await leadPage.request.get('/api/v1/templates');
      const templatesBody = (await templatesRes.json()) as {
        templates: Array<{ id: string; key: string }>;
      };
      const webTplId = templatesBody.templates.find((t) => t.key === 'web-app-security-audit')!.id;
      const tplDetailRes = await leadPage.request.get(`/api/v1/templates/${webTplId}`);
      const tplDetail = (await tplDetailRes.json()) as {
        activeVersion: { id: string; content: { areas: Array<{ key: string }> } };
      };
      const webTemplateVersionId = tplDetail.activeVersion.id;
      const firstAreaKey = tplDetail.activeVersion.content.areas[0]!.key;

      const auditATitle = `Second-Party Supplier Review ${runId}`;
      const auditARes = await leadPage.request.post('/api/v1/audits', {
        headers: apiHeaders,
        data: {
          title: auditATitle,
          auditeeId: supplierAuditeeId,
          targetIds: [supplierTargetId],
          party: 'SECOND_PARTY',
          objectives: ['VULNERABILITY_CONFIGURATION'],
          partyDetails: {
            contractReference: 'DPA-2026-44',
            dataShared: ['Payment token events'],
            contractualRequirements: ['HMAC webhook authentication'],
            correctiveActionDeadlineDays: 21,
          },
          objectiveDetails: {},
          templateVersionIds: [webTemplateVersionId],
          scope: { inScope: ['https://webhooks.supplier.example'], outOfScope: [] },
          authorization: { name: 'VP Vendor Risk', role: 'VP', date: '2026-07-01' },
        },
      });
      expect(auditARes.status()).toBe(201);
      const auditAId = ((await auditARes.json()) as { audit: { id: string } }).audit.id;

      const startARes = await leadPage.request.post(`/api/v1/audits/${auditAId}/transition`, {
        headers: apiHeaders,
        data: { status: 'IN_PROGRESS' },
      });
      expect(startARes.status()).toBe(200);

      const auditBRes = await leadPage.request.post('/api/v1/audits', {
        headers: apiHeaders,
        data: {
          title: `Uninvited Supplier Audit ${runId}`,
          auditeeId: supplierAuditeeId,
          targetIds: [supplierTargetId],
          party: 'SECOND_PARTY',
          objectives: ['VULNERABILITY_CONFIGURATION'],
          partyDetails: {
            contractReference: 'DPA-2026-99',
            dataShared: ['Logs'],
            contractualRequirements: ['TLS 1.3'],
          },
          objectiveDetails: {},
          templateVersionIds: [webTemplateVersionId],
          scope: { inScope: ['https://webhooks.supplier.example'], outOfScope: [] },
          authorization: { name: 'VP Vendor Risk', role: 'VP', date: '2026-07-01' },
        },
      });
      expect(auditBRes.status()).toBe(201);
      const auditBId = ((await auditBRes.json()) as { audit: { id: string } }).audit.id;

      // Create F-001 initially unshared, plus F-002 unshared (should never leak to responder)
      const finding1Res = await leadPage.request.post(`/api/v1/audits/${auditAId}/findings`, {
        headers: apiHeaders,
        data: {
          title: 'Supplier webhook endpoint accepts unsigned payloads',
          description: 'Inbound webhook events are processed without HMAC verification.',
          areaKey: firstAreaKey,
          likelihood: 4,
          impact: 4,
          remediation: 'Verify HMAC-SHA256 signatures before processing webhook events.',
          sharedWithAuditee: false,
          internalOnly: false,
        },
      });
      expect(finding1Res.status()).toBe(201);
      const finding1Id = ((await finding1Res.json()) as { finding: { id: string } }).finding.id;

      const finding2Res = await leadPage.request.post(`/api/v1/audits/${auditAId}/findings`, {
        headers: apiHeaders,
        data: {
          title: 'UNSHARED FINDING MUST STAY HIDDEN FROM SUPPLIER',
          description: 'Draft finding still being triaged internally.',
          areaKey: firstAreaKey,
          likelihood: 2,
          impact: 2,
          sharedWithAuditee: false,
          internalOnly: false,
        },
      });
      expect(finding2Res.status()).toBe(201);

      // 3. Lead opens Audit A -> Findings tab -> toggles "Share with auditee" on F-001
      await leadPage.goto(`/audits/${auditAId}`);
      await expect(leadPage.getByTestId('workspace-tab-auditee-responses')).toBeVisible();
      await leadPage.getByTestId('workspace-tab-findings').click();
      await expect(leadPage.getByTestId('finding-auditee-sharing-panel')).toBeVisible();
      await expect(leadPage.getByTestId('finding-auditee-sharing-status')).toContainText(
        'Not shared with auditee',
      );
      await assertZeroAxeViolations(leadPage);

      await leadPage.getByTestId('toggle-share-with-auditee-btn').click();
      await expect(leadPage.getByTestId('finding-auditee-sharing-status')).toContainText(
        'Shared with auditee',
      );
      await expect(leadPage.getByTestId('finding-row-shared-F-001')).toBeVisible();

      // 4. Lead opens "Corrective action plans" tab -> invites supplier responder by email
      await leadPage.getByTestId('workspace-tab-auditee-responses').click();
      await expect(leadPage.getByTestId('workspace-cap-panel')).toBeVisible();
      await expect(leadPage.getByTestId('cap-summary-shared-count')).toHaveText('1');
      await expect(leadPage.getByTestId('cap-awaiting-submission-F-001')).toBeVisible();
      await assertZeroAxeViolations(leadPage);

      await leadPage.getByTestId('cap-tab-responders-email-input').fill(responderEmail);
      await leadPage.getByTestId('cap-tab-responders-invite-btn').click();
      await expect(leadPage.getByTestId('cap-tab-responders-status')).toContainText(responderEmail);

      // 5. Responder accepts email invite, gets 404 on Audit B, sees F-001 on Audit A, and submits CAP
      const acceptInvitePath = await smtpInbox.waitForInvitePath(responderEmail);
      const responderPage = await responderContext.newPage();
      await attachCspViolationMonitor(responderPage, responderCspErrors);

      await responderPage.goto(acceptInvitePath);
      await expect(responderPage.getByText(auditATitle)).toBeVisible();
      await responderPage.getByLabel('Full name').fill(responderName);
      await responderPage.getByLabel('Password').fill(responderPassword);
      await responderPage
        .getByRole('button', { name: 'Create account and accept invitation' })
        .click();

      await expect(responderPage).toHaveURL(/\/$/);
      await expect(responderPage.getByTestId('responder-portal-overview')).toBeVisible();

      // Verify responder gets 404 on uninvited Audit B (SPEC §11 #11)
      const otherAuditApiRes = await responderPage.request.get(
        `/api/v1/responder/audits/${auditBId}`,
      );
      expect(otherAuditApiRes.status()).toBe(404);

      await responderPage.getByTestId(`open-responder-audit-link-${auditAId}`).click();
      await expect(responderPage).toHaveURL(new RegExp(`/responder/audits/${auditAId}$`));
      await expect(
        responderPage.getByTestId(`responder-shared-finding-${finding1Id}`),
      ).toBeVisible();
      await expect(
        responderPage.getByText('UNSHARED FINDING MUST STAY HIDDEN FROM SUPPLIER'),
      ).toHaveCount(0);
      await expect(responderPage.getByTestId(`responder-cap-form-${finding1Id}`)).toBeVisible();
      await assertZeroAxeViolations(responderPage);

      await responderPage
        .getByTestId(`responder-cap-planned-action-${finding1Id}`)
        .fill(capPlannedAction);
      await responderPage.getByTestId(`responder-cap-owner-${finding1Id}`).fill(responderName);
      await responderPage
        .getByTestId(`responder-cap-target-date-${finding1Id}`)
        .fill(capTargetDate);
      await responderPage
        .getByTestId(`responder-cap-comment-${finding1Id}`)
        .fill('Scheduled in supplier security release SUP-2026-09.');
      await responderPage.getByTestId(`responder-submit-cap-btn-${finding1Id}`).click();

      await expect(responderPage.getByTestId('responder-audit-status')).toContainText(
        'Submitted corrective action plan for F-001',
      );
      await expect(responderPage.getByTestId(`responder-finding-caps-${finding1Id}`)).toContainText(
        'Pending review',
      );
      await assertZeroAxeViolations(responderPage);

      // 6. Lead reloads Audit A -> opens "Corrective action plans (1)" -> accepts CAP -> verifies Next Steps action owned by auditee with CAP date!
      await leadPage.goto(`/audits/${auditAId}`);
      await expect(leadPage.getByTestId('workspace-tab-auditee-responses')).toContainText(
        'Corrective action plans (1)',
      );
      await expect(leadPage.getByTestId('workspace-tab-next-steps')).toContainText(
        'Next steps (0)',
      );

      await leadPage.getByTestId('workspace-tab-auditee-responses').click();
      await expect(leadPage.getByTestId('workspace-cap-panel')).toBeVisible();
      await expect(leadPage.getByTestId('cap-summary-pending-count')).toHaveText('1');
      await expect(leadPage.getByTestId('cap-finding-card-F-001')).toContainText(capPlannedAction);
      await assertZeroAxeViolations(leadPage);

      const commentTextarea = leadPage.locator('[data-testid^="cap-decision-comment-input-"]');
      await commentTextarea.fill('Accepted — matches contractual DPA webhook security clause.');
      await leadPage.locator('[data-testid^="accept-cap-btn-"]').click();

      await expect(leadPage.getByTestId('cap-panel-status')).toContainText(
        'Accepted corrective action plan for F-001 and created Next Steps action',
      );
      await expect(leadPage.getByTestId('cap-summary-accepted-count')).toHaveText('1');
      await expect(leadPage.getByTestId('workspace-tab-next-steps')).toContainText(
        'Next steps (1)',
      );
      await assertZeroAxeViolations(leadPage);

      // Jump directly to Next Steps and verify the auditee-owned action with CAP target date
      await leadPage.getByTestId('cap-status-view-next-steps-btn').click();
      await expect(leadPage.getByTestId('workspace-top-view-next-steps')).toBeVisible();

      const titleInput = leadPage.locator('[data-testid^="action-title-input-"]');
      await expect(titleInput).toHaveValue(`[F-001] ${capPlannedAction}`);

      const externalOwnerInput = leadPage.locator('[data-testid^="action-owner-ext-name-"]');
      await expect(externalOwnerInput).toHaveValue(`${responderName} (${supplierName})`);

      const dueDateInput = leadPage.locator('[data-testid^="action-due-date-"]');
      await expect(dueDateInput).toHaveValue(capTargetDate);

      await assertZeroAxeViolations(leadPage);
      await assertZeroCspViolations(leadPage, leadCspErrors);
      await assertZeroCspViolations(responderPage, responderCspErrors);
    } finally {
      await responderContext.close();
      await smtpInbox.close();
    }
  });
});
