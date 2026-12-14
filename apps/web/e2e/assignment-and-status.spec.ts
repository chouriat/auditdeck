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

test.describe('Assignment and audit status flow (FR-31, FR-11 / PLAN 4.5)', () => {
  test('assigns an auditor, records deferred authorization, blocks auditor publish (403), displays & enforces publish blockers, and transitions through PUBLISHED -> CLOSED -> ARCHIVED with zero Axe or CSP violations', async ({
    browser,
    page,
  }) => {
    const smtpInbox = await startSmtpTestInbox();
    const auditorContext = await browser.newContext();

    try {
      const ownerCspErrors: string[] = [];
      await attachCspViolationMonitor(page, ownerCspErrors);

      const ipBase = Math.floor(Math.random() * 170) + 25;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });
      await auditorContext.setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase + 1}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Lina Owner ${runId}`;
      const orgName = `Bastion Audit ${runId}`;
      const ownerEmail = `owner-t45-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;

      const auditorName = `Sami Auditor ${runId}`;
      const auditorEmail = `auditor-t45-${runId}@example.test`;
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

      // 2. Invite an AUDITOR colleague and accept invitation in an isolated browser context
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

      // 3. Owner creates a WEBSITE target and a DRAFT internal website audit (authorization deferred)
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
      const internalAuditId = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url())![1]!;

      // Unassigned AUDITOR cannot view the audit page before assignment
      const unassignedNav = await auditorPage.goto(`/audits/${internalAuditId}`);
      expect(unassignedNav?.status()).toBe(404);

      // 4. Verify DRAFT publish blocker & deferred authorization enforcement on workspace
      await expect(page.getByTestId('audit-status-badge')).toHaveText('DRAFT');
      await expect(page.getByTestId('missing-authorization-banner')).toBeVisible();
      await expect(page.getByTestId('workspace-publish-blockers-list')).toContainText(
        'Engagement authorization record (authorizer name, role, and date) is required.',
      );

      // Trying to leave DRAFT without authorization fails inline with alert
      await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(page.getByTestId('audit-transition-error')).toContainText(
        'Engagement authorization record',
      );
      await expect(page.getByTestId('audit-status-badge')).toHaveText('DRAFT');

      // Open Manage assignees & Record authorization panels, run WCAG 2.2 AA Axe scan while open
      await page.getByTestId('toggle-assignees-panel-btn').click();
      await expect(page.getByTestId('audit-assignees-panel')).toBeVisible();
      await page.getByTestId('toggle-record-authorization-btn').click();
      await expect(page.getByTestId('record-authorization-form')).toBeVisible();
      await assertZeroAxeViolations(page);

      // Assign AUDITOR via inline Manage assignees panel
      await page.getByTestId('audit-assignees-panel').getByLabel(new RegExp(auditorName)).check();
      await page.getByTestId('save-assignees-btn').click();
      await expect(page.getByTestId('audit-assignees-panel')).toHaveCount(0);
      await expect(page.getByTestId('audit-assignees-summary')).toContainText(auditorName);

      // Record deferred authorization inline -> missing-authorization banner & blockers clear
      await page.getByTestId('workspace-auth-name-input').fill('Claire Moreau');
      await page.getByTestId('workspace-auth-role-input').fill('CISO');
      await page.getByTestId('workspace-auth-date-input').fill('2026-12-13');
      await page.getByTestId('save-authorization-btn').click();

      await expect(page.getByTestId('missing-authorization-banner')).toHaveCount(0);
      await expect(page.getByTestId('workspace-publish-blockers-panel')).toHaveCount(0);
      await expect(page.getByTestId('workspace-publish-blockers-summary')).toContainText(
        'No publish blockers',
      );

      // 5. Assigned AUDITOR opens workspace, transitions DRAFT -> IN_PROGRESS -> IN_REVIEW, and gets 403 on publish
      await auditorPage.goto(`/audits/${internalAuditId}`);
      await expect(auditorPage.getByTestId('audit-status-badge')).toHaveText('DRAFT');
      await expect(auditorPage.getByTestId('toggle-assignees-panel-btn')).toHaveCount(0);

      await auditorPage.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(auditorPage.getByTestId('audit-status-badge')).toHaveText('IN_PROGRESS');

      await auditorPage.getByTestId('item-result-btn-PASS').click();
      await expect(auditorPage.getByTestId('workspace-save-indicator')).toContainText('Saved');

      await auditorPage.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(auditorPage.getByTestId('audit-status-badge')).toHaveText('IN_REVIEW');

      // AUDITOR does not see Publish button in UI and receives 403 FORBIDDEN on POST /transition { status: 'PUBLISHED' }
      await expect(auditorPage.getByTestId('audit-transition-btn-PUBLISHED')).toHaveCount(0);
      await expect(auditorPage.getByTestId('audit-transition-btn-IN_PROGRESS')).toBeVisible();
      await assertZeroAxeViolations(auditorPage);

      const appOrigin = new URL(auditorPage.url()).origin;
      const auditorPublishRes = await auditorPage.request.post(
        `/api/v1/audits/${internalAuditId}/transition`,
        {
          headers: { origin: appOrigin },
          data: { status: 'PUBLISHED' },
        },
      );
      expect(auditorPublishRes.status()).toBe(403);

      // 6. Verify publish blockers list & server gate enforcement in UI on an EXTERNAL ISO 27001 audit
      const clientAuditeeName = `Helios Cloud ${runId}`;
      const createClientRes = await page.request.post('/api/v1/auditees', {
        headers: { origin: appOrigin },
        data: { name: clientAuditeeName, isSelf: false },
      });
      expect(createClientRes.status()).toBe(201);
      const clientAuditeeId = ((await createClientRes.json()) as { auditee: { id: string } })
        .auditee.id;

      const createOrgTargetRes = await page.request.post('/api/v1/targets', {
        headers: { origin: appOrigin },
        data: {
          auditeeId: clientAuditeeId,
          name: `${clientAuditeeName} ISMS`,
          type: 'ORGANIZATION',
          environment: 'corporate',
          identifiers: {},
        },
      });
      expect(createOrgTargetRes.status()).toBe(201);
      const orgTargetId = ((await createOrgTargetRes.json()) as { target: { id: string } }).target
        .id;

      const templatesListRes = await page.request.get('/api/v1/templates');
      const complianceTplSummary = (
        (await templatesListRes.json()) as {
          templates: Array<{ id: string; key: string }>;
        }
      ).templates.find((t) => t.key === 'security-program-compliance')!;
      const complianceTplDetail = await page.request.get(
        `/api/v1/templates/${complianceTplSummary.id}`,
      );
      const complianceVersionId = (
        (await complianceTplDetail.json()) as {
          template: { versions: Array<{ id: string }> };
        }
      ).template.versions[0]!.id;

      const createExternalAuditRes = await page.request.post('/api/v1/audits', {
        headers: { origin: appOrigin },
        data: {
          auditeeId: clientAuditeeId,
          targetIds: [orgTargetId],
          party: 'EXTERNAL',
          objectives: ['COMPLIANCE'],
          partyDetails: {
            assessorFirm: 'Bastion Certification LLP',
            accreditation: 'ISO_CERTIFICATION_BODY',
            engagementType: 'ISO27001_STAGE2',
            independenceDeclaration: 'Independent accredited ISO/IEC 17021-1 assessment team.',
            periodUnderReview: { start: '2026-01-01', end: '2026-11-30' },
          },
          objectiveDetails: {
            COMPLIANCE: {
              frameworks: ['ISO27001-2022'],
            },
          },
          templateVersionIds: [complianceVersionId],
          scope: {
            inScope: ['Corporate ISMS'],
            outOfScope: [],
          },
          authorization: {
            name: 'Claire Moreau',
            role: 'VP Security',
            date: '2026-12-01',
          },
        },
      });
      expect(createExternalAuditRes.status()).toBe(201);
      const externalAuditId = ((await createExternalAuditRes.json()) as { audit: { id: string } })
        .audit.id;

      await page.goto(`/audits/${externalAuditId}`);
      await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('IN_PROGRESS');
      await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('IN_REVIEW');

      // Publish blockers panel displays opinion_recorded and every_in_scope_control_has_status
      await expect(page.getByTestId('publish-blocker-opinion_recorded')).toBeVisible();
      await expect(
        page.getByTestId('publish-blocker-every_in_scope_control_has_status'),
      ).toBeVisible();

      // Clicking Publish audit is rejected by the server gate (422) and surfaces the error alert
      await page.getByTestId('audit-transition-btn-PUBLISHED').click();
      await expect(page.getByTestId('audit-transition-error')).toContainText(
        'External audit opinion',
      );
      await expect(page.getByTestId('audit-status-badge')).toHaveText('IN_REVIEW');

      // 7. Complete lifecycle on the internal website audit: IN_REVIEW -> PUBLISHED -> CLOSED -> ARCHIVED
      await page.goto(`/audits/${internalAuditId}`);
      await expect(page.getByTestId('audit-status-badge')).toHaveText('IN_REVIEW');
      await expect(page.getByTestId('workspace-publish-warnings-panel')).toBeVisible();

      await page.getByTestId('audit-transition-btn-PUBLISHED').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('PUBLISHED');
      await expect(page.getByTestId('item-result-btn-PASS')).toBeDisabled();
      await expect(page.getByTestId('open-custom-item-form-btn')).toHaveCount(0);

      await page.getByTestId('audit-transition-btn-CLOSED').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('CLOSED');
      await expect(page.getByTestId('toggle-assignees-panel-btn')).toHaveCount(0);

      await page.getByTestId('audit-transition-btn-ARCHIVED').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('ARCHIVED');

      // Activity tab lists assignment, recorded authorization, and status transitions
      await page.getByTestId('workspace-tab-activity').click();
      await expect(page.getByTestId('workspace-activity-list')).toContainText(
        'updated audit assignees',
      );
      await expect(page.getByTestId('workspace-activity-list')).toContainText(
        'recorded engagement authorization',
      );
      await expect(page.getByTestId('workspace-activity-list')).toContainText(
        'changed audit status from IN_REVIEW to PUBLISHED',
      );

      await assertZeroAxeViolations(page);
      await assertZeroCspViolations(page, ownerCspErrors);
      await assertZeroCspViolations(auditorPage, auditorCspErrors);
    } finally {
      await auditorContext.close();
      await smtpInbox.close();
    }
  });
});
