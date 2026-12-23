import { randomUUID } from 'node:crypto';

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { generate as generateTotp } from 'otplib';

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

test.describe('External audit conformity classification, opinion & DRAFT independence gate (FR-95 / PLAN 5.4)', () => {
  test('enforces independence declaration at DRAFT -> IN_PROGRESS, blocks publish until finding is classified via CONFORMITY select and formal opinion is recorded, publishes report, and passes Axe WCAG 2.2 AA + CSP', async ({
    page,
  }) => {
    const cspErrors: string[] = [];
    await attachCspViolationMonitor(page, cspErrors);

    const ipOctet = Math.floor(Math.random() * 150) + 50;
    await page.context().setExtraHTTPHeaders({
      'x-forwarded-for': `198.51.100.${ipOctet}`,
    });

    const runId = randomUUID().slice(0, 8).toLowerCase();
    const ownerName = `Elena Lead ${runId}`;
    const orgName = `Veritas Assurance ${runId}`;
    const ownerEmail = `owner-t54-${runId}@example.test`;
    const ownerPassword = `OwnerPass!${runId}#2026`;

    // 1. Sign up & complete mandatory TOTP MFA setup
    await page.goto('/sign-up');
    await page.getByLabel('Full name').fill(ownerName);
    await page.getByLabel('Organization name').fill(orgName);
    await page.getByLabel('Work email').fill(ownerEmail);
    await page.getByLabel('Password').fill(ownerPassword);
    await page.getByRole('button', { name: 'Create account' }).click();

    await expect(page).toHaveURL(/\/mfa\/setup$/);
    await page.getByLabel('Confirm account password').fill(ownerPassword);
    await page.getByRole('button', { name: 'Generate authenticator key' }).click();

    const secretEl = page.getByTestId('totp-secret');
    await expect(secretEl).toBeVisible();
    const totpSecret = ((await secretEl.textContent()) ?? '').trim();
    const totpCode = await generateTotp({ secret: totpSecret });
    await page.getByLabel('6-digit verification code').fill(totpCode);
    await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
    await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();

    await expect(page).toHaveURL(/\/$/);

    // 2. Seed an external client auditee, target, and EXTERNAL audit in DRAFT without independenceDeclaration
    const baseOrigin = new URL(page.url()).origin;
    const apiHeaders = { Origin: baseOrigin };

    const templatesRes = await page.request.get('/api/v1/templates');
    expect(templatesRes.ok()).toBe(true);
    const templatesBody = (await templatesRes.json()) as {
      templates: Array<{ id: string; key: string; isSystem: boolean }>;
    };
    const webTpl = templatesBody.templates.find(
      (t) => t.key === 'web-app-security-audit' && t.isSystem,
    )!;
    const tplDetailRes = await page.request.get(`/api/v1/templates/${webTpl.id}`);
    expect(tplDetailRes.ok()).toBe(true);
    const webVersionId = (
      (await tplDetailRes.json()) as {
        template: { versions: Array<{ id: string }> };
      }
    ).template.versions[0]!.id;

    const auditeeRes = await page.request.post('/api/v1/auditees', {
      headers: apiHeaders,
      data: {
        name: `Nimbus Cloud SAS ${runId}`,
        isSelf: false,
      },
    });
    expect(auditeeRes.status()).toBe(201);
    const clientAuditeeId = ((await auditeeRes.json()) as { auditee: { id: string } }).auditee.id;

    const targetRes = await page.request.post('/api/v1/targets', {
      headers: apiHeaders,
      data: {
        auditeeId: clientAuditeeId,
        name: 'Nimbus Customer Portal',
        type: 'WEBSITE',
        environment: 'production',
        identifiers: { urls: ['https://portal.nimbus.example'] },
      },
    });
    expect(targetRes.status()).toBe(201);
    const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

    const createAuditRes = await page.request.post('/api/v1/audits', {
      headers: apiHeaders,
      data: {
        auditeeId: clientAuditeeId,
        targetIds: [targetId],
        party: 'EXTERNAL',
        objectives: ['VULNERABILITY_CONFIGURATION'],
        partyDetails: {
          assessorFirm: 'Veritas Assurance LLP',
          accreditation: 'CPA_FIRM_AICPA',
          engagementType: 'SOC2_TYPE2',
          periodUnderReview: { start: '2026-01-01', end: '2026-11-30' },
        },
        objectiveDetails: {},
        templateVersionIds: [webVersionId],
        scope: {
          inScope: ['https://portal.nimbus.example'],
          outOfScope: [],
        },
        authorization: {
          name: 'Claire Moreau',
          role: 'Chief Executive Officer',
          date: '2026-12-01',
        },
      },
    });
    expect(createAuditRes.status()).toBe(201);
    const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

    // 3. Open workspace in DRAFT: verify missing independence banner & DRAFT -> IN_PROGRESS gate block
    await page.goto(`/audits/${auditId}`);
    await expect(page.getByTestId('audit-status-badge')).toHaveText('Draft');
    await expect(page.getByTestId('missing-independence-declaration-banner')).toBeVisible();
    await expect(page.getByTestId('workspace-module-tab-opinion')).toBeVisible();
    await expect(page.getByTestId('workspace-tab-opinion')).toBeVisible();

    await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
    await expect(page.getByTestId('audit-transition-error')).toContainText('Independence');
    await expect(page.getByTestId('audit-status-badge')).toHaveText('Draft');

    // 4. Complete the independence declaration step and move DRAFT -> IN_PROGRESS
    await page.getByTestId('open-independence-declaration-btn').click();
    await expect(page.getByTestId('workspace-opinion-panel')).toBeVisible();
    await expect(page.getByTestId('attestation-period-under-review')).toContainText(
      '2026-01-01 → 2026-11-30',
    );
    await assertZeroAxeViolations(page);

    await page
      .getByTestId('workspace-independence-declaration-input')
      .fill(
        'Veritas Assurance LLP confirms independence and zero conflicts of interest under AICPA ET §1.200.',
      );
    await page.getByTestId('save-independence-declaration-btn').click();
    await expect(page.getByTestId('independence-declaration-notice')).toContainText(
      'Saved independence declaration.',
    );
    await expect(page.getByTestId('missing-independence-declaration-banner')).toHaveCount(0);

    await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
    await expect(page.getByTestId('audit-status-badge')).toHaveText('In progress');

    // 5. Create an unclassified finding in Findings tab (CONFORMITY select visible) & move to IN_REVIEW
    await page.getByTestId('workspace-tab-findings').click();
    await expect(page.getByTestId('finding-classification-select')).toBeVisible();
    await expect(page.getByTestId('finding-classification-select')).toHaveValue('');

    await page
      .getByTestId('finding-title-input')
      .fill('Session idle timeout exceeds 30-minute policy');
    await page.getByTestId('finding-likelihood-select').selectOption('2');
    await page.getByTestId('finding-impact-select').selectOption('3');
    await page
      .getByTestId('finding-description-input')
      .fill('Customer portal sessions remain active for 4 hours without re-authentication.');
    await page
      .getByTestId('finding-remediation-input')
      .fill('Enforce a 30-minute idle timeout on authenticated portal sessions.');
    await page.getByRole('button', { name: 'Create finding' }).click();

    await expect(page.getByTestId('finding-row-unclassified-F-001')).toBeVisible();
    await assertZeroAxeViolations(page);

    await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
    await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

    // 6. Both all_findings_classified and opinion_recorded blockers appear and block publishing
    await expect(page.getByTestId('publish-blocker-all_findings_classified')).toContainText(
      'F-001',
    );
    await expect(page.getByTestId('publish-blocker-opinion_recorded')).toBeVisible();

    await page.getByTestId('audit-transition-btn-PUBLISHED').click();
    await expect(page.getByTestId('audit-transition-error')).toBeVisible();
    await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

    // 7. Jump from Opinion panel to F-001, classify as MINOR_NONCONFORMITY, then record formal opinion
    await page.getByTestId('workspace-tab-opinion').click();
    await expect(page.getByTestId('unclassified-findings-callout')).toBeVisible();
    await page.getByTestId('opinion-classify-finding-F-001').click();

    await expect(page.getByTestId('editor-finding-code')).toHaveText('F-001');
    await page.getByTestId('finding-classification-select').selectOption('MINOR_NONCONFORMITY');
    await page.getByTestId('save-finding-btn').click();

    await expect(page.getByTestId('finding-row-classification-F-001')).toContainText(
      'Minor nonconformity',
    );
    await expect(page.getByTestId('publish-blocker-all_findings_classified')).toHaveCount(0);
    await expect(page.getByTestId('publish-blocker-opinion_recorded')).toBeVisible();

    await page.getByTestId('workspace-tab-opinion').click();
    await expect(page.getByTestId('all-findings-classified-badge')).toBeVisible();
    await page.getByTestId('audit-opinion-value-select').selectOption('CONFORMS_WITH_EXCEPTIONS');
    await page
      .getByTestId('audit-opinion-statement-input')
      .fill(
        'In our opinion, Nimbus Customer Portal controls operated effectively from 2026-01-01 to 2026-11-30 except for minor nonconformity F-001.',
      );
    await page.getByTestId('save-audit-opinion-btn').click();

    await expect(page.getByTestId('audit-opinion-notice')).toContainText(
      'CONFORMS_WITH_EXCEPTIONS',
    );
    await expect(page.getByTestId('opinion-recorded-summary')).toContainText(ownerName);
    await expect(page.getByTestId('publish-blocker-opinion_recorded')).toHaveCount(0);
    await expect(page.getByTestId('workspace-publish-blockers-summary')).toContainText(
      'No publish blockers',
    );
    await assertZeroAxeViolations(page);

    // 8. Publish from Report tab and verify rendered report contains opinion & conformity breakdown
    await page.getByTestId('workspace-tab-report').click();
    await page.getByTestId('publish-report-btn').click();
    await expect(page.getByTestId('audit-status-badge')).toHaveText('Published');
    await expect(page.getByTestId('report-section-opinion')).toContainText(
      'Conforms with Exceptions',
    );
    await expect(page.getByTestId('report-section-opinion')).toContainText('Minor Nonconformity');
    await expect(page.getByTestId('report-section-assessor_statement')).toContainText(
      '1 January 2026 to 30 November 2026',
    );

    await assertZeroAxeViolations(page);
    await assertZeroCspViolations(page, cspErrors);
  });
});
