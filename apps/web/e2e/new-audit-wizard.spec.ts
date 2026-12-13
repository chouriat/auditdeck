import { randomUUID } from 'node:crypto';

import { expect, test, type Page } from '@playwright/test';
import { generate as generateTotp } from 'otplib';

import {
  type AuditItemResponse,
  type TemplateDetailResponse,
  type TemplateSummaryResponse,
} from '@auditdeck/api-client';
import { generateAuditItems, type TemplateContent } from '@auditdeck/core';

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

async function fetchSystemTemplateContentByKey(
  page: Page,
  templateKey: string,
): Promise<TemplateContent> {
  const listRes = await page.request.get('/api/v1/templates');
  expect(listRes.status()).toBe(200);
  const { templates } = (await listRes.json()) as {
    readonly templates: readonly TemplateSummaryResponse[];
  };
  const summary = templates.find((item) => item.key === templateKey && item.isSystem);
  expect(summary).toBeDefined();

  const detailRes = await page.request.get(`/api/v1/templates/${summary!.id}`);
  expect(detailRes.status()).toBe(200);
  const detail = (await detailRes.json()) as TemplateDetailResponse;
  return detail.activeVersion.content;
}

async function fetchPersistedAuditItems(
  page: Page,
  auditId: string,
): Promise<readonly AuditItemResponse[]> {
  const itemsRes = await page.request.get(`/api/v1/audits/${auditId}/items`);
  expect(itemsRes.status()).toBe(200);
  const payload = (await itemsRes.json()) as {
    readonly items: readonly AuditItemResponse[];
  };
  return payload.items;
}

test.describe('New audit wizard (FR-30, FR-11, FR-90..FR-93 / PLAN 4.1)', () => {
  test('owner creates (a) an internal vulnerability audit of a website and (b) an external ISO 27001 compliance audit, with missing required details blocking Create with field errors and DB items matching generateAuditItems', async ({
    page,
  }) => {
    const cspErrors: string[] = [];
    await attachCspViolationMonitor(page, cspErrors);

    const ipOctet = (Math.floor(Math.random() * 200) + 20).toString();
    await page.context().setExtraHTTPHeaders({
      'x-forwarded-for': `198.51.100.${ipOctet}`,
    });

    const runId = randomUUID().slice(0, 8).toLowerCase();
    const ownerName = `Lina Owner ${runId}`;
    const orgName = `Aegis Security ${runId}`;
    const ownerEmail = `owner-wizard-${runId}@example.test`;
    const ownerPassword = `OwnerPass!${runId}#2026`;
    const clientName = `Nimbus Cloud SAS ${runId}`;
    const internalWebsiteName = `${orgName} Customer Portal`;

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

    const totpSecret = (await page.getByTestId('totp-secret').textContent())?.trim() ?? '';
    expect(totpSecret.length).toBeGreaterThan(10);

    const setupTotpCode = await generateTotp({ secret: totpSecret });
    await page.getByLabel('6-digit verification code').fill(setupTotpCode);
    await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
    await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();

    await expect(page).toHaveURL(/\/$/);
    await assertZeroCspViolations(page, cspErrors);

    // 2. Register (a) a WEBSITE target under own organization and (b) an external client auditee + ORGANIZATION target
    await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
    await expect(page).toHaveURL(/\/auditees$/);

    await page.getByRole('link', { name: orgName }).click();
    await expect(page).toHaveURL(/\/auditees\/[^/]+$/);
    await page.getByRole('button', { name: 'Add target' }).click();
    await page.getByLabel('Target type').selectOption('WEBSITE');
    await page.getByLabel('Target name').fill(internalWebsiteName);
    await page.getByLabel('Environment').fill('production');
    await page.getByLabel('Website URLs').fill('https://portal.aegis.example');
    await page.getByLabel('Domains').fill('portal.aegis.example');
    await page.getByRole('button', { name: 'Create target' }).click();
    await expect(page.getByText(`Added target "${internalWebsiteName}".`)).toBeVisible();

    await page.getByRole('link', { name: 'Back to auditees & targets' }).click();
    await expect(page).toHaveURL(/\/auditees$/);
    await page.getByLabel('Auditee name').fill(clientName);
    await page.getByRole('button', { name: 'Create auditee' }).click();
    await expect(page.getByText(`Created auditee "${clientName}".`)).toBeVisible();

    await page.getByRole('link', { name: clientName }).click();
    await expect(page).toHaveURL(/\/auditees\/[^/]+$/);
    await page.getByRole('button', { name: 'Add target' }).click();
    await page.getByLabel('Target type').selectOption('ORGANIZATION');
    await page.getByLabel('Target name').fill('Nimbus Cloud ISMS');
    await page.getByLabel('Environment').fill('corporate');
    await page.getByRole('button', { name: 'Create target' }).click();
    await expect(page.getByText('Added target "Nimbus Cloud ISMS".')).toBeVisible();

    // =========================================================================
    // 3. Flow (a): Internal vulnerability audit of a website
    // =========================================================================
    await page.getByRole('link', { name: 'New audit', exact: true }).click();
    await expect(page).toHaveURL(/\/audits\/new$/);

    // Step 1: INTERNAL party + VULNERABILITY_CONFIGURATION objective
    await page.getByTestId('party-card-INTERNAL').click();
    await expect(page.getByTestId('party-card-INTERNAL')).toHaveAttribute('aria-pressed', 'true');
    await expect(
      page.getByTestId('objective-card-VULNERABILITY_CONFIGURATION').getByRole('checkbox'),
    ).toBeChecked();
    await expect(page.getByTestId('objective-card-VULNERABILITY_CONFIGURATION')).toContainText(
      '★ Primary',
    );
    await page.getByRole('button', { name: 'Next: Auditee & targets →' }).click();

    // Step 2: Own organization preselected + WEBSITE target selected
    await expect(page.getByTestId('preselected-self-auditee')).toContainText(
      `${orgName} (Own organization — preselected)`,
    );
    const step2Targets = page.getByTestId('wizard-targets-list');
    await expect(step2Targets).toContainText(internalWebsiteName);
    await expect(step2Targets.getByRole('checkbox')).toBeChecked();
    await page.getByRole('button', { name: 'Next: Profile details →' }).click();

    // Step 3: Leave required `purpose` and `independenceNote` empty first to verify Create is blocked with field errors
    await expect(page.getByTestId('profile-field-block-purpose')).toBeVisible();
    await expect(page.getByTestId('profile-field-block-independenceNote')).toBeVisible();
    await page.getByRole('button', { name: 'Next: Templates →' }).click();

    // Step 4: Verify `web-app-security-audit` is preselected from profile.suggestedTemplates
    const webTemplateCard = page.getByTestId('wizard-template-web-app-security-audit');
    await expect(webTemplateCard.getByRole('checkbox')).toBeChecked();
    await expect(webTemplateCard).toContainText('Suggested');
    await page.getByRole('button', { name: 'Next: Scope & authorization →' }).click();

    // Step 5: Verify target URLs auto-populate scope and defer authorization (stays DRAFT)
    await expect(page.getByLabel('In-scope items (one per line) *')).toHaveValue(
      /https:\/\/portal\.aegis\.example/,
    );
    await page.getByLabel('Record engagement authorization now').uncheck();
    await expect(page.getByTestId('deferred-authorization-warning')).toBeVisible();
    await page.getByRole('button', { name: 'Next: Review summary →' }).click();

    // Step 6: Verify area item counts and verify missing required details block Create with field errors
    const webTemplateContent = await fetchSystemTemplateContentByKey(
      page,
      'web-app-security-audit',
    );
    const expectedInternalItems = generateAuditItems([webTemplateContent], ['WEBSITE']);
    expect(expectedInternalItems.length).toBeGreaterThan(40);

    await expect(page.getByTestId('wizard-total-item-count')).toContainText(
      `${expectedInternalItems.length} applicable items`,
    );
    await expect(page.getByTestId('summary-template-web-app-security-audit')).toContainText(
      `${expectedInternalItems.length} applicable items`,
    );

    await page.getByRole('button', { name: 'Create audit' }).click();
    await expect(page).toHaveURL(/\/audits\/new$/);

    const internalErrorsBanner = page.getByTestId('wizard-field-errors');
    await expect(internalErrorsBanner).toBeVisible();
    await expect(internalErrorsBanner).toContainText('purpose');
    await expect(internalErrorsBanner).toContainText('independenceNote');

    // Navigate back to Step 3, verify per-field inline errors, fill required details, then create
    await page.getByRole('button', { name: '3. Profile details' }).click();
    await expect(page.getByTestId('field-error-purpose')).toBeVisible();
    await expect(page.getByTestId('field-error-independenceNote')).toBeVisible();

    await page
      .getByTestId('profile-field-block-purpose')
      .getByRole('combobox')
      .selectOption('ROUTINE_CONTROL_CHECK');
    await page
      .getByTestId('profile-field-block-independenceNote')
      .getByRole('textbox')
      .fill('Internal security engineers are independent from customer portal operations.');

    await expect(page.getByTestId('field-error-purpose')).toHaveCount(0);
    await expect(page.getByTestId('field-error-independenceNote')).toHaveCount(0);

    await page.getByRole('button', { name: '6. Review & create' }).click();
    await page.getByRole('button', { name: 'Create audit' }).click();

    await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);
    const internalAuditUrlMatch = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url());
    expect(internalAuditUrlMatch).not.toBeNull();
    const internalAuditId = internalAuditUrlMatch![1]!;

    await expect(page.getByTestId('audit-status-badge')).toHaveText('DRAFT');
    await expect(page.getByTestId('missing-authorization-banner')).toBeVisible();
    await expect(page.getByTestId('audit-item-count')).toHaveText(
      `${expectedInternalItems.length} checklist items`,
    );

    const persistedInternalItems = await fetchPersistedAuditItems(page, internalAuditId);
    expect(
      persistedInternalItems.map((item) => ({
        templateKey: item.templateKey,
        areaKey: item.areaKey,
        itemKey: item.itemKey,
        title: item.title,
        guidance: item.guidance,
        isCustom: item.isCustom,
        result: item.result,
        sortOrder: item.sortOrder,
      })),
    ).toEqual(expectedInternalItems);
    expect(persistedInternalItems.some((item) => item.itemKey === 'SC-07')).toBe(false);
    expect(persistedInternalItems.some((item) => item.itemKey === 'EH-06')).toBe(false);

    // =========================================================================
    // 4. Flow (b): External ISO 27001 compliance audit
    // =========================================================================
    await page.getByRole('link', { name: 'New audit', exact: true }).click();
    await expect(page).toHaveURL(/\/audits\/new$/);

    // Step 1: Select EXTERNAL party, accept non-blocking Compliance recommendation, and make Compliance primary
    await page.getByTestId('party-card-EXTERNAL').click();
    await expect(page.getByTestId('party-card-EXTERNAL')).toHaveAttribute('aria-pressed', 'true');
    const recommendationsBox = page.getByTestId('wizard-recommendations');
    await expect(recommendationsBox).toBeVisible();
    await recommendationsBox.getByRole('button', { name: '+ Add Compliance' }).click();

    // Uncheck Vulnerability & Configuration so Compliance is the primary (and sole) objective
    await page
      .getByTestId('objective-card-VULNERABILITY_CONFIGURATION')
      .getByRole('checkbox')
      .uncheck();
    await expect(page.getByTestId('objective-card-COMPLIANCE')).toContainText('★ Primary');
    await page.getByRole('button', { name: 'Next: Auditee & targets →' }).click();

    // Step 2: Select external client auditee + ORGANIZATION target
    await expect(page.getByTestId('preselected-self-auditee')).toHaveCount(0);
    await page.getByLabel('Supplier / client auditee').selectOption({ label: clientName });
    await expect(page.getByTestId('wizard-targets-list')).toContainText('Nimbus Cloud ISMS');
    await expect(page.getByTestId('wizard-targets-list').getByRole('checkbox')).toBeChecked();
    await page.getByRole('button', { name: 'Next: Profile details →' }).click();

    // Step 3: Fill EXTERNAL details while leaving `frameworks` unchecked first to verify missing compliance framework blocks Create
    await expect(page.getByTestId('profile-field-block-auditee')).toContainText(
      `${clientName} (selected in Step 2)`,
    );
    await page
      .getByTestId('profile-field-block-assessorFirm')
      .getByRole('textbox')
      .fill('Kestrel Certification Partners LLP');
    await page
      .getByTestId('profile-field-block-accreditation')
      .getByRole('combobox')
      .selectOption('ISO_CERTIFICATION_BODY');
    await page
      .getByTestId('profile-field-block-engagementType')
      .getByRole('combobox')
      .selectOption('ISO27001_STAGE2');
    await page
      .getByTestId('profile-field-block-independenceDeclaration')
      .getByRole('textbox')
      .fill(
        'Independent ISO/IEC 17021-1 certification body with no consulting relationship with Nimbus Cloud SAS.',
      );
    await page.getByLabel('Period under review start date').fill('2026-01-01');
    await page.getByLabel('Period under review end date').fill('2026-11-30');
    await page.getByRole('button', { name: 'Next: Templates →' }).click();

    // Step 4: Verify Compliance suggested templates are preselected and customize selection to `security-program-compliance`
    await expect(
      page.getByTestId('wizard-template-security-program-compliance').getByRole('checkbox'),
    ).toBeChecked();
    await expect(
      page.getByTestId('wizard-template-vendor-security-assessment').getByRole('checkbox'),
    ).toBeChecked();
    await page
      .getByTestId('wizard-template-vendor-security-assessment')
      .getByRole('checkbox')
      .uncheck();
    await page.getByRole('button', { name: 'Next: Scope & authorization →' }).click();

    // Step 5: Record engagement authorization now
    await expect(page.getByLabel('Record engagement authorization now')).toBeChecked();
    await page.getByLabel('Authorizer name *').fill('Claire Moreau');
    await page.getByLabel('Authorizer role *').fill('VP Information Security');
    await page.getByLabel('Authorization date *').fill('2026-12-01');
    await page.getByRole('button', { name: 'Next: Review summary →' }).click();

    // Step 6: Missing `frameworks` blocks Create with field errors
    await page.getByRole('button', { name: 'Create audit' }).click();
    await expect(page).toHaveURL(/\/audits\/new$/);
    await expect(page.getByTestId('wizard-field-errors')).toContainText('frameworks');

    // Return to Step 3, check ISO27001-2022, verify summary title & counts, and Create
    await page.getByRole('button', { name: '3. Profile details' }).click();
    await expect(page.getByTestId('field-error-frameworks')).toBeVisible();
    await page
      .getByTestId('profile-field-block-frameworks')
      .getByLabel(/ISO27001-2022/)
      .check();
    await expect(page.getByTestId('field-error-frameworks')).toHaveCount(0);

    const complianceTemplateContent = await fetchSystemTemplateContentByKey(
      page,
      'security-program-compliance',
    );
    const expectedExternalItems = generateAuditItems([complianceTemplateContent], ['ORGANIZATION']);
    expect(expectedExternalItems.length).toBeGreaterThan(20);

    await page.getByRole('button', { name: '6. Review & create' }).click();
    await expect(page.getByTestId('wizard-step-6')).toContainText(
      `Compliance Audit Report: ISO27001-2022 for ${clientName}`,
    );
    await expect(page.getByTestId('wizard-total-item-count')).toContainText(
      `${expectedExternalItems.length} applicable items`,
    );
    await expect(page.getByTestId('summary-template-vendor-security-assessment')).toHaveCount(0);

    await page.getByRole('button', { name: 'Create audit' }).click();
    await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);
    const externalAuditUrlMatch = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url());
    expect(externalAuditUrlMatch).not.toBeNull();
    const externalAuditId = externalAuditUrlMatch![1]!;

    await expect(
      page.getByRole('heading', {
        level: 1,
        name: `Compliance Audit Report: ISO27001-2022 for ${clientName}`,
      }),
    ).toBeVisible();
    await expect(page.getByTestId('audit-status-badge')).toHaveText('DRAFT');
    await expect(page.getByTestId('missing-authorization-banner')).toHaveCount(0);
    await expect(page.getByTestId('audit-detail-header')).toContainText('ISO27001-2022');
    await expect(page.getByTestId('audit-item-count')).toHaveText(
      `${expectedExternalItems.length} checklist items`,
    );

    const persistedExternalItems = await fetchPersistedAuditItems(page, externalAuditId);
    expect(
      persistedExternalItems.map((item) => ({
        templateKey: item.templateKey,
        areaKey: item.areaKey,
        itemKey: item.itemKey,
        title: item.title,
        guidance: item.guidance,
        isCustom: item.isCustom,
        result: item.result,
        sortOrder: item.sortOrder,
      })),
    ).toEqual(expectedExternalItems);

    await assertZeroCspViolations(page, cspErrors);
  });
});
