import { randomUUID } from 'node:crypto';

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

test.describe('Template library, cloning, versioned editor, and YAML import/export (FR-20, FR-21, FR-23 / PLAN 3.2)', () => {
  test('owner views system templates, clones and edits areas/items into v2, sees Zod path errors on invalid YAML import, and exports valid YAML', async ({
    page,
  }) => {
    const cspErrors: string[] = [];
    await attachCspViolationMonitor(page, cspErrors);

    const ipOctet = (Math.floor(Math.random() * 200) + 20).toString();
    await page.context().setExtraHTTPHeaders({
      'x-forwarded-for': `198.51.100.${ipOctet}`,
    });

    const runId = randomUUID().slice(0, 8).toLowerCase();
    const upperId = runId.toUpperCase().replace(/[^A-Z0-9]/g, '');
    const ownerName = `Karim Owner ${runId}`;
    const orgName = `Sentinel Audits ${runId}`;
    const ownerEmail = `owner-templates-${runId}@example.test`;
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

    const totpSecret = (await page.getByTestId('totp-secret').textContent())?.trim() ?? '';
    expect(totpSecret.length).toBeGreaterThan(10);

    const setupTotpCode = await generateTotp({ secret: totpSecret });
    await page.getByLabel('6-digit verification code').fill(setupTotpCode);
    await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
    await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();

    await expect(page).toHaveURL(/\/$/);
    await assertZeroCspViolations(page, cspErrors);

    // 2. Navigate to Template library and verify seeded system templates are listed
    await page.getByRole('link', { name: 'Templates', exact: true }).click();
    await expect(page).toHaveURL(/\/templates$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Template library' })).toBeVisible();

    const templatesList = page.getByTestId('templates-list');
    await expect(templatesList).toContainText('web-app-security-audit');
    await expect(templatesList).toContainText('event-driven-review');
    await expect(templatesList).toContainText('social-engineering');

    // 3. Open Event-Driven Security Review in item viewer and clone to organization
    const eventCard = page.getByTestId('template-card-event-driven-review');
    await eventCard.getByRole('link', { name: 'View items' }).click();
    await expect(page).toHaveURL(/\/templates\/[^/]+$/);
    await expect(page.getByTestId('template-item-viewer')).toContainText('EVI-01');
    await expect(page.getByTestId('template-item-viewer')).toContainText(
      'Timeline of the incident established',
    );

    await page.getByRole('button', { name: 'Clone to organization' }).click();
    const clonedName = `Sentinel Incident Playbook ${runId}`;
    const clonedKey = `sentinel-incident-${runId}`;
    await page.getByLabel('Cloned template name').fill(clonedName);
    await page.getByLabel('Cloned template key (kebab-case)').fill(clonedKey);
    await page.getByRole('button', { name: 'Create organization clone' }).click();

    await expect(page).toHaveURL(/\/templates\/[^/]+$/);
    await expect(page.getByRole('heading', { level: 1, name: clonedName })).toBeVisible();
    await expect(page.getByTestId('active-version-badge')).toContainText('v1 · Unlocked');

    // 4. Open form editor, reorder Area 1 down and reorder an item, edit item title, and save as v2
    await page.getByRole('button', { name: 'Edit checklist' }).click();
    await expect(page.getByTestId('template-editor-form')).toBeVisible();

    await page.getByLabel('Item title').first().fill('Verified forensics incident timeline');
    await page.getByRole('button', { name: 'Move area 1 down' }).click();
    await page.getByRole('button', { name: 'Save as new version (v2)' }).click();

    await expect(page.getByText(`Saved new version v2 of "${clonedName}".`)).toBeVisible();
    await expect(page.getByTestId('active-version-badge')).toContainText('v2 · Unlocked');
    await expect(page.getByTestId('template-versions-list')).toContainText('v2');
    await expect(page.getByTestId('template-versions-list')).toContainText('v1');

    // Verify Area 1 is now EVC (reordered from Area 2) and edited item title persisted
    const firstAreaSection = page.locator('[data-testid^="viewer-area-"]').first();
    await expect(firstAreaSection).toContainText('Area 1');
    await expect(firstAreaSection).toContainText('EVC');
    await expect(page.getByTestId('template-item-viewer')).toContainText(
      'Verified forensics incident timeline',
    );

    // 5. Return to library and test YAML import error display with Zod path + line number, then valid import & export preview
    await page.getByRole('link', { name: 'Back to template library' }).click();
    await expect(page).toHaveURL(/\/templates$/);

    await page.getByRole('button', { name: 'Import YAML' }).click();
    const invalidYaml = [
      `key: imported-api-${runId}`,
      `name: Imported API Checklist ${runId}`,
      'version: 1',
      'objectives: [VULNERABILITY_CONFIGURATION]',
      'recommendedParties: [INTERNAL]',
      'areas:',
      '  - key: APISEC',
      '    number: 1',
      '    title: API Security',
      '    objective: Validate API authentication and rate limiting.',
      '    items:',
      `      - key: E2E${upperId}-01`,
      '        title: Enforce token expiration',
      '        why: Limits replay window.',
      '        howToTest:',
      '          - Replay expired bearer token.',
      '        passCriteria: Server rejects expired token with 401.',
      '        tools: [curl]',
      '        references: [ASVS V3]',
      '        controls: [ISO27001-2022/A.8.5]',
      '        defaultSeverity: EXTREME',
      '        appliesTo: [WEB_API]',
      '        remediationHint: Enforce short-lived access tokens.',
    ].join('\n');

    await page.getByLabel('Template YAML').fill(invalidYaml);
    await page.getByRole('button', { name: 'Validate & import template' }).click();

    const importErrors = page.getByTestId('yaml-import-errors');
    await expect(importErrors).toBeVisible();
    await expect(importErrors).toContainText('areas.0.items.0.defaultSeverity');
    await expect(importErrors).toContainText('Line 21');

    // Fix severity -> import succeeds -> inspect exported YAML preview
    const validYaml = invalidYaml.replace('defaultSeverity: EXTREME', 'defaultSeverity: HIGH');
    await page.getByLabel('Template YAML').fill(validYaml);
    await page.getByRole('button', { name: 'Validate & import template' }).click();

    await expect(
      page.getByText(`Imported template "Imported API Checklist ${runId}"`),
    ).toBeVisible();

    const importedCard = page.getByTestId(`template-card-imported-api-${runId}`);
    await expect(importedCard).toBeVisible();
    await importedCard.getByRole('link', { name: 'View items' }).click();

    await page.getByRole('button', { name: 'Preview YAML' }).click();
    const yamlPreview = page.getByTestId('exported-yaml-preview');
    await expect(yamlPreview).toBeVisible();
    await expect(yamlPreview).toHaveValue(new RegExp(`key: imported-api-${runId}`));
    await expect(yamlPreview).toHaveValue(new RegExp(`E2E${upperId}-01`));
    await assertZeroCspViolations(page, cspErrors);
  });
});
