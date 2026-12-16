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

test.describe('Compliance control mapping, framework YAML import & coverage % (FR-97 / PLAN 5.5)', () => {
  test('imports framework YAML, recomputes ISO27001-2022/A.5.1 and SOC2/CC5.3 live when GOV-01 fails, enforces written justification on Lead override, and passes Axe WCAG 2.2 AA + CSP', async ({
    page,
  }) => {
    const cspErrors: string[] = [];
    await attachCspViolationMonitor(page, cspErrors);

    const ipOctet = Math.floor(Math.random() * 150) + 50;
    await page.context().setExtraHTTPHeaders({
      'x-forwarded-for': `198.51.100.${ipOctet}`,
    });

    const runId = randomUUID().slice(0, 8).toLowerCase();
    const ownerName = `Ada Lead ${runId}`;
    const orgName = `Acme Compliance ${runId}`;
    const ownerEmail = `owner-t55-${runId}@example.test`;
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

    // 2. Visit /templates -> inspect framework catalog & import a custom framework YAML
    await page.goto('/templates');
    await expect(page.getByTestId('framework-catalog-section')).toBeVisible();
    await expect(page.getByTestId('framework-card-ISO27001-2022')).toBeVisible();

    await page.getByTestId('framework-view-controls-btn-ISO27001-2022').click();
    await expect(page.getByTestId('framework-controls-list-ISO27001-2022')).toContainText(
      'ISO27001-2022/A.5.1',
    );

    const customFwKey = `CUSTOM-${runId.toUpperCase()}`;
    await page.getByTestId('toggle-framework-import-btn').click();
    await page
      .getByTestId('framework-yaml-textarea')
      .fill(
        `key: ${customFwKey}\nname: Custom Governance Baseline ${runId}\nkind: CUSTOM\ncontrols:\n  - id: CG-01\n    title: Executive security charter approved`,
      );
    await page.getByTestId('submit-framework-import-btn').click();
    await expect(page.getByTestId(`framework-card-${customFwKey}`)).toBeVisible();
    await assertZeroAxeViolations(page);

    // 3. Seed an INTERNAL + COMPLIANCE audit with ISO27001-2022 and SOC2 on an ORGANIZATION target
    const baseOrigin = new URL(page.url()).origin;
    const apiHeaders = { Origin: baseOrigin };

    const templatesRes = await page.request.get('/api/v1/templates');
    expect(templatesRes.ok()).toBe(true);
    const templatesBody = (await templatesRes.json()) as {
      templates: Array<{ id: string; key: string; isSystem: boolean }>;
    };
    const compTpl = templatesBody.templates.find(
      (t) => t.key === 'security-program-compliance' && t.isSystem,
    )!;
    const tplDetailRes = await page.request.get(`/api/v1/templates/${compTpl.id}`);
    expect(tplDetailRes.ok()).toBe(true);
    const compVersionId = (
      (await tplDetailRes.json()) as {
        template: { versions: Array<{ id: string }> };
      }
    ).template.versions[0]!.id;

    const auditeesRes = await page.request.get('/api/v1/auditees');
    expect(auditeesRes.ok()).toBe(true);
    const selfAuditeeId = (
      (await auditeesRes.json()) as {
        auditees: Array<{ id: string; isSelf: boolean }>;
      }
    ).auditees.find((a) => a.isSelf)!.id;

    const targetRes = await page.request.post('/api/v1/targets', {
      headers: apiHeaders,
      data: {
        auditeeId: selfAuditeeId,
        name: 'Corporate ISMS Scope',
        type: 'ORGANIZATION',
        environment: 'production',
        identifiers: { domains: ['acme-compliance.example'] },
      },
    });
    expect(targetRes.status()).toBe(201);
    const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

    const createAuditRes = await page.request.post('/api/v1/audits', {
      headers: apiHeaders,
      data: {
        auditeeId: selfAuditeeId,
        targetIds: [targetId],
        party: 'INTERNAL',
        objectives: ['COMPLIANCE'],
        partyDetails: {
          purpose: 'READINESS_FOR_EXTERNAL_AUDIT',
          independenceNote: 'Independent internal compliance team.',
        },
        objectiveDetails: {
          COMPLIANCE: {
            frameworks: ['ISO27001-2022', 'SOC2'],
          },
        },
        templateVersionIds: [compVersionId],
        scope: {
          inScope: ['Corporate ISMS Scope'],
          outOfScope: [],
        },
        authorization: {
          name: 'Claire CISO',
          role: 'Chief Information Security Officer',
          date: '2026-12-01',
        },
      },
    });
    expect(createAuditRes.status()).toBe(201);
    const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

    const startRes = await page.request.post(`/api/v1/audits/${auditId}/transition`, {
      headers: apiHeaders,
      data: { status: 'IN_PROGRESS' },
    });
    expect(startRes.status()).toBe(200);

    // 4. Open workspace -> verify Controls tab is present and initial status is Not assessed (0%)
    await page.goto(`/audits/${auditId}`);
    await expect(page.getByTestId('workspace-module-tab-control_mapping')).toBeVisible();
    await expect(page.getByTestId('workspace-tab-controls')).toContainText('Controls (0%)');

    await page.getByTestId('workspace-tab-controls').click();
    await expect(page.getByTestId('workspace-module-panel-control_mapping')).toBeVisible();
    await expect(page.getByTestId('control-derived-status-ISO27001-2022/A.5.1')).toContainText(
      'Not assessed',
    );
    await assertZeroAxeViolations(page);

    // 5. Jump to GOV-01 from mapped item chip, mark GOV-01 as FAIL, and verify live recomputation!
    await page.getByTestId('control-mapped-item-ISO27001-2022/A.5.1-GOV-01').click();
    await expect(page.getByTestId('detail-item-key')).toHaveText('GOV-01');
    await page.getByTestId('item-result-btn-FAIL').click();

    // Open Controls tab -> ISO27001-2022/A.5.1 and SOC2/CC5.3 are both Not met with updated coverage %
    await page.getByTestId('workspace-tab-controls').click();
    await expect(page.getByTestId('control-derived-status-ISO27001-2022/A.5.1')).toContainText(
      'Not met',
    );
    await expect(page.getByTestId('control-effective-status-ISO27001-2022/A.5.1')).toContainText(
      'Not met',
    );
    await expect(page.getByTestId('controls-active-framework-coverage')).not.toHaveText('0%');

    await page.getByTestId('controls-framework-tab-SOC2').click();
    await expect(page.getByTestId('control-derived-status-SOC2/CC5.3')).toContainText('Not met');
    await expect(page.getByTestId('control-effective-status-SOC2/CC5.3')).toContainText('Not met');

    // 6. Switch back to ISO 27001 -> attempt override without justification (422 alert) -> save justified override
    await page.getByTestId('controls-framework-tab-ISO27001-2022').click();
    await page.getByTestId('control-override-btn-ISO27001-2022/A.5.1').click();
    await page
      .getByTestId('control-override-status-select-ISO27001-2022/A.5.1')
      .selectOption('PARTIALLY_MET');

    const emptyOverrideResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes(`/api/v1/audits/${auditId}/controls/`) &&
        res.request().method() === 'PATCH',
    );
    await page.getByTestId('control-save-override-btn-ISO27001-2022/A.5.1').click();
    const emptyOverrideRes = await emptyOverrideResponsePromise;
    expect(emptyOverrideRes.status()).toBe(422);
    await expect(page.getByTestId('control-override-error-ISO27001-2022/A.5.1')).toContainText(
      'justification is required',
    );

    await page
      .getByTestId('control-override-justification-input-ISO27001-2022/A.5.1')
      .fill('Approved ISMS policy v4.2 on intranet; 4 of 5 sampled employees located it.');
    await page.getByTestId('control-save-override-btn-ISO27001-2022/A.5.1').click();

    await expect(page.getByTestId('control-effective-status-ISO27001-2022/A.5.1')).toContainText(
      'Partially met',
    );
    await expect(page.getByTestId('control-derived-status-ISO27001-2022/A.5.1')).toContainText(
      'Not met',
    );
    await expect(page.getByTestId('control-override-badge-ISO27001-2022/A.5.1')).toBeVisible();
    await expect(
      page.getByTestId('control-override-justification-ISO27001-2022/A.5.1'),
    ).toContainText('Approved ISMS policy v4.2 on intranet');

    await assertZeroAxeViolations(page);
    await assertZeroCspViolations(page, cspErrors);
  });
});
