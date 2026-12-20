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

test.describe('Audit workspace three-pane layout, item results, autosave, and accessibility (FR-32, FR-33, FR-37 / PLAN 4.2)', () => {
  test('owner marks 3 items via buttons and keyboard shortcuts + notes, reloads with persisted results, recovers from offline network failure via retry queue, stacks on mobile, and passes Axe WCAG checks', async ({
    page,
  }) => {
    const cspErrors: string[] = [];
    await attachCspViolationMonitor(page, cspErrors);

    const ipOctet = (Math.floor(Math.random() * 200) + 20).toString();
    await page.context().setExtraHTTPHeaders({
      'x-forwarded-for': `203.0.113.${ipOctet}`,
    });

    const runId = randomUUID().slice(0, 8).toLowerCase();
    const ownerName = `Sami Owner ${runId}`;
    const orgName = `Vanguard Sec ${runId}`;
    const ownerEmail = `owner-workspace-${runId}@example.test`;
    const ownerPassword = `OwnerPass!${runId}#2026`;
    const websiteName = `${orgName} Web App`;

    // 1. Sign up Owner & complete mandatory TOTP MFA setup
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

    // 2. Create a WEBSITE target under own organization and create an audit
    await page.getByRole('link', { name: 'Auditees & targets', exact: true }).click();
    await page.getByRole('link', { name: orgName }).click();
    await page.getByRole('button', { name: 'Add target' }).click();
    await page.getByLabel('Target type').selectOption('WEBSITE');
    await page.getByLabel('Target name').fill(websiteName);
    await page.getByLabel('Environment').fill('production');
    await page.getByLabel('Website URLs').fill('https://app.vanguard.example');
    await page.getByRole('button', { name: 'Create target' }).click();
    await expect(page.getByText(`Added target "${websiteName}".`)).toBeVisible();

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
      .fill('Security audit team is independent from engineering.');

    await page.getByRole('button', { name: '5. Scope & authorization' }).click();
    await page.getByLabel('Record engagement authorization now').uncheck();
    await page.getByRole('button', { name: '6. Review & create' }).click();
    await page.getByRole('button', { name: 'Create audit' }).click();

    await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);

    // 3. Verify three-pane layout (Left, Center, Right) and initial 0% progress
    await expect(page.getByTestId('workspace-left-pane')).toBeVisible();
    await expect(page.getByTestId('workspace-center-pane')).toBeVisible();
    await expect(page.getByTestId('workspace-right-pane')).toBeVisible();
    await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');
    await expect(page.getByTestId('workspace-overall-progress')).toContainText('0/');

    // Capture the first 3 items in Area 1 (IG: Information Gathering)
    const itemButtons = page
      .getByTestId('workspace-area-items-list')
      .locator('button[data-testid^="workspace-item-row-"]');
    const countInArea1 = await itemButtons.count();
    expect(countInArea1).toBeGreaterThanOrEqual(3);

    const item1Key = (await itemButtons.nth(0).locator('code').first().textContent())!.trim();
    const item2Key = (await itemButtons.nth(1).locator('code').first().textContent())!.trim();
    const item3Key = (await itemButtons.nth(2).locator('code').first().textContent())!.trim();

    // Item 1 is selected by default -> mark PASS via button + type debounced Markdown notes
    await expect(page.getByTestId('detail-item-key')).toHaveText(item1Key);
    await page.getByTestId('item-result-btn-PASS').click();
    await expect(page.getByTestId(`workspace-item-chip-${item1Key}`)).toContainText('Pass');
    await expect(page.getByTestId('detail-tested-by')).toContainText(ownerName);

    const item1Note = 'Verified TLS certificate, DNS records, and public metadata.';
    await page.getByLabel('Auditor notes').fill(item1Note);
    // Blur notes textarea so single-key navigation shortcuts are active again
    await page.getByTestId('detail-item-key').click();

    // Navigate to Item 2 via `J` keyboard shortcut and mark `FAIL` via `F` keyboard shortcut
    await page.keyboard.press('j');
    await expect(page.getByTestId('detail-item-key')).toHaveText(item2Key);
    await page.keyboard.press('f');
    await expect(page.getByTestId(`workspace-item-chip-${item2Key}`)).toContainText('Fail');
    await expect(page.getByTestId('create-finding-prompt')).toBeVisible();

    // Navigate to Item 3 via `J` keyboard shortcut and mark `PARTIAL` via `R` keyboard shortcut
    await page.keyboard.press('j');
    await expect(page.getByTestId('detail-item-key')).toHaveText(item3Key);
    await page.keyboard.press('r');
    await expect(page.getByTestId(`workspace-item-chip-${item3Key}`)).toContainText('Partial');

    // Verify `K` navigates back to Item 2
    await page.keyboard.press('k');
    await expect(page.getByTestId('detail-item-key')).toHaveText(item2Key);

    // Wait for debounced autosave and PATCH queue to settle at `Saved`
    await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');
    await expect(page.getByTestId('workspace-area-progress-text')).toContainText(
      `3/${countInArea1}`,
    );
    await expect(page.getByTestId('workspace-overall-progress')).toContainText('3/');

    // 4. Reload the page and verify all 3 item results, notes, testedBy, and progress persisted (PLAN 4.2 Verify)
    await page.reload();
    await expect(page.getByTestId('workspace-left-pane')).toBeVisible();
    await expect(page.getByTestId(`workspace-item-chip-${item1Key}`)).toContainText('Pass');
    await expect(page.getByTestId(`workspace-item-chip-${item2Key}`)).toContainText('Fail');
    await expect(page.getByTestId(`workspace-item-chip-${item3Key}`)).toContainText('Partial');
    await expect(page.getByTestId('workspace-area-progress-text')).toContainText(
      `3/${countInArea1}`,
    );
    await expect(page.getByTestId('workspace-overall-progress')).toContainText('3/');

    await expect(page.getByTestId('detail-item-key')).toHaveText(item1Key);
    await expect(page.getByLabel('Auditor notes')).toHaveValue(item1Note);
    await expect(page.getByTestId('detail-tested-by')).toContainText(ownerName);

    // 5. Verify item filter (`Failed` shows only Item 2, `All` restores full area list)
    await page.getByTestId('workspace-filter-FAILED').click();
    await expect(page.getByTestId(`workspace-item-row-${item2Key}`)).toBeVisible();
    await expect(page.getByTestId(`workspace-item-row-${item1Key}`)).toHaveCount(0);
    await page.getByTestId('workspace-filter-ALL').click();
    await expect(page.getByTestId(`workspace-item-row-${item1Key}`)).toBeVisible();

    // 6. Run Axe WCAG accessibility check on the three-pane workspace page (PLAN 4.2 Verify)
    const axeResults = await new AxeBuilder({ page }).analyze();
    const seriousOrCriticalViolations = axeResults.violations.filter(
      (violation) => violation.impact === 'serious' || violation.impact === 'critical',
    );
    expect(seriousOrCriticalViolations).toEqual([]);
    expect(axeResults.violations).toEqual([]);

    // 7. Verify offline/network-failure retry queue indicator (`Offline (1 queued)` -> `Retry sync` -> `Saved`)
    let interceptNetworkFailure = true;
    await page.route('**/api/v1/audits/*/items/*', async (route) => {
      if (interceptNetworkFailure) {
        await route.abort('failed');
        return;
      }
      await route.continue();
    });

    await page.getByTestId(`workspace-item-row-${item3Key}`).click();
    await page.getByTestId('item-result-btn-NA').click();
    await expect(page.getByTestId(`workspace-item-chip-${item3Key}`)).toContainText('N/A');
    await expect(page.getByTestId('workspace-save-indicator')).toContainText('Offline (1 queued)');

    interceptNetworkFailure = false;
    await page.getByRole('button', { name: 'Retry sync' }).click();
    await expect(page.getByTestId('workspace-save-indicator')).toContainText('Saved');
    await page.unroute('**/api/v1/audits/*/items/*');

    // 8. Verify narrow-screen responsive stacked fallback (< 1024px mobile web fallback per PLAN 4.2)
    await page.setViewportSize({ width: 375, height: 812 });
    await expect(page.getByTestId('mobile-pane-switcher')).toBeVisible();
    await page
      .getByTestId('mobile-pane-switcher')
      .getByRole('button', { name: 'Checklist' })
      .click();
    await expect(page.getByTestId('workspace-left-pane')).toBeVisible();
    await expect(page.getByTestId('workspace-right-pane')).toBeHidden();

    await page
      .getByTestId('mobile-pane-switcher')
      .getByRole('button', { name: 'Check detail' })
      .click();
    await expect(page.getByTestId('workspace-right-pane')).toBeVisible();
    await expect(page.getByTestId('workspace-left-pane')).toBeHidden();

    await assertZeroCspViolations(page, cspErrors);
  });
});
