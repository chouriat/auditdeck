import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { generate as generateTotp } from 'otplib';

import { startS3TestServer, type RunningS3TestServer } from './helpers/s3-test-server';
import {
  createSignedPenTest,
  startScanningServer,
  type ScanningServer,
} from './helpers/scanning-server';

const nucleiFixture = readFileSync(
  path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../../packages/core/tests/fixtures/scanners/nuclei.jsonl',
  ),
  'utf8',
);

async function assertZeroAxeViolations(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(results.violations).toEqual([]);
}

async function signUpOwner(page: Page): Promise<string> {
  const runId = randomUUID().slice(0, 8);
  const password = `OwnerPass!${runId}#2026`;
  await page.goto('/sign-up');
  await page.getByLabel('Full name').fill('Ines Owner');
  await page.getByLabel('Organization name').fill(`Halden Security ${runId}`);
  await page.getByLabel('Work email').fill(`owner-scan-${runId}@example.test`);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Create account' }).click();
  await expect(page).toHaveURL(/\/mfa\/setup$/);
  await page.getByLabel('Confirm account password').fill(password);
  await page.getByRole('button', { name: 'Generate authenticator key' }).click();
  const secret = (await page.getByTestId('totp-secret').textContent())?.trim() ?? '';
  await page.getByLabel('6-digit verification code').fill(await generateTotp({ secret }));
  await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
  await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();
  await expect(page).toHaveURL(/\/$/);
  const me = (await (await page.request.get('/api/v1/me')).json()) as {
    organization: { id: string };
  };
  return me.organization.id;
}

test.describe('Built-in scans (SCANNING-SPEC 11.4), with a fake scan server', () => {
  // One scan runs at a time in the whole database, and a second web server has to start.
  test.describe.configure({ mode: 'default', timeout: 90_000 });

  let s3: RunningS3TestServer;
  let server: ScanningServer;
  let auditUrl: string;
  let host: string;

  test.beforeEach(async ({ page }) => {
    s3 = await startS3TestServer();
    await page.context().setExtraHTTPHeaders({
      'x-forwarded-for': `198.51.100.${Math.floor(Math.random() * 170) + 50}`,
    });
    const orgId = await signUpOwner(page);
    server = await startScanningServer(orgId);
    host = `portal-${randomUUID().slice(0, 8)}.halden.example`;
    const auditId = await createSignedPenTest(page, server.url, {
      host,
      kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_ACTIVE', 'SIGNED_IN'],
    });
    auditUrl = `${server.url}/audits/${auditId}`;
  });

  test.afterEach(async () => {
    await server?.close();
    await s3?.close();
  });

  async function startScan(page: Page): Promise<void> {
    await page.goto(`${auditUrl}/automation`);
    const panel = page.getByTestId('scans-panel');
    await panel.getByRole('button', { name: 'Review and start' }).click();
    const review = page.getByTestId('scan-review');
    await expect(review).toContainText('Not during the monthly billing run.');
    await expect(review).toContainText('The payment provider’s systems');
    await expect(review.getByRole('button', { name: 'Start scan' })).toBeDisabled();
    await assertZeroAxeViolations(page);
    await review.getByLabel('I have read these terms and they allow this scan').check();
    await review.getByRole('button', { name: 'Start scan' }).click();
    await expect(page.getByTestId('active-scan')).toContainText('Waiting to start');
  }

  test('starts, watches and stops a scan, also on a phone', async ({ page }) => {
    await startScan(page);
    const active = page.getByTestId('active-scan');
    const job = await server.claim();
    await server.heartbeat(job, { requestCount: 1234 });
    await expect(active).toContainText('About 1,234', { timeout: 10_000 });
    await expect(page.getByTestId('scan-announcement')).toContainText('running');

    await page.setViewportSize({ width: 390, height: 844 });
    await assertZeroAxeViolations(page);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBeLessThanOrEqual(0);
    await active.getByRole('button', { name: 'Stop scan' }).click();
    await expect(active).toContainText('The last request goes out within 15 seconds.');
    await expect(active.getByRole('button', { name: 'Stopping' })).toBeDisabled();

    expect(await server.heartbeat(job)).toEqual({ action: 'stop', reason: 'stopped_by_person' });
    await server.result(job, { reason: 'stopped_by_person' });
    await expect(page.getByTestId('latest-scan')).toContainText('A person stopped the scan.', {
      timeout: 10_000,
    });
    await expect(page.getByTestId('scan-announcement')).toContainText('A person stopped the scan.');
  });

  test('asks a second question before a scan that submits forms', async ({ page }) => {
    await page.goto(`${auditUrl}/automation`);
    const panel = page.getByTestId('scans-panel');
    await panel.getByLabel('Website active scan').check();
    await panel.getByRole('button', { name: 'Review and start' }).click();
    const review = page.getByTestId('scan-review');
    const startButton = review.getByRole('button', { name: 'Start scan' });
    await review.getByLabel('I have read these terms and they allow this scan').check();
    await expect(startButton).toBeDisabled();
    await review.getByLabel(/^The client knows this scan submits forms/).check();
    await assertZeroAxeViolations(page);
    await startButton.click();
    await expect(page.getByTestId('active-scan')).toContainText('Website active scan');
    const job = await server.claim();
    await server.result(job, { reason: 'scanner_error' });
    await expect(page.getByTestId('latest-scan')).toContainText(
      'The scanner stopped with an error',
      {
        timeout: 10_000,
      },
    );
  });

  test('scans behind a login with one header, which nobody can read back', async ({ page }) => {
    await page.goto(`${auditUrl}/automation`);
    const panel = page.getByTestId('scans-panel');
    await expect(panel.getByTestId('signed-in-fields')).toHaveCount(0);
    await panel.getByLabel('Website active scan').check();
    await panel.getByLabel('Scan as a signed-in test account').check();
    await panel.getByLabel('Header value').fill('session=s3cr3t-c00kie-v4lue');
    await panel.getByLabel('Page to check').fill(`https://${host}/account`);
    await panel.getByLabel('Text on that page').fill('Sign out');
    await assertZeroAxeViolations(page);
    await page.setViewportSize({ width: 390, height: 844 });
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBeLessThanOrEqual(0);
    await panel.getByRole('button', { name: 'Review and start' }).click();

    const review = page.getByTestId('scan-review');
    await expect(review).toContainText(`checked on https://${host}/account`);
    await review.getByLabel('I have read these terms and they allow this scan').check();
    await review.getByLabel(/^The client knows this scan submits forms/).check();
    const startButton = review.getByRole('button', { name: 'Start scan' });
    await expect(startButton).toBeDisabled();
    await review.getByLabel('This is a test account, and losing its data is acceptable.').check();
    await assertZeroAxeViolations(page);
    await startButton.click();
    await expect(page.getByTestId('active-scan')).toContainText('Website active scan, signed in');

    const job = await server.claim();
    expect(JSON.stringify(job.signedIn)).toContain('wrappedKey');
    expect(JSON.stringify(job)).not.toContain('s3cr3t');
    await server.result(job, { reason: 'signed_out' });
    const latest = page.getByTestId('latest-scan');
    await expect(latest).toContainText('Check the page and the text, and sign in again.', {
      timeout: 10_000,
    });
    await expect(panel.getByLabel('Scan as a signed-in test account')).not.toBeChecked();
    expect(await page.content()).not.toContain('s3cr3t');
  });

  test('turns a finished scan into a finding that reaches the report only after a person checks it', async ({
    page,
  }) => {
    await startScan(page);
    const job = await server.claim();
    await server.result(job, {
      reason: 'finished',
      output: nucleiFixture,
      requestCount: 14_210,
      toolVersions: { nuclei: '3.11.1' },
    });
    const latest = page.getByTestId('latest-scan');
    await expect(latest).toContainText('The scan finished.', { timeout: 10_000 });
    await expect(latest).toContainText(/\d+ found, \d+ new, 0 already recorded\./);
    await assertZeroAxeViolations(page);

    const inReport = async (title: string) => {
      const res = await page.request.get(
        `${auditUrl.replace('/audits/', '/api/v1/audits/')}/report/preview`,
      );
      expect(res.ok()).toBe(true);
      return (await res.text()).includes(title);
    };

    await latest.getByRole('link', { name: 'Check the findings' }).click();
    await expect(page.getByTestId('findings-scanner-filter-banner')).toContainText('nuclei');
    const title = await page.getByTestId('finding-title-input').inputValue();
    expect(title.length).toBeGreaterThan(0);
    expect(await inReport(title)).toBe(false);

    await page
      .getByTestId('finding-verification-note-input')
      .fill('Opened the address by hand and saw the same answer.');
    await page.getByTestId('verify-finding-btn').click();
    await expect(page.getByTestId('finding-verification-status')).toContainText(/verified/i);
    await page
      .getByLabel(/^CVSS 4\.0 vector/)
      .fill('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N');
    await page.getByTestId('finding-internal-only-checkbox').uncheck();
    await page.getByTestId('finding-editor-form').getByRole('button', { name: /^Save/ }).click();
    await expect(page.getByTestId('finding-form-notice')).toBeVisible();
    await expect.poll(() => inReport(title)).toBe(true);
  });
});
