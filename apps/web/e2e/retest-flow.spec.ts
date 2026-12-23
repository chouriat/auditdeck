import { randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import path from 'node:path';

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

const VALID_PNG_BUFFER = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
]);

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

test.describe('Penetration test re-test flow (FR-113 / PENTEST-SPEC 10.4)', () => {
  test('publishes a pen test with one High finding, starts the re-test, signs fresh RoE, marks the finding fixed, publishes the re-test, and shows the original finding verified with a link (Axe WCAG 2.2 AA + strict CSP)', async ({
    page,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 140) + 55;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const leadName = `Nadia Lead ${runId}`;
      const orgName = `Redshield Assurance ${runId}`;
      const leadEmail = `lead-t104-${runId}@example.test`;
      const leadPassword = `LeadPass!${runId}#2026`;
      const screenshotsDir = process.env['CAPTURE_RETEST_SCREENSHOTS_DIR'];
      if (screenshotsDir) {
        mkdirSync(screenshotsDir, { recursive: true });
      }

      // 1. Owner signs up and completes TOTP MFA enrollment
      await page.goto('/sign-up');
      await page.getByLabel('Full name').fill(leadName);
      await page.getByLabel('Organization name').fill(orgName);
      await page.getByLabel('Work email').fill(leadEmail);
      await page.getByLabel('Password').fill(leadPassword);
      await page.getByRole('button', { name: 'Create account' }).click();

      await expect(page).toHaveURL(/\/mfa\/setup$/);
      await page.getByLabel('Confirm account password').fill(leadPassword);
      await page.getByRole('button', { name: 'Generate authenticator key' }).click();
      const totpKey = ((await page.getByTestId('totp-secret').textContent()) ?? '').trim();
      await page
        .getByLabel('6-digit verification code')
        .fill(await generateTotp({ secret: totpKey }));
      await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(page).toHaveURL(/\/$/);

      // 2. Seed a WEB_API target and a PENETRATION_SOCIAL_ENGINEERING source audit with one High finding F-001
      const baseOrigin = new URL(page.url()).origin;
      const apiHeaders = { Origin: baseOrigin };

      const auditeesRes = await page.request.get('/api/v1/auditees');
      const auditeesBody = (await auditeesRes.json()) as {
        auditees: Array<{ id: string; isSelf: boolean }>;
      };
      const selfAuditeeId = auditeesBody.auditees.find((a) => a.isSelf)!.id;

      const targetRes = await page.request.post('/api/v1/targets', {
        headers: apiHeaders,
        data: {
          auditeeId: selfAuditeeId,
          name: 'Billing API',
          type: 'WEB_API',
          environment: 'production',
          identifiers: {
            apiBaseUrls: ['https://api.billing.example.test'],
          },
        },
      });
      expect(targetRes.status()).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      const templatesRes = await page.request.get('/api/v1/templates');
      const templatesBody = (await templatesRes.json()) as {
        templates: Array<{ id: string; key: string }>;
      };
      const webTplId = templatesBody.templates.find((t) => t.key === 'web-app-security-audit')!.id;
      const tplDetailRes = await page.request.get(`/api/v1/templates/${webTplId}`);
      const tplDetail = (await tplDetailRes.json()) as {
        activeVersion: { id: string };
      };

      const sourceAuditTitle = `Billing API Pen Test ${runId}`;
      const createSourceAuditRes = await page.request.post('/api/v1/audits', {
        headers: apiHeaders,
        data: {
          title: sourceAuditTitle,
          auditeeId: selfAuditeeId,
          targetIds: [targetId],
          party: 'INTERNAL',
          objectives: ['PENETRATION_SOCIAL_ENGINEERING'],
          partyDetails: {
            purpose: 'ROUTINE_CONTROL_CHECK',
            independenceNote: 'Independent offensive security team.',
          },
          objectiveDetails: {
            PENETRATION_SOCIAL_ENGINEERING: {
              testApproach: 'GREY_BOX',
            },
          },
          templateVersionIds: [tplDetail.activeVersion.id],
          scope: {
            inScope: ['https://api.billing.example.test'],
            outOfScope: [],
            windowStart: '2026-12-10',
            windowEnd: '2026-12-28',
          },
          authorization: {
            name: 'Claire Moreau',
            role: 'VP Engineering',
            date: '2026-12-09',
          },
          toolsUsed: ['Burp Suite Professional'],
        },
      });
      expect(createSourceAuditRes.status()).toBe(201);
      const sourceAuditId = ((await createSourceAuditRes.json()) as { audit: { id: string } }).audit
        .id;

      // Sign source audit RoE in the UI, start the audit, create & verify High finding F-001, and publish
      await page.goto(`/audits/${sourceAuditId}`);
      await page.getByTestId('workspace-tab-rules-of-engagement').click();
      await page.getByTestId('roe-document-upload-input').setInputFiles({
        name: 'source-signed-roe.png',
        mimeType: 'image/png',
        buffer: VALID_PNG_BUFFER,
      });
      await expect(page.getByTestId('roe-notice-banner')).toContainText('source-signed-roe.png');
      await page
        .getByTestId('roe-allowed-techniques-input')
        .fill('Authenticated API authorization testing');
      await page.getByTestId('roe-forbidden-techniques-input').fill('Volumetric DoS');
      await page.getByTestId('roe-emergency-stop-input').fill('SOC Lead (soc@example.test)');
      await page
        .getByTestId('roe-data-handling-input')
        .fill('Purge all captured HTTP transcripts within 7 days.');
      await page.getByTestId('roe-signed-by-input').fill('Claire Moreau, VP Engineering');
      await page.getByTestId('roe-signed-date-input').fill('2026-12-09');
      await page.getByTestId('roe-save-btn').click();
      await expect(page.getByTestId('roe-status-badge')).toContainText('Signed & verified');

      await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In progress');

      const createFindingRes = await page.request.post(`/api/v1/audits/${sourceAuditId}/findings`, {
        headers: apiHeaders,
        data: {
          title: 'Cross-tenant invoice download via unvalidated orderId',
          description: 'GET /v2/invoices/:orderId returns PDF invoices across tenant boundaries.',
          affectedAsset:
            'https://api.billing.example.test/v2/organizations/org_9f8e7d6c5b4a3210/invoices/ord_tenant_a_01/download-pdf',
          areaKey: 'AC',
          likelihood: 4,
          impact: 4,
          cvssVector:
            'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:A/CR:H/IR:M/AR:L',
          cweId: 'CWE-639',
          stepsToReproduce:
            '1. Authenticate as Tenant B.\n2. Request GET /v2/invoices/ord_tenant_a_01.\n3. Observe HTTP 200 with Tenant A invoice payload.',
          remediation:
            'Enforce WHERE organization_id = current_actor.org_id on every invoice lookup query.',
        },
      });
      expect(createFindingRes.status()).toBe(201);
      const sourceFindingId = ((await createFindingRes.json()) as { finding: { id: string } })
        .finding.id;

      const verifyFindingRes = await page.request.post(
        `/api/v1/findings/${sourceFindingId}/verify`,
        {
          headers: apiHeaders,
          data: { note: 'Confirmed reproducible on staging and production.' },
        },
      );
      expect(verifyFindingRes.status()).toBe(200);

      await page.reload();
      await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

      await page.getByTestId('workspace-tab-report').click();
      await expect(page.getByTestId('report-publish-ready')).toBeVisible();
      await page.getByTestId('publish-report-btn').click();
      await expect(page.getByTestId('report-publish-success')).toBeVisible();

      // 3. Start the RETEST follow-up audit from Next steps
      await page.getByTestId('workspace-tab-next-steps').click();
      await expect(page.getByTestId('follow-up-row-RETEST')).toBeVisible();
      await page.getByTestId('start-follow-up-btn-RETEST').click();
      await expect(page).toHaveURL(/\/audits\/new\?followUpId=/);

      // Re-test wizard starts on Step 6 summary; fill fresh testing window dates on Step 5 if needed and create audit
      await page.getByRole('button', { name: '5. Scope & authorization' }).click();
      await page.getByLabel('Testing window start (optional)').fill('2026-12-20');
      await page.getByLabel('Testing window end (optional)').fill('2026-12-30');
      await page.getByLabel('Authorizer name *').fill('Claire Moreau');
      await page.getByLabel('Authorizer role *').fill('VP Engineering');
      await page.getByLabel('Authorization date *').fill('2026-12-20');
      await page.getByRole('button', { name: '6. Review & create' }).click();
      await page.getByRole('button', { name: 'Create audit' }).click();

      await expect(page).toHaveURL(/\/audits\/(?!new$)([a-z0-9-]+)$/i);
      const retestAuditId = /\/audits\/(?!new$)([a-z0-9-]+)$/i.exec(page.url())![1]!;
      expect(retestAuditId).not.toBe(sourceAuditId);

      // 4. Verify the "Re-test" tab opens FIRST automatically, shows "0 of 1 re-tested", card details, and DRAFT notice
      await expect(page.getByTestId('workspace-tab-retest')).toHaveAttribute(
        'aria-current',
        'true',
      );
      await expect(page.getByTestId('workspace-top-view-retest')).toBeVisible();
      await expect(page.getByTestId('retest-progress-summary')).toHaveText('0 of 1 re-tested');
      await expect(page.getByTestId('retest-draft-notice')).toBeVisible();
      await expect(page.getByTestId('retest-card-F-001')).toContainText(
        'Cross-tenant invoice download via unvalidated orderId',
      );
      await expect(page.getByTestId('retest-original-risk-F-001')).toContainText('High · 16 (4×4)');
      await expect(page.getByTestId('retest-original-cvss-F-001')).toContainText('CVSS');
      await expect(page.getByTestId('retest-remediation-F-001')).toContainText(
        'Enforce WHERE organization_id = current_actor.org_id',
      );
      await assertZeroAxeViolations(page);

      // Verify 390 px phone viewport does not scroll sideways even with a full CVSS 4.0 vector and long URL
      const polishDir = process.env['CAPTURE_POLISH_SCREENSHOTS_DIR'];
      if (polishDir) {
        mkdirSync(polishDir, { recursive: true });
      }
      const previousViewport = page.viewportSize() ?? { width: 1280, height: 720 };
      await page.setViewportSize({ width: 390, height: 844 });
      const mobileScrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
      expect(mobileScrollWidth).toBeLessThanOrEqual(390);
      if (polishDir) {
        await page.screenshot({
          path: path.join(polishDir, 'retest-mobile-390px.png'),
          fullPage: true,
        });
      }
      await page.setViewportSize(previousViewport);

      if (screenshotsDir) {
        await page.screenshot({
          path: path.join(screenshotsDir, 'retest-tab-initial-draft.png'),
          fullPage: true,
        });
      }

      // 5. Sign fresh Rules of Engagement for the re-test audit (prior signature was dropped in prefill!) and start audit
      await page.getByTestId('workspace-tab-rules-of-engagement').click();
      await expect(page.getByTestId('roe-status-badge')).toContainText('Unsigned — blocks start');
      await page.getByTestId('roe-document-upload-input').setInputFiles({
        name: 'retest-signed-roe.png',
        mimeType: 'image/png',
        buffer: VALID_PNG_BUFFER,
      });
      await expect(page.getByTestId('roe-notice-banner')).toContainText('retest-signed-roe.png');
      await page.getByTestId('roe-signed-by-input').fill('Claire Moreau, VP Engineering');
      await page.getByTestId('roe-signed-date-input').fill('2026-12-20');
      await page.getByTestId('roe-save-btn').click();
      await expect(page.getByTestId('roe-status-badge')).toContainText('Signed & verified');

      await page.getByTestId('audit-transition-btn-IN_PROGRESS').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In progress');

      // 6. Return to Re-test tab, verify edits during a delayed evidence upload (both in-place and across a tab switch),
      //    verify unsaved draft preservation + "Unsaved changes" badge, and save Fixed
      await page.getByTestId('workspace-tab-retest').click();
      await expect(page.getByTestId('retest-draft-notice')).toHaveCount(0);
      await expect(page.getByTestId('retest-unsaved-badge-F-001')).toHaveCount(0);

      // 6a. Delayed presign upload WITHOUT tab switch: edit notes and outcome while upload is in flight
      let markPresign1Intercepted!: () => void;
      const presign1Intercepted = new Promise<void>((resolve) => {
        markPresign1Intercepted = resolve;
      });
      let releasePresign1!: () => void;
      const presign1Gate = new Promise<void>((resolve) => {
        releasePresign1 = resolve;
      });
      await page.route(
        '**/api/v1/evidence/presign',
        async (route) => {
          markPresign1Intercepted();
          await presign1Gate;
          await route.continue();
        },
        { times: 1 },
      );

      await page.getByTestId('retest-upload-input-F-001').setInputFiles({
        name: 'retest-during-upload-1.png',
        mimeType: 'image/png',
        buffer: VALID_PNG_BUFFER,
      });
      await presign1Intercepted;

      // Outcome and notes remain editable while the upload is in flight
      await expect(page.getByTestId('retest-outcome-btn-F-001-NOT_FIXED')).toBeEnabled();
      await expect(page.getByTestId('retest-notes-input-F-001')).toBeEnabled();
      const inFlightNotFixedNotes =
        'Typed during delayed upload: initial check still showed cross-tenant access before hotfix reload.';
      await page.getByTestId('retest-outcome-btn-F-001-NOT_FIXED').click();
      await page.getByTestId('retest-notes-input-F-001').fill(inFlightNotFixedNotes);

      releasePresign1();

      const firstUploadCheckbox = page
        .getByTestId('retest-card-F-001')
        .getByRole('checkbox', { name: /retest-during-upload-1\.png/ });
      await expect(firstUploadCheckbox).toBeChecked();
      await expect(page.getByTestId('retest-outcome-btn-F-001-NOT_FIXED')).toHaveAttribute(
        'aria-pressed',
        'true',
      );
      await expect(page.getByTestId('retest-notes-input-F-001')).toHaveValue(inFlightNotFixedNotes);
      await expect(page.getByTestId('retest-save-btn-F-001')).toBeEnabled();

      // 6b. Delayed presign upload WITH tab switch during the upload: edit notes and outcome, switch tabs before upload finishes
      let markPresign2Intercepted!: () => void;
      const presign2Intercepted = new Promise<void>((resolve) => {
        markPresign2Intercepted = resolve;
      });
      let releasePresign2!: () => void;
      const presign2Gate = new Promise<void>((resolve) => {
        releasePresign2 = resolve;
      });
      await page.route(
        '**/api/v1/evidence/presign',
        async (route) => {
          markPresign2Intercepted();
          await presign2Gate;
          await route.continue();
        },
        { times: 1 },
      );

      const secondConfirmPromise = page.waitForResponse(
        (res) => res.url().includes('/api/v1/evidence/confirm') && res.ok(),
      );
      await page.getByTestId('retest-upload-input-F-001').setInputFiles({
        name: 'invoice-idor-fix-proof.png',
        mimeType: 'image/png',
        buffer: VALID_PNG_BUFFER,
      });
      await presign2Intercepted;

      const verificationNotes =
        'Replayed cross-tenant GET /v2/invoices/ord_tenant_a_01 as Tenant B; server now enforces organization scoping and returns HTTP 404.';
      await page.getByTestId('retest-outcome-btn-F-001-FIXED').click();
      await page.getByTestId('retest-notes-input-F-001').fill(verificationNotes);
      await expect(page.getByTestId('retest-unsaved-badge-F-001')).toHaveText('Unsaved changes');

      // Move to Checklist tab while the second upload is still in flight, then let the upload finish while unmounted
      await page.getByTestId('workspace-tab-checklist').click();
      await expect(page.getByTestId('workspace-top-view-retest')).toHaveCount(0);
      releasePresign2();
      await secondConfirmPromise;

      await page.getByTestId('workspace-tab-findings').click();
      await page.getByTestId('workspace-tab-retest').click();
      await expect(page.getByTestId('retest-outcome-btn-F-001-FIXED')).toHaveAttribute(
        'aria-pressed',
        'true',
      );
      await expect(page.getByTestId('retest-notes-input-F-001')).toHaveValue(verificationNotes);
      await expect(page.getByTestId('retest-unsaved-badge-F-001')).toHaveText('Unsaved changes');
      await expect(
        page
          .getByTestId('retest-card-F-001')
          .getByRole('checkbox', { name: /retest-during-upload-1\.png/ }),
      ).toBeChecked();
      const secondUploadCheckbox = page
        .getByTestId('retest-card-F-001')
        .getByRole('checkbox', { name: /invoice-idor-fix-proof\.png/ });
      await expect(secondUploadCheckbox).toBeChecked();
      await expect(page.getByTestId('retest-save-btn-F-001')).toBeEnabled();

      // Uncheck the earlier preliminary screenshot so only the final fix proof stays linked
      await page
        .getByTestId('retest-card-F-001')
        .getByRole('checkbox', { name: /retest-during-upload-1\.png/ })
        .uncheck();
      await expect(secondUploadCheckbox).toBeChecked();
      await assertZeroAxeViolations(page);
      if (polishDir) {
        await page.getByTestId('retest-card-F-001').screenshot({
          path: path.join(polishDir, 'retest-unsaved-changes-card.png'),
        });
      }

      await page.getByTestId('retest-save-btn-F-001').click();

      await expect(page.getByTestId('retest-saved-F-001')).toContainText(
        'Saved fixed result for F-001.',
      );
      await expect(page.getByTestId('retest-unsaved-badge-F-001')).toHaveCount(0);
      await expect(page.getByTestId('retest-outcome-badge-F-001')).toHaveText('Fixed');
      await expect(page.getByTestId('retest-progress-summary')).toHaveText('1 of 1 re-tested');
      await assertZeroAxeViolations(page);

      // Verify Activity feed uses sentence-case labels (no raw FIXED enum)
      await page.getByTestId('workspace-tab-activity').click();
      await expect(page.getByTestId('workspace-activity-list')).toContainText(
        'recorded re-test outcome Fixed for F-001',
      );
      await expect(page.getByTestId('workspace-activity-list')).not.toContainText('outcome FIXED');
      await page.getByTestId('workspace-tab-retest').click();

      if (screenshotsDir) {
        await page.screenshot({
          path: path.join(screenshotsDir, 'retest-tab-marked-fixed.png'),
          fullPage: true,
        });
      }

      // 7. Move re-test audit to IN_REVIEW and publish
      await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

      await page.getByTestId('workspace-tab-report').click();
      await expect(page.getByTestId('report-publish-ready')).toBeVisible();
      await page.getByTestId('publish-report-btn').click();
      await expect(page.getByTestId('report-publish-success')).toBeVisible();

      // 8. Open original source audit -> Findings tab -> see F-001 status is now Verified + Latest re-test result link to retestAuditId!
      await page.goto(`/audits/${sourceAuditId}`);
      await page.getByTestId('workspace-tab-findings').click();
      await expect(page.getByTestId('finding-row-F-001')).toContainText('Verified');
      await expect(page.getByTestId('finding-status-select')).toHaveValue('VERIFIED');
      await expect(page.getByTestId('finding-row-retest-F-001')).toHaveText('Re-test: Fixed');
      await expect(page.getByTestId('finding-latest-retest-banner')).toBeVisible();
      await expect(page.getByTestId('finding-latest-retest-outcome')).toHaveText('Fixed');
      const retestLink = page.getByTestId('finding-latest-retest-link');
      await expect(retestLink).toHaveAttribute('href', `/audits/${retestAuditId}`);
      await assertZeroAxeViolations(page);

      if (screenshotsDir) {
        await page.screenshot({
          path: path.join(screenshotsDir, 'original-finding-verified-with-retest-link.png'),
          fullPage: true,
        });
      }

      // Source audit activity feed also uses sentence-case labels ("from Open to Verified via re-test (Fixed)")
      await page.getByTestId('workspace-tab-activity').click();
      await expect(page.getByTestId('workspace-activity-list')).toContainText(
        'updated finding F-001 from Open to Verified via re-test (Fixed)',
      );
      await expect(page.getByTestId('workspace-activity-list')).not.toContainText(
        'from OPEN to VERIFIED',
      );
      await page.getByTestId('workspace-tab-findings').click();

      // Clicking the re-test link navigates cleanly to the published re-test audit
      await retestLink.click();
      await expect(page).toHaveURL(new RegExp(`/audits/${retestAuditId}$`));
      await expect(page.getByTestId('retest-outcome-badge-F-001')).toHaveText('Fixed');

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await Promise.all([s3Server.close(), smtpInbox.close()]);
    }
  });
});
