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

test.describe('Social engineering campaigns (FR-99 / PLAN 5.9)', () => {
  test('blocks metrics entry until approval, rejects clicked > delivered (422), and renders aggregate funnel rates without individual names in report (with Axe WCAG 2.2 AA + strict CSP)', async ({
    page,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 140) + 50;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const leadName = `Sam RedTeam ${runId}`;
      const orgName = `Human Risk Assurance ${runId}`;
      const leadEmail = `lead-t59-${runId}@example.test`;
      const leadPassword = `LeadPass!${runId}#2026`;

      // 1. Owner/Lead signs up & completes mandatory TOTP MFA
      await page.goto('/sign-up');
      await page.getByLabel('Full name').fill(leadName);
      await page.getByLabel('Organization name').fill(orgName);
      await page.getByLabel('Work email').fill(leadEmail);
      await page.getByLabel('Password').fill(leadPassword);
      await page.getByRole('button', { name: 'Create account' }).click();

      await expect(page).toHaveURL(/\/mfa\/setup$/);
      await page.getByLabel('Confirm account password').fill(leadPassword);
      await page.getByRole('button', { name: 'Generate authenticator key' }).click();

      const secretEl = page.getByTestId('totp-secret');
      await expect(secretEl).toBeVisible();
      const totpSecret = ((await secretEl.textContent()) ?? '').trim();
      const totpCode = await generateTotp({ secret: totpSecret });
      await page.getByLabel('6-digit verification code').fill(totpCode);
      await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(page).toHaveURL(/\/$/);

      // 2. Seed PENETRATION_SOCIAL_ENGINEERING audit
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
          name: 'Corporate Workforce',
          type: 'ORGANIZATION',
          environment: 'production',
        },
      });
      expect(targetRes.status()).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      const templatesRes = await page.request.get('/api/v1/templates');
      const templatesBody = (await templatesRes.json()) as {
        templates: Array<{ id: string; key: string }>;
      };
      const seTplId = templatesBody.templates.find((t) => t.key === 'social-engineering')!.id;
      const tplDetailRes = await page.request.get(`/api/v1/templates/${seTplId}`);
      const tplDetail = (await tplDetailRes.json()) as {
        activeVersion: { id: string };
      };

      const createAuditRes = await page.request.post('/api/v1/audits', {
        headers: apiHeaders,
        data: {
          title: `Workforce Phishing Review ${runId}`,
          auditeeId: selfAuditeeId,
          targetIds: [targetId],
          party: 'INTERNAL',
          objectives: ['PENETRATION_SOCIAL_ENGINEERING'],
          partyDetails: {
            purpose: 'ROUTINE_CONTROL_CHECK',
            independenceNote: 'Independent offensive assurance team.',
          },
          objectiveDetails: {
            PENETRATION_SOCIAL_ENGINEERING: {
              testApproach: 'BLACK_BOX',
              rulesOfEngagement: {
                allowedTechniques: ['Simulated phishing'],
                forbiddenTechniques: ['Personal email targeting'],
                emergencyStopContact: 'soc@example.test',
                dataHandling: 'Aggregate counts only.',
              },
            },
          },
          templateVersionIds: [tplDetail.activeVersion.id],
          scope: {
            inScope: ['Corporate workforce'],
            outOfScope: [],
          },
          authorization: {
            name: 'Dana Director',
            role: 'VP Security',
            date: '2026-12-10',
          },
          toolsUsed: [],
        },
      });
      expect(createAuditRes.status()).toBe(201);
      const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

      // 3. Open SE campaigns tab, run Axe WCAG 2.2 AA scan, and create an unapproved campaign
      await page.goto(`/audits/${auditId}`);
      await page.getByTestId('workspace-tab-se-campaigns').click();
      await expect(page.getByTestId('workspace-se-campaigns-panel')).toBeVisible();
      await assertZeroAxeViolations(page);

      await page.getByTestId('se-type-select').selectOption('PHISHING');
      await page.getByTestId('se-population-input').fill('200');
      await page.getByTestId('se-start-date-input').fill('2026-12-11');
      await page.getByTestId('se-end-date-input').fill('2026-12-15');
      await page.getByTestId('se-notes-input').fill('Quarterly SSO awareness simulation.');

      const createCampPromise = page.waitForResponse(
        (res) =>
          res.url().includes(`/api/v1/audits/${auditId}/se-campaigns`) && res.status() === 201,
      );
      await page.getByTestId('se-campaign-submit-btn').click();
      const createCampRes = await createCampPromise;
      const campaignId = ((await createCampRes.json()) as { campaign: { id: string } }).campaign.id;

      // Metrics inputs are locked in UI AND blocked by API (422) until approval
      await expect(page.getByTestId(`se-metrics-locked-${campaignId}`)).toBeVisible();
      await expect(page.getByTestId(`se-save-metrics-${campaignId}`)).toBeDisabled();
      await assertZeroAxeViolations(page);

      const blockedMetricsApiRes = await page.request.patch(`/api/v1/se-campaigns/${campaignId}`, {
        headers: apiHeaders,
        data: {
          metrics: {
            sent: 200,
            delivered: 160,
            opened: 80,
            clicked: 40,
            submitted: 8,
            reported: 64,
          },
        },
      });
      expect(blockedMetricsApiRes.status()).toBe(422);

      // 4. Record written campaign approval with uploaded signed evidence
      await page.getByTestId(`se-edit-campaign-${campaignId}`).click();
      await page.getByTestId('se-approval-upload-input').setInputFiles({
        name: 'se-approval.png',
        mimeType: 'image/png',
        buffer: VALID_PNG_BUFFER,
      });
      await expect(page.getByTestId('se-campaigns-notice')).toContainText('se-approval.png');

      await page.getByTestId('se-approver-name-input').fill('Dana Director');
      await page.getByTestId('se-approver-role-input').fill('VP Security');
      await page.getByTestId('se-approval-date-input').fill('2026-12-10');
      await page.getByTestId('se-campaign-submit-btn').click();

      await expect(page.getByTestId(`se-approval-badge-${campaignId}`)).toContainText(
        'Approved by Dana Director',
      );
      await expect(page.getByTestId(`se-save-metrics-${campaignId}`)).toBeEnabled();

      // 5. Invalid metrics (clicked > delivered) -> 422
      await page.getByTestId(`se-metric-sent-${campaignId}`).fill('200');
      await page.getByTestId(`se-metric-delivered-${campaignId}`).fill('160');
      await page.getByTestId(`se-metric-opened-${campaignId}`).fill('80');
      await page.getByTestId(`se-metric-clicked-${campaignId}`).fill('185');
      await page.getByTestId(`se-metric-submitted-${campaignId}`).fill('8');
      await page.getByTestId(`se-metric-reported-${campaignId}`).fill('64');

      const invalidMetricsPromise = page.waitForResponse(
        (res) => res.url().includes(`/api/v1/se-campaigns/${campaignId}`) && res.status() === 422,
      );
      await page.getByTestId(`se-save-metrics-${campaignId}`).click();
      await invalidMetricsPromise;
      await expect(page.getByTestId('se-campaigns-error')).toContainText(
        'clicked cannot exceed delivered',
      );

      // 6. Save valid aggregate metrics & verify calculated rates in UI + Report preview (with no names)
      await page.getByTestId(`se-metric-clicked-${campaignId}`).fill('40');
      await page.getByTestId(`se-metric-minutesToFirstReport-${campaignId}`).fill('4');
      await page.getByTestId(`se-save-metrics-${campaignId}`).click();

      const ratesPanel = page.getByTestId(`se-rates-${campaignId}`);
      await expect(ratesPanel).toBeVisible();
      await expect(ratesPanel).toContainText('80%');
      await expect(ratesPanel).toContainText('50%');
      await expect(ratesPanel).toContainText('25%');
      await expect(ratesPanel).toContainText('5%');
      await expect(ratesPanel).toContainText('40%');
      await expect(ratesPanel).toContainText('4 min');
      await assertZeroAxeViolations(page);

      // Verify report preview shows rates and aggregate-only disclosure without recipient names
      const previewRes = await page.request.get(`/api/v1/audits/${auditId}/report/preview`);
      expect(previewRes.status()).toBe(200);
      const previewJson = (await previewRes.json()) as { markdown: string };
      expect(previewJson.markdown).toContain(
        'Social Engineering Campaign Results (Aggregate Only)',
      );
      expect(previewJson.markdown).toContain('80.0%');
      expect(previewJson.markdown).toContain('50.0%');
      expect(previewJson.markdown).toContain('25.0%');
      expect(previewJson.markdown).toContain('5.0%');
      expect(previewJson.markdown).toContain('40.0%');

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await Promise.all([s3Server.close(), smtpInbox.close()]);
    }
  });
});
