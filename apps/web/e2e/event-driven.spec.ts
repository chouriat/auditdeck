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

test.describe('Event-driven audit: dashboard shortcut, overdue trigger warning badge, root cause gate & timeline (FR-101 / PLAN 5.11)', () => {
  test('launches from Dashboard Start event-driven audit shortcut, displays overdue deadline warning badge, blocks incident publish without root cause (422), records timeline with evidence, and unblocks publish (Axe WCAG 2.2 AA + strict CSP)', async ({
    page,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();

    try {
      const cspErrors: string[] = [];
      await attachCspViolationMonitor(page, cspErrors);

      const ipBase = Math.floor(Math.random() * 150) + 70;
      await page.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });
      const csrfHeaders = {
        origin: process.env['PLAYWRIGHT_BASE_URL'] ?? 'http://127.0.0.1:3000',
      };

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Nora Owner ${runId}`;
      const orgName = `Aegis Incident ${runId}`;
      const ownerEmail = `owner-t511-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;

      // 1. Owner signs up and completes TOTP MFA setup
      await page.goto('/sign-up');
      await page.getByLabel('Full name').fill(ownerName);
      await page.getByLabel('Organization name').fill(orgName);
      await page.getByLabel('Work email').fill(ownerEmail);
      await page.getByLabel('Password').fill(ownerPassword);
      await page.getByRole('button', { name: 'Create account' }).click();

      await expect(page).toHaveURL(/\/mfa\/setup$/);
      await page.getByLabel('Confirm account password').fill(ownerPassword);
      await page.getByRole('button', { name: 'Generate authenticator key' }).click();
      const ownerSecret = (await page.getByTestId('totp-secret').textContent())?.trim() ?? '';
      await page
        .getByLabel('6-digit verification code')
        .fill(await generateTotp({ secret: ownerSecret }));
      await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(page).toHaveURL(/\/$/);

      // 2. Verify Dashboard "Start event-driven audit" shortcut pre-selects EVENT_DRIVEN in New Audit Wizard
      const shortcutBtn = page.getByTestId('dashboard-start-event-driven-btn');
      await expect(shortcutBtn).toBeVisible();
      await shortcutBtn.click();
      await expect(page).toHaveURL(/\/audits\/new\?objective=EVENT_DRIVEN$/);
      await assertZeroAxeViolations(page);

      // Verify Step 3 already shows EVENT_DRIVEN trigger fields because EVENT_DRIVEN was pre-selected!
      await page.getByRole('button', { name: '3. Profile details' }).click();
      await expect(page.getByTestId('profile-field-block-trigger')).toBeVisible();

      // 3. Create target & overdue SECURITY_INCIDENT audit via API and open workspace UI
      const auditeesRes = await page.request.get('/api/v1/auditees');
      const selfAuditeeId = (
        (await auditeesRes.json()) as { auditees: Array<{ id: string; isSelf: boolean }> }
      ).auditees.find((a) => a.isSelf)!.id;

      const targetRes = await page.request.post('/api/v1/targets', {
        headers: csrfHeaders,
        data: {
          auditeeId: selfAuditeeId,
          name: `${orgName} Auth API`,
          type: 'WEB_API',
          identifiers: {
            apiBaseUrls: ['https://api.aegis.example/v1'],
            domains: ['api.aegis.example'],
          },
          environment: 'production',
        },
      });
      expect(targetRes.status()).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      const templatesRes = await page.request.get('/api/v1/templates');
      const templates = (
        (await templatesRes.json()) as { templates: Array<{ id: string; key: string }> }
      ).templates;
      const eventTpl = templates.find((t) => t.key === 'event-driven-review') ?? templates[0]!;
      const tplDetailRes = await page.request.get(`/api/v1/templates/${eventTpl.id}`);
      const templateVersionId = ((await tplDetailRes.json()) as { activeVersion: { id: string } })
        .activeVersion.id;

      const createAuditRes = await page.request.post('/api/v1/audits', {
        headers: csrfHeaders,
        data: {
          title: `Security Incident Review ${runId}`,
          auditeeId: selfAuditeeId,
          targetIds: [targetId],
          party: 'INTERNAL',
          objectives: ['EVENT_DRIVEN'],
          partyDetails: {
            purpose: 'ROUTINE_CONTROL_CHECK',
            independenceNote: 'Independent incident response audit.',
          },
          objectiveDetails: {
            EVENT_DRIVEN: {
              trigger: 'SECURITY_INCIDENT',
              triggerDate: '2026-01-05',
              deadline: '2026-01-20',
              triggerReference: 'INC-2026-511',
            },
          },
          templateVersionIds: [templateVersionId],
          scope: {
            inScope: ['https://api.aegis.example/v1'],
            outOfScope: [],
          },
          authorization: {
            name: 'Nora CISO',
            role: 'CISO',
            date: '2026-01-06',
          },
        },
      });
      expect(createAuditRes.status()).toBe(201);
      const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

      await page.request.post(`/api/v1/audits/${auditId}/transition`, {
        headers: csrfHeaders,
        data: { status: 'IN_PROGRESS' },
      });
      const itemsRes = await page.request.get(`/api/v1/audits/${auditId}/items`);
      const items = ((await itemsRes.json()) as { items: Array<{ id: string }> }).items;
      for (const item of items) {
        await page.request.patch(`/api/v1/audits/${auditId}/items/${item.id}`, {
          headers: csrfHeaders,
          data: { result: 'PASS' },
        });
      }

      // 4. Open workspace and verify PLAN 5.11 Verify #2: overdue deadline shows a warning badge
      await page.goto(`/audits/${auditId}`);
      await expect(page.getByTestId('workspace-deadline-badge')).toContainText('Overdue');

      await page.getByTestId('workspace-tab-trigger-event').click();
      await expect(page.getByTestId('workspace-trigger-event-panel')).toBeVisible();
      await expect(page.getByTestId('trigger-deadline-status-badge')).toContainText('Overdue');
      await expect(page.getByTestId('trigger-overdue-warning')).toBeVisible();
      await assertZeroAxeViolations(page);

      // 5. PLAN 5.11 Verify #1: incident audit cannot publish without root cause (422)
      await expect(
        page.getByTestId('publish-blocker-root_cause_recorded_for_incidents'),
      ).toContainText('Root cause must be recorded');

      await page.getByTestId('audit-transition-btn-IN_REVIEW').click();
      await expect(page.getByTestId('audit-status-badge')).toHaveText('In review');

      const blockedPublishRes = await page.request.post(
        `/api/v1/audits/${auditId}/report/publish`,
        {
          headers: csrfHeaders,
        },
      );
      expect(blockedPublishRes.status()).toBe(422);

      // 6. Add timeline entry with uploaded evidence in the Timeline tab
      await page.getByTestId('workspace-tab-timeline').click();
      await expect(page.getByTestId('workspace-timeline-panel')).toBeVisible();

      await page.getByTestId('timeline-upload-evidence-input').setInputFiles({
        name: 'siem-incident-511.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from('2026-01-05T03:12:00Z SIEM alert triggered on token burst', 'utf8'),
      });
      await expect(page.getByTestId('timeline-notice')).toContainText('siem-incident-511.txt');

      await page.getByTestId('timeline-at-input').fill('2026-01-05T03:12');
      await page.getByTestId('timeline-source-input').fill('SIEM / CloudTrail');
      await page
        .getByTestId('timeline-description-input')
        .fill('Anomalous OAuth token exchange burst detected on Auth API');
      await page.getByTestId('timeline-submit-btn').click();

      await expect(page.getByTestId('timeline-entry-row-0')).toContainText(
        'Anomalous OAuth token exchange burst detected on Auth API',
      );
      await expect(page.getByTestId('timeline-entry-row-0')).toContainText('siem-incident-511.txt');
      await assertZeroAxeViolations(page);

      // 7. Record root cause & lessons learned -> publish blocker clears -> report preview contains sections
      await page.getByTestId('workspace-tab-trigger-event').click();
      await page
        .getByTestId('event-root-cause-input')
        .fill('Compromised long-lived CI deploy token lacked IP restriction.');
      await page
        .getByTestId('event-lessons-learned-input')
        .fill('Enforce short-lived OIDC federation across all CI jobs.');
      await page.getByTestId('event-save-root-cause-btn').click();

      await expect(page.getByTestId('trigger-event-notice')).toContainText(
        'Saved event root cause and lessons learned.',
      );
      await expect(page.getByTestId('workspace-publish-blockers-summary')).toContainText(
        'No publish blockers',
      );

      const previewRes = await page.request.get(`/api/v1/audits/${auditId}/report/preview`);
      expect(previewRes.status()).toBe(200);
      const previewMarkdown = ((await previewRes.json()) as { markdown: string }).markdown;
      expect(previewMarkdown).toContain('Event Trigger Summary');
      expect(previewMarkdown).toContain('**Overdue**');
      expect(previewMarkdown).not.toContain('OVERDUE');
      expect(previewMarkdown).toContain('Event & Incident Timeline');
      expect(previewMarkdown).toContain('Root Cause & Lessons Learned');
      expect(previewMarkdown).toContain('Compromised long-lived CI deploy token');

      // 8. Standalone report page & public share link show "Security Incident" heading, human dates, and zero "SECURITY_INCIDENT"
      await page.goto(`/audits/${auditId}/report`);
      await expect(page.getByRole('heading', { level: 1 })).toContainText('Security Incident');
      await expect(page.getByRole('heading', { level: 1 })).not.toContainText('SECURITY_INCIDENT');

      const publishRes = await page.request.post(`/api/v1/audits/${auditId}/report/publish`, {
        headers: csrfHeaders,
      });
      expect(publishRes.status()).toBe(200);
      const snapshotId = ((await publishRes.json()) as { snapshot: { id: string } }).snapshot.id;

      const shareRes = await page.request.post(`/api/v1/reports/${snapshotId}/share-links`, {
        headers: csrfHeaders,
        data: { expiresInDays: 7 },
      });
      expect(shareRes.status()).toBe(201);
      const shareUrl = ((await shareRes.json()) as { shareUrl: string }).shareUrl;

      await page.goto(new URL(shareUrl).pathname);
      await expect(page.getByRole('heading', { level: 1 })).toContainText('Security Incident');
      const sharedBodyText = await page.locator('body').innerText();
      expect(sharedBodyText).not.toContain('SECURITY_INCIDENT');
      expect(sharedBodyText).not.toMatch(/Published \d{4}-\d{2}-\d{2}/);
      expect(sharedBodyText).not.toMatch(/Link expires \d{4}-\d{2}-\d{2}/);
      await assertZeroAxeViolations(page);

      await assertZeroCspViolations(page, cspErrors);
    } finally {
      await Promise.all([s3Server.close(), smtpInbox.close()]);
    }
  });
});
