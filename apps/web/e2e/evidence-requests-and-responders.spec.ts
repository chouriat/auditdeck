import { createHash, randomUUID } from 'node:crypto';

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

test.describe('Evidence requests and auditee responders (FR-94, FR-97 / PLAN 5.6)', () => {
  test('invites audit-scoped responder by email, isolates responder to only their audit requests and shared findings (404 on another audit, internal evidence never visible), uploads & accepts evidence, and passes Axe WCAG 2.2 AA + CSP', async ({
    browser,
    page: ownerPage,
  }) => {
    const s3Server = await startS3TestServer();
    const smtpInbox = await startSmtpTestInbox();
    const responderContext = await browser.newContext();

    try {
      const ownerCspErrors: string[] = [];
      const responderCspErrors: string[] = [];
      await attachCspViolationMonitor(ownerPage, ownerCspErrors);

      const ipBase = Math.floor(Math.random() * 140) + 50;
      await ownerPage.context().setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase}`,
      });
      await responderContext.setExtraHTTPHeaders({
        'x-forwarded-for': `198.51.100.${ipBase + 1}`,
      });

      const runId = randomUUID().slice(0, 8).toLowerCase();
      const ownerName = `Ada Lead ${runId}`;
      const orgName = `Acme Assurance ${runId}`;
      const ownerEmail = `owner-t56-${runId}@example.test`;
      const ownerPassword = `OwnerPass!${runId}#2026`;

      const responderName = `Nora Responder ${runId}`;
      const responderEmail = `responder-t56-${runId}@supplier.example`;
      const responderPassword = `ResponderPass!${runId}#2026`;

      // 1. Owner signs up & completes mandatory TOTP MFA
      await ownerPage.goto('/sign-up');
      await ownerPage.getByLabel('Full name').fill(ownerName);
      await ownerPage.getByLabel('Organization name').fill(orgName);
      await ownerPage.getByLabel('Work email').fill(ownerEmail);
      await ownerPage.getByLabel('Password').fill(ownerPassword);
      await ownerPage.getByRole('button', { name: 'Create account' }).click();

      await expect(ownerPage).toHaveURL(/\/mfa\/setup$/);
      await ownerPage.getByLabel('Confirm account password').fill(ownerPassword);
      await ownerPage.getByRole('button', { name: 'Generate authenticator key' }).click();

      const secretEl = ownerPage.getByTestId('totp-secret');
      await expect(secretEl).toBeVisible();
      const totpSecret = ((await secretEl.textContent()) ?? '').trim();
      const totpCode = await generateTotp({ secret: totpSecret });
      await ownerPage.getByLabel('6-digit verification code').fill(totpCode);
      await ownerPage.getByRole('button', { name: 'Verify and enable MFA' }).click();
      await ownerPage.getByRole('button', { name: 'I have saved my recovery codes' }).click();
      await expect(ownerPage).toHaveURL(/\/$/);

      // 2. Seed Audit A (invited audit) and Audit B (uninvited audit in same org) + shared & internal findings/evidence
      const baseOrigin = new URL(ownerPage.url()).origin;
      const apiHeaders = { Origin: baseOrigin };

      const auditeesRes = await ownerPage.request.get('/api/v1/auditees');
      expect(auditeesRes.ok()).toBe(true);
      const selfAuditeeId = (
        (await auditeesRes.json()) as {
          auditees: Array<{ id: string; isSelf: boolean }>;
        }
      ).auditees.find((a) => a.isSelf)!.id;

      const templatesRes = await ownerPage.request.get('/api/v1/templates');
      const templatesBody = (await templatesRes.json()) as {
        templates: Array<{ id: string; key: string; isSystem: boolean }>;
      };
      const compTpl = templatesBody.templates.find(
        (t) => t.key === 'security-program-compliance' && t.isSystem,
      )!;
      const tplDetailRes = await ownerPage.request.get(`/api/v1/templates/${compTpl.id}`);
      const compVersionId = (
        (await tplDetailRes.json()) as {
          template: { versions: Array<{ id: string }> };
        }
      ).template.versions[0]!.id;

      const targetRes = await ownerPage.request.post('/api/v1/targets', {
        headers: apiHeaders,
        data: {
          auditeeId: selfAuditeeId,
          name: `Acme Organization ${runId}`,
          type: 'ORGANIZATION',
          environment: 'production',
          identifiers: {},
        },
      });
      expect(targetRes.status()).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      async function seedComplianceAudit(title: string): Promise<string> {
        const res = await ownerPage.request.post('/api/v1/audits', {
          headers: apiHeaders,
          data: {
            title,
            auditeeId: selfAuditeeId,
            targetIds: [targetId],
            party: 'INTERNAL',
            objectives: ['COMPLIANCE'],
            templateVersionIds: [compVersionId],
            partyDetails: {
              purpose: 'READINESS_FOR_EXTERNAL_AUDIT',
              independenceNote: 'Independent internal compliance team.',
            },
            objectiveDetails: {
              COMPLIANCE: {
                frameworks: ['ISO27001-2022'],
              },
            },
            scope: { inScope: ['Corporate ISMS'], outOfScope: [] },
            authorization: {
              name: 'CTO',
              role: 'Chief Technology Officer',
              date: '2026-12-01',
            },
          },
        });
        expect(res.status()).toBe(201);
        const id = ((await res.json()) as { audit: { id: string } }).audit.id;

        const startRes = await ownerPage.request.post(`/api/v1/audits/${id}/transition`, {
          headers: apiHeaders,
          data: { status: 'IN_PROGRESS' },
        });
        expect(startRes.status()).toBe(200);
        return id;
      }

      const auditATitle = `ISO 27001 Audit A ${runId}`;
      const auditBTitle = `Confidential Audit B ${runId}`;
      const auditAId = await seedComplianceAudit(auditATitle);
      const auditBId = await seedComplianceAudit(auditBTitle);

      // Create 1 shared public finding and 1 internal-only finding on Audit A
      const sharedFindingRes = await ownerPage.request.post(`/api/v1/audits/${auditAId}/findings`, {
        headers: apiHeaders,
        data: {
          title: 'Shared Finding: Annual ISMS review sign-off overdue',
          description: 'Documented annual review was not signed within 12 months.',
          areaKey: 'GOV',
          likelihood: 3,
          impact: 3,
          remediation: 'Record executive sign-off on the annual ISMS review.',
          sharedWithAuditee: true,
          internalOnly: false,
        },
      });
      expect(sharedFindingRes.status()).toBe(201);
      const sharedFindingId = ((await sharedFindingRes.json()) as { finding: { id: string } })
        .finding.id;

      const internalFindingRes = await ownerPage.request.post(
        `/api/v1/audits/${auditAId}/findings`,
        {
          headers: apiHeaders,
          data: {
            title: 'SECRET INTERNAL FINDING DO NOT LEAK',
            description: 'Internal-only auditor scratch finding.',
            areaKey: 'GOV',
            likelihood: 4,
            impact: 4,
            remediation: 'Internal note.',
            sharedWithAuditee: true,
            internalOnly: true,
          },
        },
      );
      expect(internalFindingRes.status()).toBe(201);

      // Upload 1 internalOnly PNG attached to the shared finding — must NEVER be visible to responder!
      const pngSha256 = createHash('sha256').update(VALID_PNG_BUFFER).digest('hex');
      const internalPresignRes = await ownerPage.request.post('/api/v1/evidence/presign', {
        headers: apiHeaders,
        data: {
          auditId: auditAId,
          findingId: sharedFindingId,
          fileName: 'secret-internal-evidence.png',
          contentType: 'image/png',
          size: VALID_PNG_BUFFER.byteLength,
          sha256: pngSha256,
          internalOnly: true,
        },
      });
      expect(internalPresignRes.status()).toBe(200);
      const internalPresigned = (await internalPresignRes.json()) as {
        uploadUrl: string;
        uploadHeaders: Record<string, string>;
        uploadToken: string;
      };
      const putInternalRes = await fetch(internalPresigned.uploadUrl, {
        method: 'PUT',
        headers: internalPresigned.uploadHeaders,
        body: VALID_PNG_BUFFER,
      });
      expect(putInternalRes.ok).toBe(true);
      const confirmInternalRes = await ownerPage.request.post('/api/v1/evidence/confirm', {
        headers: apiHeaders,
        data: {
          uploadToken: internalPresigned.uploadToken,
          internalOnly: true,
        },
      });
      expect(confirmInternalRes.status()).toBe(201);
      const internalEvidenceId = ((await confirmInternalRes.json()) as { evidence: { id: string } })
        .evidence.id;

      // 3. Owner opens Audit A workspace -> Evidence requests tab -> creates request & invites responder
      await ownerPage.goto(`/audits/${auditAId}`);
      await expect(ownerPage.getByTestId('workspace-tab-evidence-requests')).toBeVisible();
      await ownerPage.getByTestId('workspace-tab-evidence-requests').click();
      await expect(ownerPage.getByTestId('workspace-evidence-requests-panel')).toBeVisible();
      await assertZeroAxeViolations(ownerPage);

      await ownerPage.getByTestId('evidence-tab-responders-email-input').fill(responderEmail);
      await ownerPage.getByTestId('evidence-tab-responders-invite-btn').click();
      await expect(ownerPage.getByTestId('evidence-tab-responders-status')).toContainText(
        responderEmail,
      );

      await ownerPage.getByTestId('toggle-new-evidence-request-btn').click();
      await ownerPage
        .getByTestId('new-ev-req-title-input')
        .fill('ISO 27001 A.5.1 Signed Information Security Policy');
      await ownerPage
        .getByTestId('new-ev-req-description-input')
        .fill('Please upload the latest signed Information Security Policy artifact.');
      await ownerPage.getByLabel('ISO27001-2022/A.5.1', { exact: true }).check();
      await assertZeroAxeViolations(ownerPage);
      await ownerPage.getByTestId('submit-new-evidence-request-btn').click();

      await expect(ownerPage.getByTestId('workspace-evidence-requests-panel')).toContainText(
        'ISO 27001 A.5.1 Signed Information Security Policy',
      );

      // 4. Responder receives email invite, accepts invite, and lands on Responder Portal
      const acceptInvitePath = await smtpInbox.waitForInvitePath(responderEmail);
      const responderPage = await responderContext.newPage();
      await attachCspViolationMonitor(responderPage, responderCspErrors);

      await responderPage.goto(acceptInvitePath);
      await expect(responderPage.getByText(`Scoped to audit:`)).toBeVisible();
      await expect(responderPage.getByText(auditATitle)).toBeVisible();
      await responderPage.getByLabel('Full name').fill(responderName);
      await responderPage.getByLabel('Password').fill(responderPassword);
      await responderPage
        .getByRole('button', { name: 'Create account and accept invitation' })
        .click();

      await expect(responderPage).toHaveURL(/\/$/);
      await expect(responderPage.getByTestId('responder-portal-overview')).toBeVisible();
      await expect(responderPage.getByTestId(`responder-audit-card-${auditAId}`)).toBeVisible();
      await expect(responderPage.getByText(auditBTitle)).toHaveCount(0);
      await assertZeroAxeViolations(responderPage);

      // 5. Responder opens Audit A -> sees addressed request & shared finding, NEVER sees internal finding or internal evidence
      await responderPage.getByTestId(`open-responder-audit-link-${auditAId}`).click();
      await expect(responderPage).toHaveURL(new RegExp(`/responder/audits/${auditAId}$`));
      await expect(responderPage.getByTestId('responder-audit-detail')).toBeVisible();
      await expect(
        responderPage.getByText('ISO 27001 A.5.1 Signed Information Security Policy'),
      ).toBeVisible();
      await expect(
        responderPage.getByText('Shared Finding: Annual ISMS review sign-off overdue'),
      ).toBeVisible();
      await expect(responderPage.getByText('SECRET INTERNAL FINDING DO NOT LEAK')).toHaveCount(0);
      await expect(responderPage.getByText('secret-internal-evidence.png')).toHaveCount(0);
      await assertZeroAxeViolations(responderPage);

      // Direct API check from responder session: internal evidence download & Audit B return 404
      const internalDownloadAttempt = await responderPage.request.get(
        `/api/v1/evidence/${internalEvidenceId}/download`,
      );
      expect(internalDownloadAttempt.status()).toBe(404);

      const otherAuditApiAttempt = await responderPage.request.get(
        `/api/v1/responder/audits/${auditBId}`,
      );
      expect(otherAuditApiAttempt.status()).toBe(404);

      const otherAuditPageRes = await responderPage.goto(`/responder/audits/${auditBId}`);
      expect(otherAuditPageRes?.status()).toBe(404);

      // Return to Audit A, upload PNG evidence, and click "Submit response"
      await responderPage.goto(`/responder/audits/${auditAId}`);
      const fileInput = responderPage.locator('input[type="file"]').first();
      await fileInput.setInputFiles({
        name: 'isms-policy-signed-2026.png',
        mimeType: 'image/png',
        buffer: VALID_PNG_BUFFER,
      });

      await expect(
        responderPage
          .getByTestId('responder-evidence-requests-section')
          .getByText('isms-policy-signed-2026.png', { exact: true }),
      ).toBeVisible();
      await responderPage.getByRole('button', { name: 'Submit response' }).click();
      await expect(responderPage.getByTestId('responder-audit-status')).toContainText(
        'Submitted "ISO 27001 A.5.1 Signed Information Security Policy" for auditor review.',
      );
      await assertZeroAxeViolations(responderPage);
      await assertZeroCspViolations(responderPage, responderCspErrors);

      // 6. Owner reloads Audit A -> opens Evidence requests tab -> sees Provided + uploaded file -> clicks Accept evidence
      await ownerPage.reload();
      await ownerPage.getByTestId('workspace-tab-evidence-requests').click();
      await expect(
        ownerPage
          .getByTestId('workspace-evidence-requests-panel')
          .getByText('isms-policy-signed-2026.png', { exact: true }),
      ).toBeVisible();
      await ownerPage.getByRole('button', { name: 'Accept evidence' }).click();
      await expect(ownerPage.getByTestId('evidence-request-filter-ACCEPTED')).toContainText(
        'Accepted (1)',
      );
      await assertZeroAxeViolations(ownerPage);
      await assertZeroCspViolations(ownerPage, ownerCspErrors);
    } finally {
      await responderContext.close();
      await smtpInbox.close();
      await s3Server.close();
    }
  });
});
