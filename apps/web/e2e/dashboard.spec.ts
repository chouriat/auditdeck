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

test.describe('Organization Dashboard metrics & party/objective filtering (FR-70, FR-103 / PLAN 6.5)', () => {
  test('renders seeded fixture counts, overdue event-driven deadlines, overdue actions, and upcoming follow-ups, filters interactively by party/objective/status/search, and passes Axe WCAG 2.2 AA + CSP', async ({
    page,
  }) => {
    const cspErrors: string[] = [];
    await attachCspViolationMonitor(page, cspErrors);

    const ipOctet = Math.floor(Math.random() * 150) + 50;
    await page.context().setExtraHTTPHeaders({
      'x-forwarded-for': `198.51.100.${ipOctet}`,
    });

    const runId = randomUUID().slice(0, 8).toLowerCase();
    const ownerName = `Nadia Owner ${runId}`;
    const orgName = `Bastion Security ${runId}`;
    const ownerEmail = `owner-t65-${runId}@example.test`;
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

    const secretEl = page.getByTestId('totp-secret');
    await expect(secretEl).toBeVisible();
    const totpSecret = ((await secretEl.textContent()) ?? '').trim();
    const totpCode = await generateTotp({ secret: totpSecret });
    await page.getByLabel('6-digit verification code').fill(totpCode);
    await page.getByRole('button', { name: 'Verify and enable MFA' }).click();
    await page.getByRole('button', { name: 'I have saved my recovery codes' }).click();

    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByTestId('empty-dashboard')).toBeVisible();

    // 2. Seed a multi-party, multi-objective fixture via authenticated API calls
    const baseOrigin = new URL(page.url()).origin;
    const apiHeaders = { Origin: baseOrigin };

    const templatesRes = await page.request.get('/api/v1/templates');
    expect(templatesRes.ok()).toBe(true);
    const templatesBody = (await templatesRes.json()) as {
      templates: Array<{ id: string; key: string; isSystem: boolean }>;
    };
    const versionByKey = new Map<string, string>();
    for (const tpl of templatesBody.templates.filter((t) => t.isSystem)) {
      const detailRes = await page.request.get(`/api/v1/templates/${tpl.id}`);
      expect(detailRes.ok()).toBe(true);
      const detailBody = (await detailRes.json()) as {
        template: { versions: Array<{ id: string }> };
      };
      versionByKey.set(tpl.key, detailBody.template.versions[0]!.id);
    }

    const auditeesRes = await page.request.get('/api/v1/auditees');
    expect(auditeesRes.ok()).toBe(true);
    const selfAuditeeId = (
      (await auditeesRes.json()) as {
        auditees: Array<{ id: string; isSelf: boolean }>;
      }
    ).auditees.find((a) => a.isSelf)!.id;

    const selfTargetRes = await page.request.post('/api/v1/targets', {
      headers: apiHeaders,
      data: {
        auditeeId: selfAuditeeId,
        name: `Bastion Auth API ${runId}`,
        type: 'WEB_API',
        environment: 'production',
        identifiers: { apiBaseUrls: [`https://auth-${runId}.example.test`] },
      },
    });
    expect(selfTargetRes.status()).toBe(201);
    const selfTargetId = ((await selfTargetRes.json()) as { target: { id: string } }).target.id;

    const vendorAuditeeRes = await page.request.post('/api/v1/auditees', {
      headers: apiHeaders,
      data: { name: `Nimbus Cloud ${runId}` },
    });
    expect(vendorAuditeeRes.status()).toBe(201);
    const vendorAuditeeId = ((await vendorAuditeeRes.json()) as { auditee: { id: string } }).auditee
      .id;

    const vendorTargetRes = await page.request.post('/api/v1/targets', {
      headers: apiHeaders,
      data: {
        auditeeId: vendorAuditeeId,
        name: `Nimbus Console ${runId}`,
        type: 'WEBSITE',
        environment: 'production',
        identifiers: { urls: [`https://nimbus-${runId}.example.test`] },
      },
    });
    expect(vendorTargetRes.status()).toBe(201);
    const vendorTargetId = ((await vendorTargetRes.json()) as { target: { id: string } }).target.id;

    const clientAuditeeRes = await page.request.post('/api/v1/auditees', {
      headers: apiHeaders,
      data: { name: `Helios Bank ${runId}` },
    });
    expect(clientAuditeeRes.status()).toBe(201);
    const clientAuditeeId = ((await clientAuditeeRes.json()) as { auditee: { id: string } }).auditee
      .id;

    const clientTargetRes = await page.request.post('/api/v1/targets', {
      headers: apiHeaders,
      data: {
        auditeeId: clientAuditeeId,
        name: `Helios Retail Web ${runId}`,
        type: 'WEBSITE',
        environment: 'production',
        identifiers: { urls: [`https://helios-${runId}.example.test`] },
      },
    });
    expect(clientTargetRes.status()).toBe(201);
    const clientTargetId = ((await clientTargetRes.json()) as { target: { id: string } }).target.id;

    // Audit A: INTERNAL + EVENT_DRIVEN (IN_PROGRESS, overdue completion deadline 2020-05-15, 1 Critical finding, 1 overdue action)
    const eventAuditRes = await page.request.post('/api/v1/audits', {
      headers: apiHeaders,
      data: {
        title: `Incident Review: Auth Spike ${runId}`,
        party: 'INTERNAL',
        objectives: ['EVENT_DRIVEN'],
        auditeeId: selfAuditeeId,
        targetIds: [selfTargetId],
        templateVersionIds: [versionByKey.get('event-driven-review')!],
        partyDetails: {
          purpose: 'MANAGEMENT_REQUEST',
          independenceNote: 'IR Lead',
        },
        objectiveDetails: {
          EVENT_DRIVEN: {
            trigger: 'SECURITY_INCIDENT',
            triggerDate: '2020-05-01',
            deadline: '2020-05-15',
          },
        },
        scope: { inScope: [`https://auth-${runId}.example.test`], outOfScope: [] },
        authorization: { name: 'CISO', role: 'CISO', date: '2020-05-01' },
      },
    });
    expect(eventAuditRes.status()).toBe(201);
    const eventAuditId = ((await eventAuditRes.json()) as { audit: { id: string } }).audit.id;

    expect(
      (
        await page.request.post(`/api/v1/audits/${eventAuditId}/transition`, {
          headers: apiHeaders,
          data: { status: 'IN_PROGRESS' },
        })
      ).status(),
    ).toBe(200);

    const critFindingRes = await page.request.post(`/api/v1/audits/${eventAuditId}/findings`, {
      headers: apiHeaders,
      data: {
        title: 'Unthrottled credential stuffing vector',
        description: 'Password login endpoint lacks adaptive IP/account throttling.',
        areaKey: 'EVI',
        likelihood: 5,
        impact: 5,
      },
    });
    expect(critFindingRes.status()).toBe(201);
    const critFindingId = ((await critFindingRes.json()) as { finding: { id: string } }).finding.id;

    const overdueActionRes = await page.request.post(`/api/v1/audits/${eventAuditId}/actions`, {
      headers: apiHeaders,
      data: {
        title: 'Deploy token-bucket login rate limiter',
        linkedFindingIds: [critFindingId],
        ownerExternal: { name: 'Platform Security' },
        dueDate: '2020-05-10',
      },
    });
    expect(overdueActionRes.status()).toBe(201);

    // Audit B: SECOND_PARTY + EVENT_DRIVEN (NEW_CRITICAL_VENDOR, PUBLISHED -> creates 1 pending PERIODIC follow-up)
    const spAuditRes = await page.request.post('/api/v1/audits', {
      headers: apiHeaders,
      data: {
        title: `Nimbus Onboarding Review ${runId}`,
        party: 'SECOND_PARTY',
        objectives: ['EVENT_DRIVEN'],
        auditeeId: vendorAuditeeId,
        targetIds: [vendorTargetId],
        templateVersionIds: [versionByKey.get('event-driven-review')!],
        partyDetails: {
          contractReference: 'MSA-NIMBUS-01',
          dataShared: ['Tenant audit logs'],
          contractualRequirements: ['SOC 2 Type II controls'],
        },
        objectiveDetails: {
          EVENT_DRIVEN: {
            trigger: 'NEW_CRITICAL_VENDOR',
            triggerDate: '2026-01-10',
            deadline: '2099-12-31',
          },
        },
        scope: { inScope: [`https://nimbus-${runId}.example.test`], outOfScope: [] },
        authorization: { name: 'VP Procurement', role: 'VP', date: '2026-01-10' },
      },
    });
    expect(spAuditRes.status()).toBe(201);
    const spAuditId = ((await spAuditRes.json()) as { audit: { id: string } }).audit.id;
    for (const status of ['IN_PROGRESS', 'IN_REVIEW', 'PUBLISHED'] as const) {
      expect(
        (
          await page.request.post(`/api/v1/audits/${spAuditId}/transition`, {
            headers: apiHeaders,
            data: { status },
          })
        ).status(),
      ).toBe(200);
    }

    // Audit C: EXTERNAL + VULNERABILITY_CONFIGURATION (DRAFT, 1 High open finding)
    const extAuditRes = await page.request.post('/api/v1/audits', {
      headers: apiHeaders,
      data: {
        title: `Helios Web Assessment ${runId}`,
        party: 'EXTERNAL',
        objectives: ['VULNERABILITY_CONFIGURATION'],
        auditeeId: clientAuditeeId,
        targetIds: [clientTargetId],
        templateVersionIds: [versionByKey.get('web-app-security-audit')!],
        partyDetails: {
          assessorFirm: 'Bastion Assurance LLP',
          accreditation: 'NONE',
          engagementType: 'INDEPENDENT_PENTEST',
          independenceDeclaration: 'Independent third-party security review.',
          periodUnderReview: { start: '2026-01-01', end: '2026-03-31' },
        },
        objectiveDetails: {},
        scope: { inScope: [`https://helios-${runId}.example.test`], outOfScope: [] },
      },
    });
    expect(extAuditRes.status()).toBe(201);
    const extAuditId = ((await extAuditRes.json()) as { audit: { id: string } }).audit.id;

    expect(
      (
        await page.request.post(`/api/v1/audits/${extAuditId}/findings`, {
          headers: apiHeaders,
          data: {
            title: 'Session cookie missing Secure attribute',
            description: 'Auth cookie transmitted without Secure flag.',
            areaKey: 'SM',
            likelihood: 4,
            impact: 4,
          },
        })
      ).status(),
    ).toBe(201);

    // 3. Reload Dashboard and verify all counts match the seeded fixture (PLAN 6.5 Verify)
    await page.goto('/');
    await expect(page.getByTestId('dashboard-total-audits-count')).toHaveText('3');
    await expect(page.getByTestId('dashboard-open-audits-count')).toHaveText('3');
    await expect(page.getByTestId('dashboard-status-count-DRAFT')).toContainText('1');
    await expect(page.getByTestId('dashboard-status-count-IN_PROGRESS')).toContainText('1');
    await expect(page.getByTestId('dashboard-status-count-PUBLISHED')).toContainText('1');

    await expect(page.getByTestId('dashboard-open-findings-count')).toHaveText('2');
    await expect(page.getByTestId('dashboard-risk-count-CRITICAL')).toContainText('1');
    await expect(page.getByTestId('dashboard-risk-count-HIGH')).toContainText('1');
    await expect(page.getByTestId('dashboard-risk-count-MEDIUM')).toContainText('0');
    await expect(page.getByTestId('dashboard-risk-count-LOW')).toContainText('0');

    await expect(page.getByTestId('dashboard-overdue-actions-count')).toHaveText('1');
    await expect(page.getByTestId('dashboard-upcoming-followups-count')).toHaveText('1');
    await expect(page.getByTestId('dashboard-overdue-deadlines-count')).toHaveText('1');
    await expect(page.getByTestId('dashboard-open-caps-count')).toHaveText('0');

    await expect(page.getByTestId('dashboard-party-open-count-INTERNAL')).toContainText(
      '1 open / 1',
    );
    await expect(page.getByTestId('dashboard-party-open-count-SECOND_PARTY')).toContainText(
      '1 open / 1',
    );
    await expect(page.getByTestId('dashboard-party-open-count-EXTERNAL')).toContainText(
      '1 open / 1',
    );
    await expect(page.getByTestId('dashboard-objective-open-count-EVENT_DRIVEN')).toContainText(
      '2 open / 2',
    );
    await expect(
      page.getByTestId('dashboard-objective-open-count-VULNERABILITY_CONFIGURATION'),
    ).toContainText('1 open / 1');

    await expect(page.getByTestId('dashboard-overdue-deadlines-list')).toContainText(
      `Incident Review: Auth Spike ${runId}`,
    );
    await expect(page.getByTestId('dashboard-overdue-actions-list')).toContainText(
      'Deploy token-bucket login rate limiter',
    );
    await expect(page.getByTestId('dashboard-follow-ups-list')).toContainText(
      `Nimbus Console ${runId}`,
    );

    await assertZeroAxeViolations(page);

    // 4. Filter interactively by party, objective, status, and search query (FR-103)
    await page.getByTestId('dashboard-party-filter-INTERNAL').click();
    await expect(page).toHaveURL(/\/\?party=INTERNAL$/);
    await expect(page.getByTestId('dashboard-total-audits-count')).toHaveText('1');
    await expect(page.getByTestId('dashboard-overdue-deadlines-count')).toHaveText('1');
    await expect(page.getByTestId('dashboard-upcoming-followups-count')).toHaveText('0');

    await page.getByTestId('dashboard-clear-filters').click();
    await expect(page.getByTestId('dashboard-total-audits-count')).toHaveText('3');

    await page.getByTestId('dashboard-objective-filter-VULNERABILITY_CONFIGURATION').click();
    await expect(page.getByTestId('dashboard-total-audits-count')).toHaveText('1');
    await expect(page.getByTestId(`dashboard-audit-row-${extAuditId}`)).toBeVisible();

    await page.getByTestId('dashboard-clear-filters').click();
    await expect(page.getByTestId('dashboard-total-audits-count')).toHaveText('3');

    await page.getByTestId('dashboard-search-input').fill('Helios');
    await expect(page.getByTestId('dashboard-total-audits-count')).toHaveText('1');
    await expect(page.getByTestId(`dashboard-audit-row-${extAuditId}`)).toBeVisible();

    await page.getByTestId('dashboard-search-input').fill('no-such-audit-xyz');
    await expect(page.getByTestId('dashboard-no-filter-matches')).toBeVisible();

    await assertZeroAxeViolations(page);
    await assertZeroCspViolations(page, cspErrors);
  });
});
