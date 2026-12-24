import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  type AuditReportPreviewResponse,
  type PublicSharedReportResponse,
  type ViewerPortalAuditDetailResponse,
} from '@auditdeck/api-client';
import {
  AuditObjective,
  AuditOpinionValues,
  AuditParty,
  AuditPartyValues,
  buildReportModel,
  ControlStatus,
  ControlStatusValues,
  DeadlineStatusValues,
  EventTriggerValues,
  FindingClassification,
  FindingClassificationValues,
  FindingStatus,
  ItemResult,
  ItemResultValues,
  loadContent,
  resolveProfile,
  RetestOutcome,
  ScheduledAuditKindValues,
  TargetType,
  type ReportModel,
} from '@auditdeck/core';
import {
  ACCREDITATION_LABELS,
  AUDIT_PURPOSE_LABELS,
  ENGAGEMENT_TYPE_LABELS,
  RISK_METHODOLOGY_LABELS,
  TEST_APPROACH_LABELS,
  toMarkdown,
} from '@auditdeck/report';

import { ReportModelDocumentView } from '../src/components/audits/workspace/ReportModelDocumentView';
import { ReportWorkspacePanel } from '../src/components/audits/workspace/ReportWorkspacePanel';
import { PublicSharedReportClient } from '../src/components/portal/PublicSharedReportClient';
import { ViewerPortalAuditDetailClient } from '../src/components/portal/ViewerPortalAuditDetailClient';
import { signReportRenderToken, verifyReportRenderToken } from '../src/server/report-render-token';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const contentDir = path.join(repoRoot, 'content');

function loadRealCatalog() {
  const templatesDir = path.join(contentDir, 'templates');
  const templateFiles = readdirSync(templatesDir)
    .filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'))
    .sort();
  return loadContent({
    auditProfiles: parse(readFileSync(path.join(contentDir, 'audit-profiles.yaml'), 'utf8')),
    frameworks: parse(readFileSync(path.join(contentDir, 'frameworks.yaml'), 'utf8')),
    templates: templateFiles.map((file) =>
      parse(readFileSync(path.join(templatesDir, file), 'utf8')),
    ),
  });
}

describe('Task 6.2: report-render-token HMAC verification & ReportWorkspacePanel SSR tests', () => {
  it('signs and verifies short-lived HMAC-SHA256 render tokens scoped to (orgId, reportId)', () => {
    const secret = 'test-render-token-secret-32-chars-minimum-value';
    const now = new Date('2026-12-15T12:00:00.000Z');

    const token = signReportRenderToken({
      orgId: 'org_alpha',
      reportId: 'rep_v1',
      ttlMs: 60_000,
      now,
      secret,
    });

    expect(
      verifyReportRenderToken({
        token,
        expectedReportId: 'rep_v1',
        now: new Date('2026-12-15T12:00:30.000Z'),
        secret,
      }),
    ).toEqual({
      orgId: 'org_alpha',
      reportId: 'rep_v1',
    });

    // Single-use replay rejected within the 60-second TTL
    expect(
      verifyReportRenderToken({
        token,
        expectedReportId: 'rep_v1',
        now: new Date('2026-12-15T12:00:31.000Z'),
        secret,
      }),
    ).toBeNull();

    const wrongIdToken = signReportRenderToken({
      orgId: 'org_alpha',
      reportId: 'rep_v1',
      ttlMs: 60_000,
      now,
      secret,
    });

    // Wrong reportId rejected
    expect(
      verifyReportRenderToken({
        token: wrongIdToken,
        expectedReportId: 'rep_other',
        now: new Date('2026-12-15T12:00:30.000Z'),
        secret,
      }),
    ).toBeNull();

    const expiredToken = signReportRenderToken({
      orgId: 'org_alpha',
      reportId: 'rep_v1',
      ttlMs: 60_000,
      now,
      secret,
    });

    // Expired token rejected
    expect(
      verifyReportRenderToken({
        token: expiredToken,
        expectedReportId: 'rep_v1',
        now: new Date('2026-12-15T12:01:01.000Z'),
        secret,
      }),
    ).toBeNull();

    // Tampered signature rejected
    expect(
      verifyReportRenderToken({
        token: `${expiredToken.slice(0, -2)}aa`,
        expectedReportId: 'rep_v1',
        now: new Date('2026-12-15T12:00:10.000Z'),
        secret,
      }),
    ).toBeNull();
  });

  it('renders formatted compliance report preview, publish gate blockers, and snapshot .md / .pdf download links', () => {
    const catalog = loadRealCatalog();
    const complianceTemplate = catalog.templates.find(
      (tpl) => tpl.key === 'security-program-compliance',
    )!;
    const profile = resolveProfile(
      catalog.auditProfiles,
      AuditParty.EXTERNAL,
      [AuditObjective.COMPLIANCE],
      {
        auditee: 'Nimbus Cloud SAS',
        targets: ['Nimbus ISMS'],
        targetTypes: [TargetType.ORGANIZATION],
        frameworks: ['ISO27001-2022'],
      },
    );

    const model = buildReportModel(
      {
        id: 'aud_iso_1',
        party: AuditParty.EXTERNAL,
        objectives: [AuditObjective.COMPLIANCE],
        partyDetails: {
          assessorFirm: 'Veritas Assurance LLP',
          accreditation: 'ISO_CERTIFICATION_BODY',
          engagementType: 'ISO27001_STAGE2',
          independenceDeclaration: 'Independent per ISO 17021-1.',
          periodUnderReview: { start: '2025-04-01', end: '2026-03-31' },
        },
        objectiveDetails: {
          COMPLIANCE: { frameworks: ['ISO27001-2022'] },
        },
        auditee: { id: 'auditee_1', name: 'Nimbus Cloud SAS', isSelf: false },
        targets: [
          {
            id: 'target_1',
            name: 'Nimbus ISMS',
            type: TargetType.ORGANIZATION,
            environment: 'corporate',
          },
        ],
        templates: [complianceTemplate],
        opinion: {
          value: 'CONFORMS_WITH_EXCEPTIONS',
          statement: 'Conforms subject to corrective action on NC-001.',
          decidedByName: 'Claire Moreau',
          decidedAt: '2026-04-15T15:30:00.000Z',
        },
        scope: { inScope: ['Nimbus ISMS'], outOfScope: [] },
        authorization: { name: 'Jean Dupont', role: 'CEO', date: '2026-03-15' },
        publishedAt: '2026-04-15T17:00:00.000Z',
      },
      profile,
      [
        {
          id: 'item_gov_1',
          templateKey: complianceTemplate.key,
          areaKey: 'GOV',
          itemKey: 'GOV-01',
          title: 'Information security policy approved and communicated',
          result: ItemResult.PASS,
          notes: 'Approved v3.1 policy verified.',
          sortOrder: 1,
        },
      ],
      [
        {
          id: 'f_1',
          code: 'NC-001',
          title: 'Delayed quarterly access review',
          description: 'Q4 review completed 14 days late.',
          areaKey: 'AST',
          likelihood: 2,
          impact: 3,
          classification: FindingClassification.MINOR_NONCONFORMITY,
          remediation: 'Automate quarterly review reminders.',
          status: FindingStatus.OPEN,
          manuallyVerified: true,
        },
      ],
      [],
      [],
      {
        compliance: {
          frameworks: [
            {
              key: 'ISO27001-2022',
              name: 'ISO/IEC 27001:2022',
              controls: [
                {
                  controlId: 'A.5.1',
                  title: 'Information security policies',
                  derivedStatus: ControlStatus.MET,
                  mappedItemKeys: ['GOV-01'],
                },
              ],
            },
          ],
        },
      },
      { id: 'org_veritas', name: 'Veritas Assurance LLP' },
    );

    const previewData: AuditReportPreviewResponse = {
      auditId: 'aud_iso_1',
      auditStatus: 'PUBLISHED',
      publishedAt: '2026-04-15T17:00:00.000Z',
      model,
      markdown: '🔒 **Compliance Audit Report**',
      publishBlockers: [],
      publishWarnings: [],
      canPublish: true,
      snapshots: [
        {
          id: 'rep_snap_1',
          auditId: 'aud_iso_1',
          version: 1,
          publishedAt: '2026-04-15T17:00:00.000Z',
          publishedBy: { id: 'usr_lead', name: 'Claire Moreau' },
          pdfReady: true,
          markdownDownloadUrl: '/api/v1/reports/rep_snap_1.md',
          pdfDownloadUrl: '/api/v1/reports/rep_snap_1.pdf',
        },
      ],
    };

    const html = renderToStaticMarkup(
      <ReportWorkspacePanel
        auditId="aud_iso_1"
        auditStatus="PUBLISHED"
        canPublishRole={true}
        initialPreview={previewData}
        standalonePage={true}
      />,
    );

    expect(html).toContain('data-testid="workspace-top-view-report"');
    expect(html).toContain('data-testid="publish-report-btn"');
    expect(html).toContain('Publish report (v2)');
    expect(html).toContain('data-testid="download-latest-report-md"');
    expect(html).toContain('href="/api/v1/reports/rep_snap_1.md"');
    expect(html).toContain('data-testid="download-latest-report-pdf"');
    expect(html).toContain('href="/api/v1/reports/rep_snap_1.pdf"');
    expect(html).toContain('data-testid="report-section-opinion"');
    expect(html).toContain('Conforms with Exceptions');
    expect(html).not.toContain('CONFORMS_WITH_EXCEPTIONS');
    expect(html).toContain('data-testid="report-section-control_conformity"');
    expect(html).toContain('A.5.1');
  });

  it('renders pen-test re-test ReportModelDocumentView & Executive Summary editor safely with hostile payloads and legacy snapshots (Task 10.5 / FR-114)', () => {
    const catalog = loadRealCatalog();
    const wstgTemplate = catalog.templates.find((tpl) => tpl.key === 'owasp-wstg-4-2')!;
    const profile = resolveProfile(
      catalog.auditProfiles,
      AuditParty.INTERNAL,
      [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
      {
        auditee: 'Helios Bank NV',
        targets: ['Helios Portal'],
        targetTypes: [TargetType.WEBSITE],
      },
    );

    const hostile =
      'Payload </pre><script>alert(1)</script><img src=x onerror=alert(2)> ```js\nalert(3)\n```';

    const model = buildReportModel(
      {
        id: 'aud_pt_retest_1',
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
        partyDetails: {
          purpose: 'MANAGEMENT_REQUEST',
          independenceNote: 'Independent red team.',
        },
        objectiveDetails: {
          PENETRATION_SOCIAL_ENGINEERING: {
            testApproach: 'GREY_BOX',
            rulesOfEngagement: {
              allowedTechniques: ['Authenticated OWASP WSTG testing'],
              forbiddenTechniques: ['Volumetric DoS'],
              testingWindows: '09:00-17:00 UTC',
              sourceIps: ['198.51.100.10/32'],
              emergencyStopContact: 'Secret SOC Phone (+31-20-555-9999)',
              dataHandling: 'Purge captures after 7 days.',
              thirdPartyPermission: 'VPC authorization #99',
              stopConditions: 'Stop on 5xx burst.',
              signedBy: 'Hendrik van Dijk, CISO',
              signedDate: '2026-05-19',
              documentEvidenceId: 'ev_roe_1',
            },
          },
        },
        auditee: { id: 'auditee_h', name: 'Helios Bank NV', isSelf: true },
        targets: [
          {
            id: 'target_h',
            name: 'Helios Portal',
            type: TargetType.WEBSITE,
            environment: 'staging',
          },
        ],
        templates: [wstgTemplate],
        scope: {
          inScope: ['https://staging.helios.example'],
          outOfScope: ['https://prod.helios.example'],
          windowStart: '2026-05-20',
          windowEnd: '2026-05-22',
        },
        authorization: {
          name: 'Hendrik van Dijk',
          role: 'CISO',
          date: '2026-05-19',
          documentEvidenceId: 'ev_roe_1',
        },
        summaryOverview:
          'Reviewed executive summary:\n1. Confirmed OAuth scope fix.\n2. Checked session cache.\n\nNo critical exposure remains.',
        publishedAt: '2026-05-22T15:00:00.000Z',
      },
      profile,
      [
        {
          id: 'it_1',
          templateKey: wstgTemplate.key,
          areaKey: 'WSTG-ATHZ',
          itemKey: 'WSTG-ATHZ-01',
          title: 'Testing Directory Traversal File Include',
          result: ItemResult.PASS,
          notes: 'Verified fixed.',
          sortOrder: 1,
        },
        {
          id: 'it_2',
          templateKey: wstgTemplate.key,
          areaKey: 'WSTG-ATHZ',
          itemKey: 'WSTG-ATHZ-02',
          title: 'Testing for Bypassing Authorization Schema',
          result: ItemResult.NOT_STARTED,
          sortOrder: 2,
        },
        {
          id: 'it_3',
          templateKey: wstgTemplate.key,
          areaKey: 'WSTG-ATHZ',
          itemKey: 'WSTG-ATHZ-03',
          title: 'Testing for Privilege Escalation',
          result: ItemResult.NOT_STARTED,
          sortOrder: 3,
        },
      ],
      [
        {
          id: 'f_pt_1',
          code: 'PT-001',
          title: `Reflected payload ${hostile.replace(/\n/g, ' ')}`,
          description: `Observed in staging:\n1. Echoed ${hostile}\n2. No output encoding.\n\nSecond description paragraph.`,
          areaKey: 'WSTG-ATHZ',
          affectedLocations: [
            {
              url: 'https://staging.helios.example/search?q=<script>alert(1)</script>',
              method: 'GET',
              parameter: 'q',
            },
          ],
          likelihood: 4,
          impact: 4,
          cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
          cvssScore: 8.6,
          cweId: 'CWE-79',
          stepsToReproduce: `1. Send ${hostile}`,
          proofRequest: `GET /search HTTP/1.1\nHost: staging.helios.example\nAuthorization: Bearer live-token-secret\nX-Payload: ${hostile}`,
          proofResponse: `HTTP/1.1 200 OK\n\n<div>${hostile}</div>`,
          remediation:
            'Apply all of these:\n1. Validate the scope on the server.\n2. Rotate client secrets.\n\nLonger term, move to PAR.',
          references: ['OWASP WSTG-INPV-01'],
          status: FindingStatus.OPEN,
          manuallyVerified: true,
        },
      ],
      [],
      [],
      {
        evidence: [
          {
            id: 'ev_trace_public',
            fileName: 'retest-search-trace.txt',
            contentType: 'text/plain',
            size: 512,
            sha256: 'a'.repeat(64),
            findingId: 'f_pt_1',
            internalOnly: false,
          },
          {
            id: 'ev_trace_internal',
            fileName: 'internal-burp-state.json',
            contentType: 'application/json',
            size: 1024,
            sha256: 'b'.repeat(64),
            findingId: 'f_pt_1',
            internalOnly: true,
          },
        ],
        retestItems: [
          {
            code: 'ORIG-001',
            title: 'Prior OAuth scope escalation',
            likelihood: 4,
            impact: 5,
            outcome: RetestOutcome.FIXED,
            notes: 'Confirmed fixed.',
            testedAt: '2026-05-21T10:00:00.000Z',
          },
        ],
        pentest: {
          attackSteps: [
            {
              order: 1,
              at: '2026-05-21T11:00:00.000Z',
              description: 'Re-tested OAuth scope handling and probed search parameter.',
              findingIds: ['f_pt_1'],
              evidenceIds: ['ev_trace_public', 'ev_trace_internal'],
            },
          ],
          seCampaigns: [],
        },
      },
      { id: 'org_helios', name: 'Helios Bank NV' },
    );

    const docHtml = renderToStaticMarkup(<ReportModelDocumentView model={model} />);

    // Title & section ordering
    expect(docHtml).toContain('Penetration Re-test Report for Helios Portal');
    expect(docHtml.indexOf('data-testid="report-section-audit-summary"')).toBeGreaterThan(0);
    expect(docHtml.indexOf('data-testid="report-section-audit-summary"')).toBeLessThan(
      docHtml.indexOf('data-testid="report-section-engagement_overview"'),
    );
    expect(docHtml).toContain('Executive Summary');
    expect(docHtml).toContain('data-testid="report-section-retest_results"');
    expect(docHtml).toContain('data-testid="report-section-engagement_overview"');
    expect(docHtml).toContain('data-testid="report-section-attack_narrative"');
    expect(docHtml).toContain('data-testid="report-section-finding_details"');
    expect(docHtml).toContain('2 checks not repeated in this re-test');

    // Human dates, public evidence file name (no DB id or internal file), no raw GREY_BOX code, overflow-wrap:anywhere heading
    expect(docHtml).toContain('21 May 2026, 10:00 UTC');
    expect(docHtml).toContain('21 May 2026, 11:00 UTC');
    expect(docHtml).toContain('20 May 2026 to 22 May 2026');
    expect(docHtml).toContain('Hendrik van Dijk, CISO (19 May 2026)');
    expect(docHtml).not.toContain('2026-05-21T10:00:00.000Z');
    expect(docHtml).not.toContain('2026-05-21T11:00:00.000Z');
    expect(docHtml).toContain('retest-search-trace.txt');
    expect(docHtml).not.toContain('ev_trace_public');
    expect(docHtml).not.toContain('internal-burp-state.json');
    expect(docHtml).not.toContain('GREY_BOX');
    expect(docHtml).toContain('[overflow-wrap:anywhere]');

    // Paragraph splitting and preserved single line breaks in summaryOverview, description, and remediation
    expect(docHtml).toContain(
      '<p class="whitespace-pre-line break-words [overflow-wrap:anywhere]">Reviewed executive summary:\n1. Confirmed OAuth scope fix.\n2. Checked session cache.</p><p class="whitespace-pre-line break-words [overflow-wrap:anywhere]">No critical exposure remains.</p>',
    );
    expect(docHtml).toContain(
      '2. No output encoding.</p><p class="whitespace-pre-line break-words [overflow-wrap:anywhere]">Second description paragraph.</p>',
    );
    expect(docHtml).toContain(
      '<p class="whitespace-pre-line break-words [overflow-wrap:anywhere]">Apply all of these:\n1. Validate the scope on the server.\n2. Rotate client secrets.</p><p class="whitespace-pre-line break-words [overflow-wrap:anywhere]">Longer term, move to PAR.</p>',
    );

    // Privacy & security: emergencyStopContact absent, Authorization redacted, hostile HTML inert
    expect(docHtml).not.toContain('Secret SOC Phone');
    expect(docHtml).not.toContain('+31-20-555-9999');
    expect(docHtml).not.toContain('live-token-secret');
    expect(docHtml).toContain('Authorization: [redacted]');
    expect(docHtml).not.toContain('<script');
    expect(docHtml).not.toContain('<img');
    const openPres = (docHtml.match(/<pre\b/gi) ?? []).length;
    const closePres = (docHtml.match(/<\/pre>/gi) ?? []).length;
    expect(openPres).toBe(3);
    expect(closePres).toBe(3);

    // Legacy stored snapshot without summaryPosition renders Audit Summary after sections cleanly
    const legacyRaw = JSON.parse(JSON.stringify(model)) as Record<string, unknown>;
    delete legacyRaw['summaryPosition'];
    const legacyHtml = renderToStaticMarkup(
      <ReportModelDocumentView model={legacyRaw as unknown as ReportModel} />,
    );
    expect(legacyHtml).toContain('Audit Summary');
    expect(legacyHtml.indexOf('data-testid="report-section-engagement_overview"')).toBeGreaterThan(
      0,
    );
    expect(legacyHtml.indexOf('data-testid="report-section-engagement_overview"')).toBeLessThan(
      legacyHtml.indexOf('data-testid="report-section-audit-summary"'),
    );

    // ReportWorkspacePanel renders Executive summary editor in IN_REVIEW with AI assist off, and hides textarea once PUBLISHED
    const inReviewPreview: AuditReportPreviewResponse = {
      auditId: 'aud_pt_retest_1',
      auditStatus: 'IN_REVIEW',
      publishedAt: null,
      model,
      markdown: '🔒 **Penetration Re-test Report for Helios Portal**',
      publishBlockers: [],
      publishWarnings: [
        {
          code: 'missing_executive_summary',
          severity: 'warning',
          count: 1,
          message: 'No reviewed executive summary has been written for this report.',
        },
      ],
      canPublish: true,
      snapshots: [],
    };

    const panelInReviewHtml = renderToStaticMarkup(
      <ReportWorkspacePanel
        auditId="aud_pt_retest_1"
        auditStatus="IN_REVIEW"
        canPublishRole={true}
        initialPreview={inReviewPreview}
      />,
    );
    expect(panelInReviewHtml).toContain('data-testid="report-executive-summary-editor"');
    expect(panelInReviewHtml).toContain('data-testid="report-executive-summary-input"');
    expect(panelInReviewHtml).toContain('data-testid="report-executive-summary-save-btn"');

    // Unsaved executive summary draft disables Publish report and shows discard prompt
    const panelUnsavedDraftHtml = renderToStaticMarkup(
      <ReportWorkspacePanel
        auditId="aud_pt_retest_1"
        auditStatus="IN_REVIEW"
        canPublishRole={true}
        initialPreview={inReviewPreview}
        savedExecutiveSummaryOverview="Saved executive summary."
        executiveSummaryDraft="Unsaved executive summary edit."
        onExecutiveSummaryDraftChange={() => {}}
      />,
    );
    expect(panelUnsavedDraftHtml).toContain('data-testid="report-unsaved-summary-warning"');
    expect(panelUnsavedDraftHtml).toContain(
      'Save or discard your executive summary changes before publishing',
    );
    expect(panelUnsavedDraftHtml).toContain('data-testid="report-unsaved-summary-discard-btn"');
    expect(panelUnsavedDraftHtml).toContain('data-testid="report-executive-summary-discard-btn"');
    expect(panelUnsavedDraftHtml).toMatch(/disabled=""[^>]*data-testid="publish-report-btn"/);

    const panelPublishedHtml = renderToStaticMarkup(
      <ReportWorkspacePanel
        auditId="aud_pt_retest_1"
        auditStatus="PUBLISHED"
        canPublishRole={true}
        initialPreview={{ ...inReviewPreview, auditStatus: 'PUBLISHED' }}
      />,
    );
    expect(panelPublishedHtml).not.toContain('data-testid="report-executive-summary-input"');
  });

  it('renders Task 10.5b polish in ReportModelDocumentView SSR: multi-step shared Key Recommendations, zero ISO timestamps/raw codes across all 7 fixtures, and legacy snapshot fallbacks', () => {
    const catalog = loadRealCatalog();
    const webTemplate = catalog.templates.find((t) => t.key === 'web-app-security-audit')!;
    const profile = resolveProfile(catalog.auditProfiles, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);

    const sharedRemediation = [
      'Apply all of these before promoting to production:',
      '1. Intersect requested scopes <script>alert("ssr")</script>',
      '2. Reject unknown `grant_type` parameters',
      '3. Rotate client secrets',
      '',
      'Verify with automated regression tests.',
    ].join('\n');

    const model = buildReportModel(
      {
        id: 'aud_polish_ssr_1',
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        partyDetails: {
          purpose: 'ROUTINE_CONTROL_CHECK',
          independenceNote: 'Independent security team.',
        },
        auditee: { id: 'auditee_a', name: 'Acme Corp', isSelf: true },
        targets: [
          {
            id: 'target_portal',
            name: 'Acme Customer Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
          },
        ],
        templates: [webTemplate],
        scope: {
          inScope: ['https://portal.acme.example'],
          outOfScope: [],
          windowStart: '2026-04-01T08:00:00.000Z',
          windowEnd: '2026-04-09T18:00:00.000Z',
        },
        publishedAt: '2026-04-10T15:00:00.000Z',
      },
      profile,
      [
        {
          id: 'item_1',
          templateKey: webTemplate.key,
          areaKey: 'IG',
          itemKey: 'IG-01',
          title: 'Scope and written authorization are recorded',
          result: ItemResult.FAIL,
          sortOrder: 1,
        },
      ],
      [
        {
          id: 'f_1',
          code: 'F-001',
          title: 'OAuth scope escalation',
          description: 'Token refresh trusts client scope.',
          areaKey: 'AC',
          linkedItemKeys: ['AC-03'],
          likelihood: 5,
          impact: 5,
          remediation: sharedRemediation,
          status: FindingStatus.OPEN,
          manuallyVerified: true,
        },
        {
          id: 'f_4',
          code: 'F-004',
          title: 'Partner grant scope escalation',
          description: 'Partner grant trusts client scope.',
          areaKey: 'AC',
          linkedItemKeys: ['AC-03'],
          likelihood: 4,
          impact: 5,
          remediation: sharedRemediation,
          status: FindingStatus.OPEN,
          manuallyVerified: true,
        },
      ],
      [
        {
          id: 'act_1',
          title: 'Harden OAuth refresh handler',
          description: '1. Intersect scopes\n2. Add tests\n\nDeploy to staging.',
          linkedFindingIds: ['f_1', 'f_4'],
          ownerName: 'Koenraad van den Berghe',
          dueDate: '2026-04-21T18:00:00.000Z',
          resources: '2 IAM engineers',
          status: 'IN_PROGRESS',
        },
      ],
      [
        {
          kind: 'RETEST',
          dueDate: '2026-05-21T18:00:00.000Z',
          targetIds: ['target_portal'],
        },
      ],
      {},
      { id: 'org_acme', name: 'Acme Corp' },
    );

    const ssr = renderToStaticMarkup(<ReportModelDocumentView model={model} />);
    expect(ssr).toContain('<strong>F-001, F-004: </strong>Apply all of these before promoting');
    expect(ssr).toContain(
      '1. Intersect requested scopes &lt;script&gt;alert(&quot;ssr&quot;)&lt;/script&gt;\n2. Reject unknown `grant_type` parameters\n3. Rotate client secrets</p><p class="whitespace-pre-line break-words [overflow-wrap:anywhere]">Verify with automated regression tests.</p>',
    );
    expect(ssr).toContain('1. Intersect scopes\n2. Add tests');
    expect(ssr).toContain('Acme Customer Portal');
    expect(ssr).not.toContain('target_portal');
    expect(ssr).not.toContain('<script');

    // Legacy snapshot without keyRecommendationFindingCodes / targetNames + unknown enum values
    const legacyRaw = JSON.parse(JSON.stringify(model)) as {
      title: string;
      summary: { keyRecommendationFindingCodes?: unknown };
      nextSteps: { followUps: Array<{ targetNames?: unknown }> };
      checklists: { templates: Array<{ areas: Array<{ items: Array<{ result: string }> }> }> };
      sections: Array<Record<string, unknown>>;
    };
    legacyRaw.title = 'Event-Driven Security Review: SECURITY_INCIDENT at Acme Corp';
    delete legacyRaw.summary.keyRecommendationFindingCodes;
    delete legacyRaw.nextSteps.followUps[0]!.targetNames;
    legacyRaw.checklists.templates[0]!.areas[0]!.items[0]!.result = 'FUTURE_ITEM_STATUS';
    const areaChecklistsSec = legacyRaw.sections.find((s) => s['key'] === 'area_checklists') as
      { templates: Array<{ areas: Array<{ items: Array<{ result: string }> }> }> } | undefined;
    if (areaChecklistsSec) {
      areaChecklistsSec.templates[0]!.areas[0]!.items[0]!.result = 'FUTURE_ITEM_STATUS';
    }
    legacyRaw.sections[0]!['purpose'] = 'FUTURE_PURPOSE';

    const legacySsr = renderToStaticMarkup(
      <ReportModelDocumentView model={legacyRaw as unknown as ReportModel} />,
    );
    expect(legacySsr).toContain('Event-Driven Security Review: Security Incident at Acme Corp');
    expect(legacySsr).not.toContain('SECURITY_INCIDENT');
    expect(legacySsr).toContain('<strong>F-001, F-004: </strong>');
    expect(legacySsr).toContain('target_portal');
    expect(legacySsr).toContain('FUTURE_ITEM_STATUS');
    expect(legacySsr).toContain('FUTURE_PURPOSE');

    // Representative models across all party & objective profiles in ReportModelDocumentView SSR: zero ISO timestamps & zero raw enum codes
    const rawEnumTokens = Array.from(
      new Set<string>([
        ...AuditPartyValues,
        ...AuditOpinionValues,
        ...FindingClassificationValues,
        ...ScheduledAuditKindValues,
        ...EventTriggerValues,
        ...DeadlineStatusValues,
        ...ItemResultValues,
        ...ControlStatusValues,
        ...Object.keys(AUDIT_PURPOSE_LABELS),
        ...Object.keys(ACCREDITATION_LABELS),
        ...Object.keys(ENGAGEMENT_TYPE_LABELS),
        ...Object.keys(RISK_METHODOLOGY_LABELS),
        ...Object.keys(TEST_APPROACH_LABELS),
      ]),
    );

    const isoFramework = catalog.frameworks.frameworks.find((f) => f.key === 'ISO27001-2022')!;
    const complianceTpl = catalog.templates.find((t) => t.key === 'security-program-compliance')!;
    const eventTpl = catalog.templates.find((t) => t.key === 'event-driven-review')!;
    const riskTpl = catalog.templates.find((t) => t.key === 'risk-assessment')!;

    const externalPentestProfile = resolveProfile(
      catalog.auditProfiles,
      AuditParty.EXTERNAL,
      [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
      { auditee: 'Helios Bank NV', targets: ['Helios Portal'], targetTypes: [TargetType.WEBSITE] },
    );
    const externalPentestModel = buildReportModel(
      {
        id: 'aud_ext_pt',
        party: AuditParty.EXTERNAL,
        objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
        partyDetails: {
          assessorFirm: 'RedShield BV',
          accreditation: 'OTHER_ACCREDITED',
          engagementType: 'INDEPENDENT_PENTEST',
          independenceDeclaration: 'Independent CREST assessor.',
          periodUnderReview: { start: '2026-03-30', end: '2026-04-10' },
        },
        objectiveDetails: {
          PENETRATION_SOCIAL_ENGINEERING: {
            testApproach: 'GREY_BOX',
            rulesOfEngagement: {
              allowedTechniques: ['Authenticated testing'],
              forbiddenTechniques: ['DoS'],
              sourceIps: ['198.51.100.24/32'],
              dataHandling: 'Purge after 14 days.',
              signedBy: 'Hendrik van Dijk',
              signedDate: '2026-03-24',
            },
          },
        },
        opinion: {
          value: 'DOES_NOT_CONFORM',
          statement: 'Critical OAuth finding blocks promotion.',
          decidedByName: 'Sander Visser',
          decidedAt: '2026-04-14T16:00:00.000Z',
        },
        auditee: { id: 'auditee_h', name: 'Helios Bank NV', isSelf: false },
        targets: [
          {
            id: 'target_h',
            name: 'Helios Portal',
            type: TargetType.WEBSITE,
            environment: 'staging',
          },
        ],
        templates: [webTemplate],
        scope: {
          inScope: ['https://staging.helios.example'],
          outOfScope: [],
          windowStart: '2026-03-30T08:00:00.000Z',
          windowEnd: '2026-04-10T18:00:00.000Z',
        },
        authorization: { name: 'Hendrik van Dijk', role: 'CISO', date: '2026-03-24' },
        publishedAt: '2026-04-14T18:00:00.000Z',
      },
      externalPentestProfile,
      [],
      [],
      [],
      [{ kind: 'PERIODIC', dueDate: '2027-04-14T18:00:00.000Z', targetIds: ['target_h'] }],
      {
        pentest: {
          seCampaigns: [
            {
              type: 'PHISHING',
              populationSize: 200,
              startAt: '2026-04-06T08:30:00.000Z',
              endAt: '2026-04-08T17:00:00.000Z',
              metrics: {
                sent: 200,
                delivered: 190,
                opened: 76,
                clicked: 19,
                submitted: 4,
                reported: 57,
                minutesToFirstReport: 6,
              },
            },
          ],
        },
      },
      { id: 'org_rs', name: 'RedShield BV' },
    );

    const secondPartyProfile = resolveProfile(
      catalog.auditProfiles,
      AuditParty.SECOND_PARTY,
      [AuditObjective.COMPLIANCE],
      { auditee: 'PayFlow Ltd', frameworks: [isoFramework.name] },
    );
    const secondPartyModel = buildReportModel(
      {
        id: 'aud_2p',
        party: AuditParty.SECOND_PARTY,
        objectives: [AuditObjective.COMPLIANCE],
        partyDetails: {
          contractReference: 'DPA-2026',
          dataShared: ['Billing metadata'],
          contractualRequirements: ['24h breach notice', '14d High CVE patch SLA'],
        },
        objectiveDetails: { COMPLIANCE: { frameworks: ['ISO27001-2022'] } },
        auditee: { id: 'auditee_pf', name: 'PayFlow Ltd', isSelf: false },
        targets: [
          {
            id: 'target_pf',
            name: 'PayFlow Checkout',
            type: TargetType.ORGANIZATION,
            environment: 'production',
          },
        ],
        templates: [complianceTpl],
        scope: { inScope: ['Checkout'], outOfScope: [] },
        publishedAt: '2026-04-12T12:00:00.000Z',
      },
      secondPartyProfile,
      [],
      [
        {
          id: 'vf_1',
          code: 'VF-001',
          title: 'Patch SLA gap',
          description: 'Container rebuilds run monthly.',
          areaKey: 'OPS',
          linkedItemKeys: [],
          likelihood: 3,
          impact: 4,
          remediation: 'Automate weekly image rebuilds.',
          status: FindingStatus.IN_REMEDIATION,
          manuallyVerified: true,
        },
      ],
      [],
      [],
      {
        compliance: {
          frameworks: [
            {
              key: isoFramework.key,
              name: isoFramework.name,
              controls: isoFramework.controls.slice(0, 2).map((c) => ({
                controlId: c.id,
                title: c.title,
                derivedStatus: ControlStatus.MET,
              })),
            },
          ],
          evidenceRequests: [
            {
              id: 'er_1',
              title: 'Signed SoA',
              controlRefs: ['ISO27001-2022/A.5.1'],
              requestedFromName: 'Head of GRC',
              dueDate: '2026-04-07',
              status: 'ACCEPTED',
            },
          ],
        },
        secondParty: {
          requirementResults: [
            { requirement: '24h breach notice', status: 'MET', note: 'Verified.' },
            { requirement: '14d High CVE patch SLA', status: 'NOT_MET', note: 'Monthly cadence.' },
          ],
          correctiveActionPlans: [
            {
              findingId: 'vf_1',
              plannedAction: 'Weekly rebuild workflow.',
              ownerName: 'Priya Nair',
              targetDate: '2026-05-10',
              decision: 'ACCEPTED',
            },
          ],
        },
      },
      { id: 'org_acme', name: 'Acme Corp' },
    );

    const riskProfile = resolveProfile(
      catalog.auditProfiles,
      AuditParty.INTERNAL,
      [AuditObjective.RISK_ASSESSMENT],
      { auditee: 'Acme Corp' },
    );
    const riskModel = buildReportModel(
      {
        id: 'aud_risk',
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.RISK_ASSESSMENT],
        partyDetails: { purpose: 'MANAGEMENT_REQUEST', independenceNote: 'Independent GRC.' },
        objectiveDetails: { RISK_ASSESSMENT: { methodology: 'ISO_27005', riskAppetite: 9 } },
        auditee: { id: 'auditee_a', name: 'Acme Corp', isSelf: true },
        targets: [
          {
            id: 'target_ops',
            name: 'Acme Cloud Ops',
            type: TargetType.ORGANIZATION,
            environment: 'production',
          },
        ],
        templates: [riskTpl],
        scope: { inScope: ['Cloud Ops'], outOfScope: [] },
        methodology: 'ISO_27005',
        publishedAt: '2026-04-13T14:00:00.000Z',
      },
      riskProfile,
      [],
      [],
      [],
      [],
      {
        riskAssessment: {
          riskEntries: [
            {
              id: 'r_1',
              code: 'R-001',
              title: 'Shared backup admin boundary',
              assetIds: [],
              threat: 'Compromised primary cloud admin role',
              vulnerability: 'Shared IAM boundary across primary and backup accounts',
              inherentLikelihood: 4,
              inherentImpact: 5,
              residualLikelihood: 3,
              residualImpact: 5,
              treatment: 'MITIGATE',
              treatmentDetails: 'Isolate DR AWS account.',
              ownerName: 'Thomas Weber',
              dueDate: '2026-05-13',
              status: 'TREATING',
            },
          ],
        },
      },
      { id: 'org_acme', name: 'Acme Corp' },
    );

    const eventProfile = resolveProfile(
      catalog.auditProfiles,
      AuditParty.INTERNAL,
      [AuditObjective.EVENT_DRIVEN],
      { auditee: 'Acme Corp', trigger: 'SECURITY_INCIDENT' },
    );
    const eventModel = buildReportModel(
      {
        id: 'aud_evt',
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.EVENT_DRIVEN],
        partyDetails: { purpose: 'MANAGEMENT_REQUEST', independenceNote: 'Independent IR.' },
        objectiveDetails: {
          EVENT_DRIVEN: {
            trigger: 'SECURITY_INCIDENT',
            triggerDate: '2026-04-02',
            deadline: '2026-04-16',
            triggerReference: 'INC-2026-0412',
            rootCause: 'Unrotated contractor CI token.',
            lessonsLearned: 'Migrate to OIDC federation.',
          },
        },
        auditee: { id: 'auditee_a', name: 'Acme Corp', isSelf: true },
        targets: [
          {
            id: 'target_ci',
            name: 'Acme CI/CD',
            type: TargetType.ORGANIZATION,
            environment: 'production',
          },
        ],
        templates: [eventTpl],
        scope: { inScope: ['CI/CD'], outOfScope: [] },
        publishedAt: '2026-04-14T10:00:00.000Z',
      },
      eventProfile,
      [],
      [],
      [],
      [],
      {
        referenceNow: '2026-04-14T10:00:00.000Z',
        eventDriven: {
          timeline: [
            {
              at: '2026-04-02T18:24:00.000Z',
              description: 'Anomalous CI token queried staging metadata.',
              source: 'CloudTrail',
              evidenceIds: [],
            },
          ],
        },
      },
      { id: 'org_acme', name: 'Acme Corp' },
    );

    for (const [label, candidateModel] of [
      ['internal-vulnerability', model],
      ['external-pentest-se', externalPentestModel],
      ['second-party-compliance', secondPartyModel],
      ['risk-assessment', riskModel],
      ['event-driven', eventModel],
    ] as const) {
      const fixtureSsr = renderToStaticMarkup(<ReportModelDocumentView model={candidateModel} />);
      expect(fixtureSsr, `${label} React SSR has ISO timestamp`).not.toMatch(
        /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/,
      );
      expect(fixtureSsr, `${label} React SSR has raw YYYY-MM-DD date`).not.toMatch(
        /\b\d{4}-\d{2}-\d{2}\b/,
      );
      for (const code of rawEnumTokens) {
        expect(fixtureSsr, `${label} React SSR leaked raw code ${code}`).not.toMatch(
          new RegExp(`\\b${code}\\b`),
        );
      }
    }
  });

  it('formats the event-driven page heading and dates on PublicSharedReportClient without mutating stored model.title', () => {
    const catalog = loadRealCatalog();
    const eventTpl = catalog.templates.find((t) => t.key === 'event-driven-review')!;
    const eventProfile = resolveProfile(
      catalog.auditProfiles,
      AuditParty.INTERNAL,
      [AuditObjective.EVENT_DRIVEN],
      { auditee: 'Acme Corp', trigger: 'SECURITY_INCIDENT' },
    );
    const eventModel = buildReportModel(
      {
        id: 'aud_shared_evt',
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.EVENT_DRIVEN],
        partyDetails: { purpose: 'MANAGEMENT_REQUEST', independenceNote: 'Independent IR.' },
        objectiveDetails: {
          EVENT_DRIVEN: {
            trigger: 'SECURITY_INCIDENT',
            triggerDate: '2026-12-20',
            deadline: '2026-12-27',
            triggerReference: 'INC-2026-991',
            rootCause: 'Unrotated contractor CI token.',
            lessonsLearned: 'Migrate to OIDC federation.',
          },
        },
        auditee: { id: 'auditee_a', name: 'Acme Corp', isSelf: true },
        targets: [
          {
            id: 'target_ci',
            name: 'Acme CI/CD',
            type: TargetType.ORGANIZATION,
            environment: 'production',
          },
        ],
        templates: [eventTpl],
        scope: { inScope: ['CI/CD'], outOfScope: [] },
        publishedAt: '2026-12-23T15:30:00.000Z',
      },
      eventProfile,
      [],
      [],
      [],
      [],
      {
        referenceNow: '2026-12-23T15:30:00.000Z',
        eventDriven: { timeline: [] },
      },
      { id: 'org_acme', name: 'Acme Corp' },
    );

    // Stored title remains unchanged for backward compatibility with older snapshots
    expect(eventModel.title).toBe('Event-Driven Security Review: SECURITY_INCIDENT at Acme Corp');

    const sharedReport: PublicSharedReportResponse = {
      reportId: 'snap_evt_1',
      version: 1,
      organizationName: 'Acme Corp',
      publishedAt: '2026-12-23T15:30:00.000Z',
      expiresAt: '2026-12-30T15:30:00.000Z',
      model: eventModel,
      markdown: toMarkdown(eventModel),
      markdownDownloadUrl: '/api/v1/share/tok/markdown',
      pdfDownloadUrl: '/api/v1/share/tok/pdf',
    };

    const html = renderToStaticMarkup(
      <PublicSharedReportClient appName="AuditDeck" sharedReport={sharedReport} />,
    );

    expect(html).toMatch(
      /<h1[^>]*>Event-Driven Security Review: Security Incident at Acme Corp<\/h1>/,
    );
    expect(html).not.toContain('SECURITY_INCIDENT');
    expect(html).toContain('Published 23 December 2026, 15:30 UTC');
    expect(html).toContain('Link expires <span>30 December 2026, 15:30 UTC</span>');
    expect(html).not.toMatch(/\b\d{4}-\d{2}-\d{2}\b/);

    const snapshotSummary = {
      id: 'snap_evt_1',
      auditId: 'aud_shared_evt',
      version: 1,
      publishedAt: '2026-12-23T15:30:00.000Z',
      publishedBy: { id: 'usr_lead_1', name: 'Lead Auditor' },
      pdfReady: true,
      markdownDownloadUrl: '/api/v1/reports/snap_evt_1/markdown',
      pdfDownloadUrl: '/api/v1/reports/snap_evt_1/pdf',
    };
    const portalDetail: ViewerPortalAuditDetailResponse = {
      audit: {
        id: 'aud_shared_evt',
        title: 'Acme CI Incident Review',
        status: 'PUBLISHED',
        party: AuditParty.INTERNAL,
        publishedAt: '2026-12-23T15:30:00.000Z',
        auditee: { id: 'auditee_a', name: 'Acme Corp', isSelf: true },
      },
      latestSnapshot: snapshotSummary,
      snapshots: [snapshotSummary],
      model: eventModel,
      markdown: toMarkdown(eventModel),
      actions: [],
      publicEvidence: [],
    };

    const portalHtml = renderToStaticMarkup(
      <ViewerPortalAuditDetailClient initialDetail={portalDetail} />,
    );
    expect(portalHtml).toMatch(
      /<h1[^>]*>Event-Driven Security Review: Security Incident at Acme Corp<\/h1>/,
    );
    expect(portalHtml).not.toContain('SECURITY_INCIDENT');
    expect(portalHtml).toContain('Published 23 December 2026, 15:30 UTC');
    expect(eventModel.title).toBe('Event-Driven Security Review: SECURITY_INCIDENT at Acme Corp');
  });

  it('renders Automated Scanning in ReportModelDocumentView engagement_overview with and without scan terms (Task 11.1 / FR-120)', () => {
    const catalog = loadRealCatalog();
    const wstgTemplate = catalog.templates.find((tpl) => tpl.key === 'owasp-wstg-4-2')!;
    const profile = resolveProfile(
      catalog.auditProfiles,
      AuditParty.INTERNAL,
      [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
      { targetTypes: [TargetType.WEBSITE] },
    );

    const baseAudit = {
      id: 'aud_pt_scan_doc_1',
      party: AuditParty.INTERNAL,
      objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
      partyDetails: {
        purpose: 'MANAGEMENT_REQUEST',
        independenceNote: 'Independent red team.',
      },
      objectiveDetails: {
        PENETRATION_SOCIAL_ENGINEERING: {
          testApproach: 'BLACK_BOX',
          rulesOfEngagement: {
            allowedTechniques: ['External web testing'],
            forbiddenTechniques: ['Volumetric DoS'],
            sourceIps: ['203.0.113.42'],
            emergencyStopContact: 'soc@example.test',
            dataHandling: 'Purge within 7 days.',
            signedBy: 'Hendrik van Dijk, CISO',
            signedDate: '2026-05-19',
            documentEvidenceId: 'ev_roe_scan_1',
          },
        },
      },
      auditee: { id: 'auditee_h', name: 'Helios Bank NV', isSelf: true },
      targets: [
        {
          id: 'target_h',
          name: 'Helios Portal',
          type: TargetType.WEBSITE,
          environment: 'staging',
        },
      ],
      templates: [wstgTemplate],
      scope: {
        inScope: ['https://staging.helios.example'],
        outOfScope: [],
        windowStart: '2026-05-20',
        windowEnd: '2026-05-22',
      },
      authorization: null,
      publishedAt: '2026-05-22T15:00:00.000Z',
    };

    const withoutScanHtml = renderToStaticMarkup(
      <ReportModelDocumentView
        model={buildReportModel(
          baseAudit,
          profile,
          [],
          [],
          [],
          [],
          {},
          { id: 'org_1', name: 'AuditDeck Org' },
        )}
      />,
    );
    expect(withoutScanHtml).toContain('Automated scanning is not permitted.');

    const withScanModel = buildReportModel(
      {
        ...baseAudit,
        objectiveDetails: {
          PENETRATION_SOCIAL_ENGINEERING: {
            ...baseAudit.objectiveDetails.PENETRATION_SOCIAL_ENGINEERING,
            rulesOfEngagement: {
              ...baseAudit.objectiveDetails.PENETRATION_SOCIAL_ENGINEERING.rulesOfEngagement,
              automatedScanning: {
                kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_ACTIVE'],
                maxRequestsPerSecond: 10,
                hours: {
                  timeZone: 'Europe/Amsterdam',
                  days: ['MON', 'TUE', 'WED', 'THU', 'FRI'],
                  from: '09:00',
                  to: '17:00',
                },
              },
            },
          },
        },
      },
      profile,
      [],
      [],
      [],
      [],
      {},
      { id: 'org_1', name: 'AuditDeck Org' },
    );
    const withScanHtml = renderToStaticMarkup(<ReportModelDocumentView model={withScanModel} />);
    expect(withScanHtml).toContain('Website active scan');
    expect(withScanHtml).toContain(
      'Sends attack-like requests and submits forms. This can create test records, send emails and slow the site down.',
    );
    expect(withScanHtml).toContain('Up to 10 requests per second');
    expect(withScanHtml).toContain('09:00 to 17:00 (Europe/Amsterdam)');
    expect(withScanHtml).not.toContain('WEBSITE_ACTIVE');
  });
});
