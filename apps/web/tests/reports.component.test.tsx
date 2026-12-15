import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import { type AuditReportPreviewResponse } from '@auditdeck/api-client';
import {
  AuditObjective,
  AuditParty,
  buildReportModel,
  ControlStatus,
  FindingClassification,
  FindingStatus,
  ItemResult,
  loadContent,
  resolveProfile,
  TargetType,
} from '@auditdeck/core';

import { ReportWorkspacePanel } from '../src/components/audits/workspace/ReportWorkspacePanel';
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
    expect(html).toContain('CONFORMS_WITH_EXCEPTIONS');
    expect(html).toContain('data-testid="report-section-control_conformity"');
    expect(html).toContain('A.5.1');
  });
});
