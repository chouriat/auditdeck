import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import {
  AuditObjective,
  AuditParty,
  buildReportModel,
  FindingStatus,
  ItemResult,
  ReportSectionKeyValues,
  resolveProfile,
  TargetType,
  type ReportModel,
  type ReportSectionKey,
} from '@auditdeck/core';

import { escapeHtml, toHtml, toMarkdown } from '../src/index.js';
import {
  buildAllReportFixtures,
  buildExternalIso27001ComplianceReportFixture,
  buildInternalVulnerabilityReportFixture,
  buildPentestWithSeReportFixture,
  buildReportModelFromFixture,
  getRealLoadedContent,
} from './fixtures/report-fixtures.js';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const goldenDir = path.join(testDir, '__golden__');

describe('packages/report — toMarkdown golden-file & format tests (PLAN 6.2, FR-60, FR-61, FR-102)', () => {
  const fixtures = buildAllReportFixtures();

  it('covers all 6 PLAN 1.7 fixture audits and exercises every ReportSectionKey across Markdown and HTML', () => {
    expect(fixtures).toHaveLength(6);

    const renderedKeys = new Set<ReportSectionKey>();
    for (const fixture of fixtures) {
      const model = buildReportModelFromFixture(fixture);
      for (const section of model.sections) {
        renderedKeys.add(section.key);
      }

      const md = toMarkdown(model);
      const html = toHtml(model);

      expect(md.length).toBeGreaterThan(200);
      expect(html).toContain('<!DOCTYPE html>');
      expect(html).toContain('@media print');
      expect(html).toContain('@page');
      // Checklists block must appear exactly once in every profile report (FR-61, FR-102)
      expect(md.match(/^## Audit Checklists$/gm)).toHaveLength(1);
      expect(html.match(/data-section="area_checklists"/g)).toHaveLength(1);
    }

    expect(Array.from(renderedKeys).sort()).toEqual([...ReportSectionKeyValues].sort());
  });

  for (const fixture of fixtures) {
    it(`matches committed golden Markdown output for "${fixture.key}" (${fixture.description})`, () => {
      const model = buildReportModelFromFixture(fixture);
      const actualMarkdown = toMarkdown(model);
      const goldenPath = path.join(goldenDir, `${fixture.key}.md`);

      expect(existsSync(goldenPath), `Missing golden file: ${goldenPath}`).toBe(true);
      const expectedMarkdown = readFileSync(goldenPath, 'utf8');
      expect(actualMarkdown).toBe(expectedMarkdown);
    });
  }

  it('begins internal vulnerability website audit Markdown with "🔒 **Website Security Audit Checklist for" and renders all 5 item icons', () => {
    const model = buildReportModelFromFixture(buildInternalVulnerabilityReportFixture());
    const md = toMarkdown(model);

    expect(md.startsWith('🔒 **Website Security Audit Checklist for')).toBe(true);
    expect(md.split('\n')[0]).toBe(
      '🔒 **Website Security Audit Checklist for Acme Customer Portal**',
    );

    // All 5 FR-61 icons appear in checklist lines
    for (const icon of ['✅', '❌', '⚠️', '➖', '⬜'] as const) {
      expect(md).toContain(`- ${icon} **`);
    }

    // Required FR-61 sections
    expect(md).toContain('## Audit Summary');
    expect(md).toContain('### Most Critical Vulnerabilities');
    expect(md).toContain('### Key Recommendations');
    expect(md).toContain('### Risk Assessment Matrix (Open Findings, 5×5)');
    expect(md).toContain('## Next Steps');
    expect(md).toContain('## Appendix');

    // Internal-only finding F-007 and FALSE_POSITIVE F-008 never leak into rendered output
    expect(md).not.toContain('F-007');
    expect(md).not.toContain('F-008');
    expect(md).not.toContain('internal-waf-rule-42');
  });

  it('renders external ISO 27001 compliance report with opinion, conformity classification counts, and control conformity table', () => {
    const model = buildReportModelFromFixture(buildExternalIso27001ComplianceReportFixture());
    const md = toMarkdown(model);
    const html = toHtml(model);

    // Opinion block (PLAN 6.2 Verify)
    expect(md).toContain('## Audit Opinion & Conformity Summary');
    expect(md).toContain('**Conforms with Exceptions** (`CONFORMS_WITH_EXCEPTIONS`)');
    expect(md).toContain('Major Nonconformity (`MAJOR_NONCONFORMITY`)');
    expect(md).toContain('Minor Nonconformity (`MINOR_NONCONFORMITY`)');

    // Control conformity table (PLAN 6.2 Verify)
    expect(md).toContain('## Control Conformity Table');
    expect(md).toContain('ISO/IEC 27001:2022 (`ISO27001-2022`)');
    expect(md).toContain(
      '| Control ID | Control Title | Derived Status | Override | Effective Status | Mapped Items | Justification |',
    );
    expect(md).toContain('`A.5.1`');
    expect(md).toContain('`A.5.15`');

    // HTML parity
    expect(html).toContain('data-section="opinion"');
    expect(html).toContain('CONFORMS_WITH_EXCEPTIONS');
    expect(html).toContain('data-section="control_conformity"');
    expect(html).toContain('<code>A.5.1</code>');
    expect(html).toContain('<code>A.5.15</code>');
  });

  it('renders aggregate-only social engineering rates and footnote with zero individual identities', () => {
    const model = buildReportModelFromFixture(buildPentestWithSeReportFixture());
    const md = toMarkdown(model);
    const html = toHtml(model);

    expect(md).toContain('## Penetration Test Attack Narrative');
    expect(md).toContain('## Social Engineering Campaign Results (Aggregate Only)');
    expect(md).toContain(
      'Open, click, submit, and report rates use delivered messages as the denominator; delivery rate uses sent messages. Only aggregate counts are reported.',
    );
    expect(html).toContain('data-section="social_engineering_results"');
  });
});

describe('packages/report — toHtml security, print CSS & zero-external-asset guarantees (NFR-1)', () => {
  it('escapes untrusted XSS payloads across title, notes, findings, actions, and authorization fields and loads zero external assets', () => {
    const content = getRealLoadedContent();
    const webTemplate = content.templates.find((t) => t.key === 'web-app-security-audit')!;
    const profile = resolveProfile(content.auditProfiles, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);

    const xssPayload = '<script>alert("xss")</script><img src=x onerror=alert(1)>';
    const model: ReportModel = buildReportModel(
      {
        id: 'audit-xss-001',
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        auditee: { id: 'auditee-1', name: `Acme & Co ${xssPayload}`, isSelf: true },
        targets: [
          {
            id: 'target-1',
            name: `Portal ${xssPayload}`,
            type: TargetType.WEBSITE,
            environment: `prod" onmouseover="evil()`,
          },
        ],
        templates: [webTemplate],
        scope: {
          inScope: [`portal.example.test/${xssPayload}`],
          outOfScope: [`admin.example.test/${xssPayload}`],
        },
        authorization: {
          name: `Alice ${xssPayload}`,
          role: `CISO & VP <sec>`,
          date: '2026-04-01',
        },
        methodology: `OWASP WSTG ${xssPayload}`,
        toolsUsed: [`ZAP ${xssPayload}`],
        publishedAt: '2026-04-15T10:00:00.000Z',
      },
      profile,
      [
        {
          id: 'item-1',
          templateKey: webTemplate.key,
          areaKey: 'IG',
          itemKey: 'IG-01',
          title: `Authorization check ${xssPayload}`,
          result: ItemResult.FAIL,
          notes: `Observed raw tag ${xssPayload}`,
          sortOrder: 1,
        },
      ],
      [
        {
          id: 'finding-1',
          code: 'F-001',
          title: `Reflected payload ${xssPayload}`,
          description: `Payload echoed ${xssPayload}`,
          areaKey: 'IG',
          linkedItemKeys: ['IG-01'],
          likelihood: 4,
          impact: 4,
          remediation: `Encode output ${xssPayload}`,
          status: FindingStatus.OPEN,
          manuallyVerified: true,
        },
      ],
      [
        {
          id: 'act-1',
          title: `Fix XSS ${xssPayload}`,
          description: `Patch template ${xssPayload}`,
          linkedFindingIds: ['finding-1'],
          ownerName: `Bob ${xssPayload}`,
          dueDate: '2026-05-01',
          resources: `1 dev ${xssPayload}`,
          status: 'TODO',
        },
      ],
      [],
      {},
      { id: 'org-1', name: `Org ${xssPayload}` },
    );

    const html = toHtml(model, { cspNonce: 'nonce-abc"123' });

    // 1. No executable <script> or unescaped <img> tag anywhere in output
    expect(html).not.toContain('<script');
    expect(html).not.toContain('<img');
    expect(html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    expect(html).toContain('nonce="nonce-abc&quot;123"');

    // 2. Zero external assets: no <link>, no <script>, no src=/href= on any HTML tag, no @import/url()
    expect(html).not.toMatch(/<link\b/i);
    const openingTags = html.match(/<[a-z][^>]*>/gi) ?? [];
    expect(openingTags.length).toBeGreaterThan(20);
    for (const tag of openingTags) {
      expect(tag).not.toMatch(/\b(?:src|href|onerror|onload|onmouseover)\s*=/i);
    }
    expect(html).not.toMatch(/@import\b/i);
    expect(html).not.toMatch(/url\s*\(/i);

    expect(escapeHtml(`& < > " '`)).toBe('&amp; &lt; &gt; &quot; &#39;');
  });
});
