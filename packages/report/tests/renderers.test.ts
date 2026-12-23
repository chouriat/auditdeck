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

import { escapeHtml, toHtml, toMarkdown, toRulesOfEngagementHtml } from '../src/index.js';
import {
  buildAllReportFixtures,
  buildExternalIso27001ComplianceReportFixture,
  buildInternalVulnerabilityReportFixture,
  buildPentestRetestReportFixture,
  buildPentestWithSeReportFixture,
  buildReportModelFromFixture,
  getRealLoadedContent,
} from './fixtures/report-fixtures.js';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const goldenDir = path.join(testDir, '__golden__');

describe('packages/report — toMarkdown golden-file & format tests (PLAN 6.2, FR-60, FR-61, FR-102, FR-114)', () => {
  const fixtures = buildAllReportFixtures();

  it('covers all 7 fixture audits and exercises every ReportSectionKey across Markdown and HTML', () => {
    expect(fixtures).toHaveLength(7);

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

    expect(md).toContain('## Executive Summary');
    expect(md).toContain('## Engagement Scope & Rules of Engagement');
    expect(md).toContain('## Penetration Test Attack Narrative');
    expect(md).toContain('## Finding Details');
    expect(md).toContain('## Social Engineering Campaign Results (Aggregate Only)');
    expect(md).toContain(
      'Open, click, submit, and report rates use delivered messages as the denominator; delivery rate uses sent messages. Only aggregate counts are reported.',
    );
    expect(html).toContain('data-section="engagement_overview"');
    expect(html).toContain('data-section="attack_narrative"');
    expect(html).toContain('data-section="finding_details"');
    expect(html).toContain('data-section="social_engineering_results"');
  });

  it('places Executive Summary first, omits emergencyStopContact in JSON/HTML/Markdown, and renders retest_results + collapsed WSTG checks (FR-114)', () => {
    for (const fixture of [buildPentestWithSeReportFixture(), buildPentestRetestReportFixture()]) {
      const model = buildReportModelFromFixture(fixture);
      const json = JSON.stringify(model);
      const md = toMarkdown(model);
      const html = toHtml(model);

      // Never print emergencyStopContact anywhere (FR-114)
      for (const output of [json, md, html]) {
        expect(output).not.toContain('Helios SOC Duty Manager');
        expect(output).not.toContain('+31-20-555-0199');
        expect(output).not.toContain('emergencyStopContact');
      }

      // Executive Summary appears BEFORE profile sections, with summaryOverview before counts/register
      const mdExecIdx = md.indexOf('## Executive Summary');
      const mdScopeIdx = md.indexOf('## Engagement Scope & Rules of Engagement');
      const mdNarrativeIdx = md.indexOf('## Penetration Test Attack Narrative');
      const mdFindingDetailsIdx = md.indexOf('## Finding Details');
      const mdNextStepsIdx = md.indexOf('## Next Steps');
      expect(mdExecIdx).toBeGreaterThan(0);
      expect(mdExecIdx).toBeLessThan(mdScopeIdx);
      expect(mdScopeIdx).toBeLessThan(mdNarrativeIdx);
      expect(mdNarrativeIdx).toBeLessThan(mdFindingDetailsIdx);
      expect(mdFindingDetailsIdx).toBeLessThan(mdNextStepsIdx);
      expect(md).not.toContain('## Audit Summary');

      const htmlExecIdx = html.indexOf('id="executive-summary"');
      const htmlScopeIdx = html.indexOf('data-section="engagement_overview"');
      expect(htmlExecIdx).toBeGreaterThan(0);
      expect(htmlExecIdx).toBeLessThan(htmlScopeIdx);
      expect(html).toContain('<h2>Executive Summary</h2>');

      // Attack narrative renders as numbered story steps (<ol class="narrative-list">) rather than a 5-column table
      expect(html).toContain('<ol class="narrative-list">');

      // Print CSS rules for finding headers and wrapped proof blocks
      expect(html).toContain('.proof-block');
      expect(html).toContain('white-space: pre-wrap;');
      expect(html).toContain('.finding-detail-header');
      expect(html).toContain('page-break-after: avoid;');
    }

    const retestModel = buildReportModelFromFixture(buildPentestRetestReportFixture());
    const retestMd = toMarkdown(retestModel);
    const retestHtml = toHtml(retestModel);

    expect(retestMd.split('\n')[0]).toBe(
      '🔒 **Penetration Re-test Report for Helios Online Banking, Helios OpenBanking API**',
    );
    expect(retestMd).toContain('## Re-test Results');
    expect(retestMd).toContain('10 checks not repeated in this re-test');
    expect(retestMd).toContain('3 checks not repeated in this re-test');
    expect(retestMd).toContain('1 check not repeated in this re-test');
    expect(retestHtml).toContain('data-section="retest_results"');
    expect(retestHtml).toContain('10 checks not repeated in this re-test');
    expect(retestHtml).toContain('1 check not repeated in this re-test');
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

  it('renders finding with <script>, </pre>, and backtick fences in title, steps, and proof completely inert in HTML and Markdown (FR-114)', () => {
    const pt = buildPentestWithSeReportFixture();
    const hostilePayload =
      'Payload </pre><script>alert("pwn")</script><img src=x onerror=alert(1)> ```js\nalert(2)\n``` and ````html\n<svg onload=alert(3)>\n````';

    const model = buildReportModel(
      pt.audit,
      pt.profile,
      pt.items,
      [
        {
          id: 'f-hostile-1',
          code: 'PT-999',
          title: `DOM XSS via ${hostilePayload.replace(/\n/g, ' ')}`,
          description: `Observed reflection of ${hostilePayload}`,
          affectedAsset: 'https://portal.example.test/search?q=<script>alert(1)</script>',
          affectedLocations: [
            {
              url: 'https://portal.example.test/search?q=</pre><script>alert(1)</script>',
              method: 'GET',
              parameter: 'q`<script>',
            },
          ],
          areaKey: 'AC',
          linkedItemIds: [pt.items[0]!.id!],
          likelihood: 4,
          impact: 5,
          cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
          cvssScore: 8.6,
          cweId: 'CWE-79',
          classification: 'MAJOR_NONCONFORMITY',
          stepsToReproduce: `1. Send payload:\n${hostilePayload}\n2. Observe response.`,
          proofRequest: `GET /search?q=</pre><script>alert(1)</script> HTTP/1.1\nHost: portal.example.test\nAuthorization: Bearer secret-live-token\nX-Fence: \`\`\`\`\n`,
          proofResponse: `HTTP/1.1 200 OK\nContent-Type: text/html\n\n<div>${hostilePayload}</div>`,
          remediation:
            'Contextually encode output and enforce strict CSP </pre><script>no()</script>.',
          references: ['https://owasp.org/xss?<script>alert(1)</script>'],
          status: FindingStatus.OPEN,
          manuallyVerified: true,
        },
      ],
      [],
      [],
      pt.moduleData,
      pt.org,
    );

    const html = toHtml(model, { cspNonce: 'pentest-nonce-1' });
    const md = toMarkdown(model);

    // HTML checks: zero executable tags, balanced <pre class="proof-block">...</pre>, zero external attributes, secret redacted
    expect(html).not.toContain('<script');
    expect(html).not.toContain('<img');
    expect(html).not.toContain('<svg');
    expect(html).not.toContain('secret-live-token');
    expect(html).toContain('Authorization: [redacted]');
    const openPreCount = (html.match(/<pre\b/gi) ?? []).length;
    const closePreCount = (html.match(/<\/pre>/gi) ?? []).length;
    expect(openPreCount).toBe(3); // stepsToReproduce + proofRequest + proofResponse
    expect(closePreCount).toBe(3);
    expect(html).toContain('&lt;/pre&gt;&lt;script&gt;alert(&quot;pwn&quot;)&lt;/script&gt;');

    const openingTags = html.match(/<[a-z][^>]*>/gi) ?? [];
    for (const tag of openingTags) {
      expect(tag).not.toMatch(/\b(?:src|href|onerror|onload|onmouseover)\s*=/i);
    }

    // Markdown checks: outer fence uses >= 5 backticks (longer than the 4-backtick run in content),
    // inline HTML tags outside fences are escaped as &lt;script / &lt;/pre, and secret is redacted
    expect(md).not.toContain('secret-live-token');
    expect(md).toContain('Authorization: [redacted]');
    expect(md).toContain('`````text');
    expect(md).toContain('`````http');

    // Strip fenced code blocks and matched CommonMark inline code spans, then verify zero raw `<script`, `</pre`, `<img`, `<svg` remain in Markdown prose/headings/tables
    const mdOutsideCode = md
      .replace(/(`{3,})[^\n]*\n[\s\S]*?\n\1/g, '')
      .replace(/(?<!\\)(`+)([^\n]*?)(?<!\\)\1/g, '');
    expect(mdOutsideCode).not.toMatch(/<(?:script|img|svg)\b/i);
    expect(mdOutsideCode).not.toMatch(/<\/pre>/i);
    expect(mdOutsideCode).toContain('&lt;/pre>&lt;script>alert("pwn")&lt;/script>');
  });

  it('renders an older stored ReportModel snapshot without new Task 10.5 fields cleanly in HTML and Markdown', () => {
    const legacyBase = buildReportModelFromFixture(buildInternalVulnerabilityReportFixture());
    const legacySnapshotJson = JSON.parse(JSON.stringify(legacyBase)) as Record<string, unknown>;
    delete legacySnapshotJson['summaryPosition'];

    const legacyModel = legacySnapshotJson as unknown as ReportModel;
    const html = toHtml(legacyModel);
    const md = toMarkdown(legacyModel);

    expect(html).toContain('<h2>Audit Summary</h2>');
    expect(md).toContain('## Audit Summary');
    // Audit Summary remains AFTER profile sections on legacy snapshots
    expect(md.indexOf('## Audit Checklists')).toBeLessThan(md.indexOf('## Audit Summary'));
    expect(html.indexOf('data-section="area_checklists"')).toBeLessThan(
      html.indexOf('id="audit-summary"'),
    );
  });

  it('renders printable Rules of engagement HTML for signature with CSP nonce, full HTML escaping, and zero external assets (Task 10.2 / FR-111)', () => {
    const xssTechnique = `<script>alert("roe")</script><img src=x onerror=alert(1)>`;
    const html = toRulesOfEngagementHtml(
      {
        organizationName: 'RedTeam Labs',
        clientName: 'Acme Payments Ltd',
        auditTitle: 'Q4 Customer Portal Penetration Test',
        leadName: 'Alex Lead',
        leadEmail: 'alex@redteam.example',
        clientContacts: [
          {
            name: 'Claire Moreau',
            role: 'CISO',
            email: 'claire@acme.example',
          },
        ],
        authorization: {
          name: 'Dana Director',
          role: 'VP Security',
          date: '2026-12-16',
        },
        targets: [
          {
            name: 'Customer Portal API',
            type: TargetType.WEB_API,
            environment: 'staging',
            identifiers: ['https://api.portal.acme.example'],
          },
        ],
        scope: {
          inScope: ['https://api.portal.acme.example'],
          outOfScope: ['https://status.acme.example'],
          windowStart: '2026-12-22',
          windowEnd: '2026-12-29',
        },
        testApproach: 'GREY_BOX',
        rulesOfEngagement: {
          allowedTechniques: ['Authenticated OWASP WSTG testing', xssTechnique],
          forbiddenTechniques: ['Volumetric DoS'],
          testingWindows: 'Weekdays 09:00-17:00 UTC',
          sourceIps: ['198.51.100.24/32'],
          emergencyStopContact: 'SOC Duty Lead (+1-555-0199)',
          dataHandling: 'Purge captured tokens and screenshots within 7 days.',
          thirdPartyPermission: 'Cloud provider authorization #CP-2026-77',
          stopConditions: 'Stop immediately on 5xx error spike or SOC request.',
          signedBy: 'Dana Director, VP Security',
          signedDate: '2026-12-17',
          documentEvidenceId: 'ev_roe_01',
        },
      },
      { cspNonce: 'roe-nonce-"42"' },
    );

    expect(html).toContain('<h1>Rules of engagement, for signature</h1>');
    expect(html).toContain('nonce="roe-nonce-&quot;42&quot;"');
    expect(html).toContain('RedTeam Labs');
    expect(html).toContain('Acme Payments Ltd');
    expect(html).toContain('Customer Portal API');
    expect(html).toContain('22 December 2026');
    expect(html).toContain('29 December 2026');
    expect(html).toContain('Grey-box');
    expect(html).toContain('198.51.100.24/32');
    expect(html).toContain('SOC Duty Lead (+1-555-0199)');
    expect(html).toContain('Cloud provider authorization #CP-2026-77');
    expect(html).toContain('Stop immediately on 5xx error spike or SOC request.');
    expect(html).toContain('Client signature');
    expect(html).toContain('Dana Director, VP Security');
    // Client signing date must always print a blank line rather than repeating a prior signedDate
    expect(html).not.toContain('2026-12-17');
    expect(html).toContain('Test lead signature');

    // Escaped technique payload and zero external assets
    expect(html).not.toContain('<script');
    expect(html).not.toContain('<img');
    expect(html).toContain('&lt;script&gt;alert(&quot;roe&quot;)&lt;/script&gt;');
    expect(html).not.toMatch(/<link\b/i);
    const openingTags = html.match(/<[a-z][^>]*>/gi) ?? [];
    for (const tag of openingTags) {
      expect(tag).not.toMatch(/\b(?:src|href|onerror|onload|onmouseover)\s*=/i);
    }
    expect(html).not.toMatch(/@import\b/i);
    expect(html).not.toMatch(/url\s*\(/i);
  });

  it('renders proposed Rules of engagement HTML with banner, blank signature lines, CSP nonce, and HTML escaping', () => {
    const html = toRulesOfEngagementHtml(
      {
        organizationName: 'RedTeam Labs',
        clientName: 'Acme Payments Ltd',
        auditTitle: 'Q4 Customer Portal Penetration Test',
        leadName: 'Alex Lead',
        leadEmail: 'alex@redteam.example',
        targets: [
          {
            name: 'Customer Portal API',
            type: TargetType.WEB_API,
            environment: 'staging',
            identifiers: ['https://api.portal.acme.example'],
          },
        ],
        scope: {
          inScope: ['https://api.portal.acme.example', '<script>alert("scope")</script>'],
          outOfScope: [],
          windowStart: '2026-12-17T08:30:00.000Z',
          windowEnd: '2026-12-31',
        },
        testApproach: 'GREY_BOX',
        proposed: true,
        rulesOfEngagement: {
          allowedTechniques: ['Authenticated OWASP WSTG testing'],
          forbiddenTechniques: ['Volumetric DoS'],
          sourceIps: ['198.51.100.24/32'],
          emergencyStopContact: 'SOC Duty Lead (+1-555-0199)',
          dataHandling: 'Purge within 7 days <script>alert("dh")</script>',
          signedBy: 'Prior Signer Should Not Appear',
          signedDate: '2026-12-15',
          documentEvidenceId: 'ev_old_01',
        },
      },
      { cspNonce: 'proposed-nonce-99' },
    );

    expect(html).toContain('Proposed terms, not in force until signed');
    expect(html).toContain('nonce="proposed-nonce-99"');
    expect(html).toContain('17 December 2026, 08:30 UTC');
    expect(html).toContain('31 December 2026');
    expect(html).not.toContain('2026-12-17T08:30:00.000Z');
    expect(html).not.toContain('Prior Signer Should Not Appear');
    expect(html).not.toContain('2026-12-15');
    expect(html).toContain(
      '<strong>Name and title:</strong> <span class="muted">______________________________</span>',
    );
    expect(html).toContain(
      '<strong>Date:</strong> <span class="muted">______________________________</span>',
    );
    expect(html).not.toContain('<script');
    expect(html).toContain('&lt;script&gt;alert(&quot;scope&quot;)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(&quot;dh&quot;)&lt;/script&gt;');
  });
});
