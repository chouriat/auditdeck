import { describe, expect, it } from 'vitest';

import {
  AuditObjective,
  AuditParty,
  AuditStatus,
  buildReportModel,
  ControlStatus,
  DeadlineStatus,
  FindingStatus,
  ItemResult,
  itemResultIcon,
  NO_APPLICABLE_ITEMS_LABEL,
  publishBlockers,
  REPORT_SECTION_ORDER,
  REPORT_TITLE_ICON,
  ReportSectionKeyValues,
  resolveProfile,
  RetestOutcome,
  SE_RATES_FOOTNOTE,
  SeCampaignType,
  TargetType,
  toOneLineNote,
  validateAuditDetails,
  type ReportSectionKey,
  type RiskMatrix,
} from '../src/index.js';
import {
  buildAllReportFixtures,
  buildExternalIso27001ComplianceReportFixture,
  buildIncidentDrivenReviewReportFixture,
  buildInternalVulnerabilityReportFixture,
  buildPentestRetestReportFixture,
  buildPentestWithSeReportFixture,
  buildReportModelFromFixture,
  buildRiskAssessmentReportFixture,
  buildSecondPartyVendorReportFixture,
  getRealLoadedContent,
} from './fixtures/report-fixtures.js';

function sumMatrix(matrix: RiskMatrix): number {
  return matrix.reduce((sum, row) => sum + row.reduce((rSum, cell) => rSum + cell, 0), 0);
}

function assertDeepFrozen(value: unknown, pathLabel = 'model'): void {
  if (value === null || typeof value !== 'object') {
    return;
  }
  expect(Object.isFrozen(value), `${pathLabel} should be frozen`).toBe(true);
  if (Array.isArray(value)) {
    value.forEach((item, idx) => assertDeepFrozen(item, `${pathLabel}[${idx}]`));
    return;
  }
  for (const [key, child] of Object.entries(value)) {
    assertDeepFrozen(child, `${pathLabel}.${key}`);
  }
}

describe('itemResultIcon and toOneLineNote helpers', () => {
  it('maps every ItemResult to its SPEC FR-61 report icon and rejects invalid values', () => {
    expect(itemResultIcon(ItemResult.PASS)).toBe('✅');
    expect(itemResultIcon(ItemResult.FAIL)).toBe('❌');
    expect(itemResultIcon(ItemResult.PARTIAL)).toBe('⚠️');
    expect(itemResultIcon(ItemResult.NA)).toBe('➖');
    expect(itemResultIcon(ItemResult.NOT_STARTED)).toBe('⬜');
    expect(itemResultIcon(ItemResult.NEEDS_REVIEW)).toBe('⬜');

    expect(() => itemResultIcon('INVALID' as ItemResult)).toThrow(RangeError);
  });

  it('collapses multi-line whitespace into a single line and truncates overly long notes', () => {
    expect(toOneLineNote(null)).toBeNull();
    expect(toOneLineNote(undefined)).toBeNull();
    expect(toOneLineNote('   \n\t  ')).toBeNull();
    expect(toOneLineNote('Line one\n  Line two\r\n\tLine three')).toBe(
      'Line one Line two Line three',
    );

    const longNote = 'A'.repeat(550);
    const collapsed = toOneLineNote(longNote);
    expect(collapsed).not.toBeNull();
    expect(collapsed!.length).toBe(500);
    expect(collapsed!.endsWith('…')).toBe(true);
  });
});

describe('buildReportModel — six PLAN 1.7 fixture audits', () => {
  const fixtures = buildAllReportFixtures();

  it('exercises all 7 fixture profiles, passes publish gates, and covers all 21 ReportSectionKeys', () => {
    expect(fixtures.map((f) => f.key)).toEqual([
      'internal-vulnerability',
      'external-iso27001-compliance',
      'second-party-vendor',
      'pentest-with-se',
      'pentest-retest',
      'risk-assessment',
      'incident-driven-review',
    ]);

    const coveredSectionKeys = new Set<ReportSectionKey>();

    for (const fixture of fixtures) {
      // Every fixture's partyDetails and objectiveDetails validate cleanly against its resolved profile
      const detailsValidation = validateAuditDetails(
        fixture.profile,
        fixture.audit.partyDetails,
        fixture.audit.objectiveDetails,
      );
      expect(detailsValidation, `validateAuditDetails for ${fixture.key}`).toEqual({
        valid: true,
        errors: [],
        fieldErrors: {},
      });

      // Every fixture satisfies publishBlockers when wired into Task 1.4's publish gate
      const controlStatuses = (fixture.moduleData.compliance?.frameworks ?? []).flatMap((fw) =>
        fw.controls.map((c) => ({
          controlId: `${fw.key}/${c.controlId}`,
          derivedStatus: c.derivedStatus,
          overrideStatus: c.overrideStatus ?? null,
          overrideJustification: c.overrideJustification ?? null,
        })),
      );
      const seCampaigns = (fixture.moduleData.pentest?.seCampaigns ?? []).map((c) => ({
        type: c.type,
        approval: {
          name: 'HR & Legal Approval Committee',
          role: 'CHRO & General Counsel',
          date: '2026-03-24',
          evidenceId: 'ev-pt-roe',
        },
        metrics: c.metrics,
      }));
      const riskEntries = (fixture.moduleData.riskAssessment?.riskEntries ?? []).map((r) => ({
        code: r.code,
        inherentLikelihood: r.inherentLikelihood,
        inherentImpact: r.inherentImpact,
        residualLikelihood: r.residualLikelihood,
        residualImpact: r.residualImpact,
        treatment: r.treatment ?? null,
        acceptedById: r.acceptedByName ? 'user-maya-lin' : null,
        acceptedByRole: r.acceptedByName ? ('OWNER' as const) : null,
        acceptedByExternal: r.acceptedByExternal ?? null,
        acceptedAt: r.acceptedAt ?? null,
      }));

      const blockers = publishBlockers(
        {
          status: AuditStatus.IN_REVIEW,
          partyDetails: fixture.audit.partyDetails,
          objectiveDetails: fixture.audit.objectiveDetails,
          scope: fixture.audit.scope ?? null,
          authorization: fixture.audit.authorization ?? null,
          opinion: fixture.audit.opinion
            ? {
                value: fixture.audit.opinion.value,
                statement: fixture.audit.opinion.statement,
                ...(fixture.audit.opinion.decidedById
                  ? { decidedById: fixture.audit.opinion.decidedById }
                  : {}),
                ...(fixture.audit.opinion.decidedAt
                  ? { decidedAt: fixture.audit.opinion.decidedAt }
                  : {}),
              }
            : null,
        },
        fixture.profile,
        {
          findings: fixture.findings.map((f) => ({
            ...f,
            hasReproSteps:
              typeof f.stepsToReproduce === 'string' && f.stepsToReproduce.trim().length > 0,
          })),
          controlStatuses,
          seCampaigns,
          riskEntries,
          ...(fixture.moduleData.retestItems
            ? {
                retestItems: fixture.moduleData.retestItems.map((item, idx) => ({
                  id: `ri-${idx}`,
                  code: item.code,
                  outcome: item.outcome,
                })),
              }
            : {}),
        },
      );
      expect(blockers, `publishBlockers for ${fixture.key}`).toEqual([]);

      const model = buildReportModelFromFixture(fixture);

      // Plain JSON snapshot round-trip & deep immutability
      expect(JSON.parse(JSON.stringify(model))).toEqual(model);
      assertDeepFrozen(model);

      // Title & lock icon invariants (FR-61, FR-102)
      expect(model.schemaVersion).toBe(1);
      expect(model.icon).toBe(REPORT_TITLE_ICON);
      expect(model.title.startsWith(REPORT_TITLE_ICON)).toBe(false);
      expect(model.heading).toBe(`${REPORT_TITLE_ICON} ${model.title}`);

      // Profile sections strictly follow canonical REPORT_SECTION_ORDER (FR-102)
      const sectionKeys = model.sections.map((s) => s.key);
      const ranks = sectionKeys.map((k) => REPORT_SECTION_ORDER.indexOf(k));
      for (let i = 1; i < ranks.length; i += 1) {
        expect(ranks[i]!).toBeGreaterThan(ranks[i - 1]!);
      }

      for (const key of sectionKeys) {
        coveredSectionKeys.add(key);
      }
    }

    expect(coveredSectionKeys).toEqual(new Set(ReportSectionKeyValues));
  });

  it('matches snapshot for 1. internal vulnerability audit (original format)', () => {
    const fixture = buildInternalVulnerabilityReportFixture();
    const model = buildReportModelFromFixture(fixture);

    expect(model.heading).toBe('🔒 Website Security Audit Checklist for Acme Customer Portal');
    expect(model.sections.map((s) => s.key)).toEqual([
      'internal_readiness',
      'area_checklists',
      'scan_coverage',
    ]);

    // Verify all 5 checkbox icons appear across checklist items
    const allItems = model.checklists.templates.flatMap((t) => t.areas.flatMap((a) => a.items));
    expect(new Set(allItems.map((i) => i.icon))).toEqual(new Set(['✅', '❌', '⚠️', '➖', '⬜']));
    expect(allItems.find((i) => i.itemKey === 'IG-01')?.note).toBe(
      'Signed scope & test window confirmed with VP Engineering on 2026-04-01.',
    );
    expect(allItems.find((i) => i.itemKey === 'CUST-01')?.isCustom).toBe(true);

    // 6 reportable findings (F-007 internalOnly & F-008 FALSE_POSITIVE stripped), top 5 cap, 5 open in risk matrix
    expect(model.summary.totalFindings).toBe(6);
    expect(model.summary.openFindings).toBe(5);
    expect(model.summary.topFindings.map((f) => f.code)).toEqual([
      'F-001',
      'F-002',
      'F-003',
      'F-004',
      'F-005',
    ]);
    expect(sumMatrix(model.summary.riskMatrix)).toBe(5);
    expect(model.summary.riskMatrix[4]?.[4]).toBe(1); // F-001 (5x5)
    expect(model.summary.findings.map((f) => f.code)).not.toContain('F-007');
    expect(model.summary.findings.map((f) => f.code)).not.toContain('F-008');

    // Internal-only action & internal-only evidence excluded
    expect(model.nextSteps.actions.some((a) => a.title.includes('honey-token'))).toBe(false);
    expect(model.appendix.evidenceIndex.map((e) => e.id)).toEqual(['ev-vuln-auth', 'ev-vuln-sqli']);

    expect(model).toMatchSnapshot();
  });

  it('matches snapshot for 2. external ISO 27001 compliance audit', () => {
    const fixture = buildExternalIso27001ComplianceReportFixture();
    const model = buildReportModelFromFixture(fixture);

    expect(model.heading).toBe(
      '🔒 Compliance Audit Report: ISO/IEC 27001:2022 for Nimbus Cloud SAS',
    );
    expect(model.sections.map((s) => s.key)).toEqual([
      'assessor_statement',
      'opinion',
      'control_conformity',
      'framework_coverage',
      'evidence_request_status',
    ]);
    expect(model.cover.periodUnderReview).toEqual({
      start: '2025-04-01',
      end: '2026-03-31',
    });
    expect(model.cover.assessor?.firm).toBe('Veritas Assurance LLP');

    const opinionSection = model.sections.find((s) => s.key === 'opinion');
    expect(opinionSection?.opinion?.value).toBe('CONFORMS_WITH_EXCEPTIONS');
    expect(opinionSection?.classificationCounts).toEqual({
      MAJOR_NONCONFORMITY: 0,
      MINOR_NONCONFORMITY: 2,
      OBSERVATION: 1,
      OPPORTUNITY_FOR_IMPROVEMENT: 0,
    });

    const conformitySection = model.sections.find((s) => s.key === 'control_conformity');
    const overrideCtrl = conformitySection?.frameworks[0]?.controls.find(
      (c) => c.controlId === 'A.5.15',
    );
    expect(overrideCtrl?.derivedStatus).toBe(ControlStatus.NOT_COVERED);
    expect(overrideCtrl?.overrideStatus).toBe(ControlStatus.MET);
    expect(overrideCtrl?.effectiveStatus).toBe(ControlStatus.MET);
    expect(overrideCtrl?.overrideJustification).toContain('ISMS-POL-04');

    expect(model).toMatchSnapshot();
  });

  it('matches snapshot for 3. second-party vendor audit', () => {
    const fixture = buildSecondPartyVendorReportFixture();
    const model = buildReportModelFromFixture(fixture);

    expect(model.sections.map((s) => s.key)).toEqual([
      'contract_requirements',
      'control_conformity',
      'framework_coverage',
      'corrective_action_plan',
      'evidence_request_status',
    ]);
    expect(model.cover.contractReference).toBe('MSA-2025-PF-019 / DPA Annex B');

    const capSection = model.sections.find((s) => s.key === 'corrective_action_plan');
    expect(capSection?.deadlineDays).toBe(30);
    expect(capSection?.plans.map((p) => p.findingCode)).toEqual(['VF-001', 'VF-002']);

    expect(model).toMatchSnapshot();
  });

  it('matches snapshot for 4. pentest with SE campaign', () => {
    const fixture = buildPentestWithSeReportFixture();
    const model = buildReportModelFromFixture(fixture);

    expect(model.heading).toBe(
      '🔒 Penetration Test Report for Helios Online Banking, Helios OpenBanking API, Helios Operations Staff',
    );
    expect(model.summaryPosition).toBe('FIRST');
    expect(model.sections.map((s) => s.key)).toEqual([
      'assessor_statement',
      'opinion',
      'engagement_overview',
      'attack_narrative',
      'finding_details',
      'social_engineering_results',
      'area_checklists',
    ]);

    // Never include emergencyStopContact anywhere in the JSON model (FR-114)
    const serialized = JSON.stringify(model);
    expect(serialized).not.toContain('Helios SOC Duty Manager');
    expect(serialized).not.toContain('+31-20-555-0199');
    expect(serialized).not.toContain('emergencyStopContact');

    const overview = model.sections.find((s) => s.key === 'engagement_overview');
    expect(overview?.testApproach).toBe('GREY_BOX');
    expect(overview?.signedBy).toBe('Hendrik van Dijk, CISO');
    expect(overview?.thirdPartyPermission).toBe(
      'Cloud hosting provider pentest authorization #NL-2026-4418',
    );
    expect(overview?.stopConditions).toContain('staging 5xx rate exceeds 2%');

    const narrative = model.sections.find((s) => s.key === 'attack_narrative');
    expect(narrative?.steps.map((s) => s.order)).toEqual([1, 2, 3]);
    // Step 2 referenced both public 'ev-pt-oauth-trace' and internalOnly 'ev-pt-internal-raw'
    expect(narrative?.steps[1]?.evidenceIds).toEqual(['ev-pt-oauth-trace']);
    expect(narrative?.steps[1]?.evidenceFileNames).toEqual([
      'oauth-refresh-scope-escalation-redacted.txt',
    ]);

    const findingDetails = model.sections.find((s) => s.key === 'finding_details');
    expect(findingDetails?.findings.map((f) => f.code)).toEqual(['PT-001', 'PT-002', 'PT-003']);
    expect(findingDetails?.findings[0]?.cweId).toBe('CWE-269');
    expect(findingDetails?.findings[0]?.cvssSeverity).toBe('HIGH');
    expect(findingDetails?.findings[0]?.affectedLocations).toEqual([
      {
        url: 'https://api-staging.helios.example/oauth/token',
        method: 'POST',
        parameter: 'scope',
      },
    ]);
    expect(findingDetails?.findings[0]?.evidenceFileNames).toEqual([
      'oauth-refresh-scope-escalation-redacted.txt',
    ]);

    const seResults = model.sections.find((s) => s.key === 'social_engineering_results');
    expect(seResults?.footnote).toBe(SE_RATES_FOOTNOTE);
    expect(seResults?.campaigns[0]?.rates.deliveryRate).toBeCloseTo(95, 6);
    expect(seResults?.campaigns[0]?.rates.openRate).toBeCloseTo(40, 6);
    expect(seResults?.campaigns[0]?.rates.clickRate).toBeCloseTo(10, 6);
    expect(seResults?.campaigns[0]?.rates.reportRate).toBeCloseTo(30, 6);

    expect(model).toMatchSnapshot();
  });

  it('matches snapshot for 4b. penetration re-test (FR-114)', () => {
    const fixture = buildPentestRetestReportFixture();
    const model = buildReportModelFromFixture(fixture);

    expect(model.heading).toBe(
      '🔒 Penetration Re-test Report for Helios Online Banking, Helios OpenBanking API',
    );
    expect(model.summaryPosition).toBe('FIRST');
    expect(model.sections.map((s) => s.key)).toEqual([
      'internal_readiness',
      'retest_results',
      'engagement_overview',
      'attack_narrative',
      'finding_details',
      'social_engineering_results',
      'area_checklists',
    ]);

    // Never include emergencyStopContact anywhere in the JSON model (FR-114)
    const serialized = JSON.stringify(model);
    expect(serialized).not.toContain('Helios SOC Duty Manager');
    expect(serialized).not.toContain('+31-20-555-0199');
    expect(serialized).not.toContain('emergencyStopContact');

    const retestSection = model.sections.find((s) => s.key === 'retest_results');
    expect(retestSection?.sourceAuditTitle).toBe('Q1 Helios OpenBanking Penetration Test');
    expect(retestSection?.totals).toEqual({
      total: 3,
      FIXED: 1,
      PARTIALLY_FIXED: 1,
      NOT_FIXED: 0,
      NOT_TESTED: 1,
      PENDING: 0,
    });
    expect(retestSection?.items.map((i) => ({ code: i.code, outcome: i.outcome }))).toEqual([
      { code: 'PT-001', outcome: 'FIXED' },
      { code: 'PT-002', outcome: 'PARTIALLY_FIXED' },
      { code: 'PT-003', outcome: 'NOT_TESTED' },
    ]);

    // NOT_STARTED WSTG checks are collapsed into area.notRepeatedCount
    const wstgAreas = model.checklists.templates[0]!.areas;
    const infoArea = wstgAreas.find((a) => a.areaKey === 'WSTG-INFO');
    expect(infoArea?.items).toEqual([]);
    expect(infoArea?.notRepeatedCount).toBe(10);

    const athzArea = wstgAreas.find((a) => a.areaKey === 'WSTG-ATHZ');
    expect(athzArea?.items.map((i) => i.itemKey)).toEqual(['WSTG-ATHZ-02']);
    expect(athzArea?.notRepeatedCount).toBe(3);

    const apitArea = wstgAreas.find((a) => a.areaKey === 'WSTG-APIT');
    expect(apitArea?.items).toEqual([]);
    expect(apitArea?.notRepeatedCount).toBe(1);

    expect(model).toMatchSnapshot();
  });

  it('matches snapshot for 5. risk assessment', () => {
    const fixture = buildRiskAssessmentReportFixture();
    const model = buildReportModelFromFixture(fixture);

    expect(model.heading).toBe('🔒 Security Risk Assessment for Acme Corp');
    expect(model.sections.map((s) => s.key)).toEqual([
      'internal_readiness',
      'risk_register',
      'inherent_vs_residual_matrix',
      'treatment_plan',
    ]);

    const register = model.sections.find((s) => s.key === 'risk_register');
    expect(register?.methodology).toBe('ISO_27005');
    expect(register?.riskAppetite).toBe(9);
    expect(register?.entries.map((e) => ({ code: e.code, above: e.aboveAppetite }))).toEqual([
      { code: 'R-001', above: true },
      { code: 'R-002', above: true },
      { code: 'R-003', above: false },
    ]);

    const matrices = model.sections.find((s) => s.key === 'inherent_vs_residual_matrix');
    expect(sumMatrix(matrices!.inherent)).toBe(3);
    expect(sumMatrix(matrices!.residual)).toBe(3);
    expect(matrices?.inherent).not.toEqual(matrices?.residual);

    expect(model).toMatchSnapshot();
  });

  it('matches snapshot for 6. incident-driven review', () => {
    const fixture = buildIncidentDrivenReviewReportFixture();
    const model = buildReportModelFromFixture(fixture);

    expect(model.heading).toBe('🔒 Event-Driven Security Review: SECURITY_INCIDENT at Acme Corp');
    expect(model.sections.map((s) => s.key)).toEqual([
      'trigger_summary',
      'timeline',
      'root_cause_and_lessons',
      'internal_readiness',
      'area_checklists',
    ]);

    const triggerSummary = model.sections.find((s) => s.key === 'trigger_summary');
    expect(triggerSummary?.deadlineStatus).toBe(DeadlineStatus.DUE_SOON);

    const timeline = model.sections.find((s) => s.key === 'timeline');
    expect(timeline?.entries.map((e) => e.at)).toEqual([
      '2026-04-02T18:24:00.000Z',
      '2026-04-02T18:42:00.000Z',
      '2026-04-02T19:00:00.000Z',
      '2026-04-03T09:30:00.000Z',
    ]);
    // Internal PCAP evidence stripped from first chronological entry
    expect(timeline?.entries[0]?.evidenceIds).toEqual(['ev-inc-cloudtrail']);

    // EVI has 5 applicable items; EVC and EVR are preserved with "No applicable items"
    const areas = model.checklists.templates[0]!.areas;
    expect(
      areas.map((a) => ({
        key: a.areaKey,
        count: a.items.length,
        empty: a.emptyStateLabel,
      })),
    ).toEqual([
      { key: 'EVI', count: 5, empty: null },
      { key: 'EVC', count: 0, empty: NO_APPLICABLE_ITEMS_LABEL },
      { key: 'EVR', count: 0, empty: NO_APPLICABLE_ITEMS_LABEL },
    ]);

    expect(model).toMatchSnapshot();
  });
});

describe('buildReportModel — targeted profile, security, and fail-closed edge cases', () => {
  it('uses "App" instead of "Website" in technical report titles for mobile-only targets (FR-61)', () => {
    const base = buildInternalVulnerabilityReportFixture();
    const mobileModel = buildReportModel(
      {
        ...base.audit,
        targets: [
          {
            id: 'target-ios',
            name: 'Acme iOS Wallet',
            type: TargetType.MOBILE_IOS,
            environment: 'production',
          },
        ],
      },
      base.profile,
      base.items,
      [],
      [],
      [],
      base.moduleData,
      base.org,
    );

    expect(mobileModel.title).toBe('App Security Audit Checklist for Acme iOS Wallet');
    expect(mobileModel.heading).toBe('🔒 App Security Audit Checklist for Acme iOS Wallet');
  });

  it('includes retest_results for any profile when retestItems exist and redacts live secrets in finding_details proof (FR-114)', () => {
    const base = buildInternalVulnerabilityReportFixture();
    const vulnRetestModel = buildReportModel(
      base.audit,
      base.profile,
      base.items,
      base.findings,
      base.actions,
      base.followUps,
      {
        ...base.moduleData,
        retestItems: [
          {
            code: 'F-001',
            title: 'SQL injection in invoice search filter',
            likelihood: 5,
            impact: 5,
            outcome: RetestOutcome.FIXED,
            notes: 'Parameterized query verified.',
            testedAt: '2026-05-01T10:00:00.000Z',
          },
        ],
      },
      base.org,
    );

    // Non-pentest profile gains retest_results in canonical order without collapsing NOT_STARTED checklist items or changing summaryPosition
    expect(vulnRetestModel.summaryPosition).toBeUndefined();
    expect(vulnRetestModel.sections.map((s) => s.key)).toEqual([
      'internal_readiness',
      'retest_results',
      'area_checklists',
      'scan_coverage',
    ]);
    expect(
      vulnRetestModel.checklists.templates
        .flatMap((t) => t.areas)
        .some((a) => a.items.some((i) => i.result === ItemResult.NOT_STARTED)),
    ).toBe(true);

    // Defense-in-depth proof secret redaction on finding_details
    const pt = buildPentestWithSeReportFixture();
    const unredactedModel = buildReportModel(
      pt.audit,
      pt.profile,
      pt.items,
      [
        {
          ...pt.findings[0]!,
          proofRequest:
            'GET /api/me HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer super-secret-jwt-token\r\nCookie: sid=live-session-cookie\r\n',
          proofResponse:
            'HTTP/1.1 200 OK\r\nSet-Cookie: sid=rotated-live-cookie; HttpOnly\r\n\r\n{"ok":true}',
        },
      ],
      [],
      [],
      pt.moduleData,
      pt.org,
    );
    const detail = unredactedModel.sections.find((s) => s.key === 'finding_details')?.findings[0];
    expect(detail?.proofRequest).not.toContain('super-secret-jwt-token');
    expect(detail?.proofRequest).not.toContain('live-session-cookie');
    expect(detail?.proofRequest).toContain('Authorization: [redacted]');
    expect(detail?.proofRequest).toContain('Cookie: [redacted]');
    expect(detail?.proofResponse).not.toContain('rotated-live-cookie');
    expect(detail?.proofResponse).toContain('Set-Cookie: [redacted]');
  });

  it('populates internal_readiness.nonConformingControls when purpose is READINESS_FOR_EXTERNAL_AUDIT (FR-96)', () => {
    const content = getRealLoadedContent();
    const profile = resolveProfile(content.auditProfiles, AuditParty.INTERNAL, [
      AuditObjective.COMPLIANCE,
    ]);
    const isoFixture = buildExternalIso27001ComplianceReportFixture();

    const readinessModel = buildReportModel(
      {
        ...isoFixture.audit,
        party: AuditParty.INTERNAL,
        partyDetails: {
          purpose: 'READINESS_FOR_EXTERNAL_AUDIT',
          independenceNote: 'Internal GRC pre-assessment ahead of Q3 certification audit.',
          upcomingExternalAudit: 'ISO/IEC 27001:2022 Stage 2 — July 2026',
        },
        opinion: null,
      },
      profile,
      isoFixture.items,
      [],
      [],
      [],
      isoFixture.moduleData,
      { name: 'Nimbus Cloud SAS' },
    );

    const readinessSection = readinessModel.sections.find((s) => s.key === 'internal_readiness');
    expect(readinessSection?.isReadinessAudit).toBe(true);
    expect(readinessSection?.upcomingExternalAudit).toBe('ISO/IEC 27001:2022 Stage 2 — July 2026');
    expect(readinessSection?.nonConformingControls.length).toBeGreaterThan(0);
    expect(
      readinessSection?.nonConformingControls.every(
        (c) =>
          c.effectiveStatus === ControlStatus.NOT_MET ||
          c.effectiveStatus === ControlStatus.PARTIALLY_MET,
      ),
    ).toBe(true);
  });

  it('enforces canonical FR-102 section order even when profile.reportSections is unordered or has duplicates', () => {
    const base = buildInternalVulnerabilityReportFixture();
    const scrambledProfile = {
      ...base.profile,
      reportSections: [
        'evidence_request_status',
        'scan_coverage',
        'assessor_statement',
        'scan_coverage',
        'area_checklists',
        'opinion',
      ] as const,
    };

    const model = buildReportModel(
      base.audit,
      scrambledProfile,
      base.items,
      [],
      [],
      [],
      {},
      base.org,
    );

    expect(model.sections.map((s) => s.key)).toEqual([
      'assessor_statement',
      'opinion',
      'area_checklists',
      'scan_coverage',
      'evidence_request_status',
    ]);
  });

  it('strips authorization.documentEvidenceId and step evidenceIds when evidence catalog is omitted or internalOnly', () => {
    const pt = buildPentestWithSeReportFixture();

    // Without moduleData.evidence, documentEvidenceId cannot be verified public -> fails closed to null
    const modelNoEvidenceCatalog = buildReportModel(
      pt.audit,
      pt.profile,
      pt.items,
      pt.findings,
      pt.actions,
      pt.followUps,
      { pentest: pt.moduleData.pentest },
      pt.org,
    );

    expect(modelNoEvidenceCatalog.appendix.authorization?.hasSignedDocument).toBe(true);
    expect(modelNoEvidenceCatalog.appendix.authorization?.documentEvidenceId).toBeNull();
    const narrative = modelNoEvidenceCatalog.sections.find((s) => s.key === 'attack_narrative');
    expect(narrative?.steps.every((s) => s.evidenceIds.length === 0)).toBe(true);
  });

  it('preserves mixed-link actions while stripping excluded finding codes from linkedFindingCodes', () => {
    const base = buildInternalVulnerabilityReportFixture();
    const model = buildReportModel(
      base.audit,
      base.profile,
      base.items,
      base.findings,
      [
        {
          id: 'act-mixed',
          title: 'Mixed action referencing public F-001 and internal F-007',
          linkedFindingIds: ['f-vuln-1', 'f-vuln-internal', 'f-vuln-fp'],
          ownerName: 'Backend Lead',
          dueDate: '2026-04-20',
          status: 'TODO',
        },
      ],
      [],
      base.moduleData,
      base.org,
    );

    expect(model.nextSteps.actions).toHaveLength(1);
    expect(model.nextSteps.actions[0]?.linkedFindingCodes).toEqual(['F-001']);
  });

  it('supports Date objects, flat objectiveDetails, unassigned custom items, fallback contract requirements, and 6-arg defaults', () => {
    const vendor = buildSecondPartyVendorReportFixture();

    const model = buildReportModel(
      {
        ...vendor.audit,
        publishedAt: new Date('2026-04-12T12:00:00.000Z'),
        objectiveDetails: {
          frameworks: ['SOC 2 Type II'],
        },
      },
      vendor.profile,
      [
        ...vendor.items,
        {
          id: 'unassigned-cust-1',
          templateKey: null,
          areaKey: 'CUSTOM',
          itemKey: 'CUST-99',
          title: 'Audit-wide custom verification without template binding',
          isCustom: true,
          result: ItemResult.PASS,
          notes: 'Verified.',
          sortOrder: 999,
        },
      ],
      [
        // Tie-breaker test: same score (12), OPEN beats FIXED; among OPEN score 12, impact 4 beats impact 3
        {
          id: 'f-tie-closed',
          code: 'TF-01',
          title: 'Closed score 12',
          description: 'Closed',
          areaKey: 'VSC',
          likelihood: 3,
          impact: 4,
          status: FindingStatus.FIXED,
        },
        {
          id: 'f-tie-open-low-impact',
          code: 'TF-02',
          title: 'Open score 12 (4x3)',
          description: 'Open',
          areaKey: 'VSC',
          likelihood: 4,
          impact: 3,
          status: FindingStatus.OPEN,
        },
        {
          id: 'f-tie-open-high-impact',
          code: 'TF-03',
          title: 'Open score 12 (3x4)',
          description: 'Open',
          areaKey: 'VSC',
          likelihood: 3,
          impact: 4,
          status: FindingStatus.OPEN,
        },
      ],
      [
        {
          title: 'External owner name-only action',
          ownerExternal: { name: 'External Ops Team', email: null },
          dueDate: new Date('2026-05-02T00:00:00.000Z'),
          status: 'TODO',
        },
        {
          title: 'Member userId fallback action',
          ownerUserId: 'user-member-42',
          dueDate: new Date('2026-05-01T00:00:00.000Z'),
          status: 'IN_PROGRESS',
        },
      ],
      [
        {
          kind: 'PERIODIC',
          dueDate: new Date('2027-04-12T12:00:00.000Z'),
          targetId: 'target-payflow-org',
        },
      ],
    );

    expect(model.cover.organizationName).toBe('AuditDeck');
    expect(model.cover.publishedAt).toBe('2026-04-12T12:00:00.000Z');
    expect(model.checklists.customItems.map((i) => i.itemKey)).toEqual(['CUST-99']);
    expect(model.summary.findings.map((f) => f.code)).toEqual(['TF-03', 'TF-02', 'TF-01']);
    // Action owners show only names (null when only raw ownerUserId is set; external email omitted)
    expect(model.nextSteps.actions.map((a) => a.owner)).toEqual([null, 'External Ops Team']);
    expect(
      buildReportModelFromFixture(vendor).nextSteps.actions.every(
        (a) => a.owner === null || (!a.owner.includes('@') && !a.owner.includes('<')),
      ),
    ).toBe(true);

    // Evidence pointing to an unknown/deleted findingId fails closed
    const orphanEvModel = buildReportModel(vendor.audit, vendor.profile, vendor.items, [], [], [], {
      evidence: [
        {
          id: 'ev-orphan',
          fileName: 'orphan.txt',
          contentType: 'text/plain',
          size: 12,
          sha256: '9999999999999999999999999999999999999999999999999999999999999999',
          findingId: 'deleted-finding-id',
        },
      ],
    });
    expect(orphanEvModel.appendix.evidenceIndex).toEqual([]);

    const contractReqs = model.sections.find((s) => s.key === 'contract_requirements');
    expect(contractReqs?.contractualRequirements.every((r) => r.status === 'NOT_ASSESSED')).toBe(
      true,
    );

    // Invalid Date object rejected
    expect(() =>
      buildReportModel(
        { ...vendor.audit, publishedAt: new Date('invalid') },
        vendor.profile,
        vendor.items,
        [],
        [],
        [],
      ),
    ).toThrow(RangeError);
  });

  it('fails closed on invalid dates, missing overrideJustification, empty objectives, and invalid enums', () => {
    const base = buildInternalVulnerabilityReportFixture();

    // Empty objectives
    expect(() =>
      buildReportModel({ ...base.audit, objectives: [] }, base.profile, base.items, [], [], []),
    ).toThrow(RangeError);

    // Loose V8 Date.parse string ("1") rejected on publishedAt and referenceNow
    expect(() =>
      buildReportModel({ ...base.audit, publishedAt: '1' }, base.profile, base.items, [], [], []),
    ).toThrow(RangeError);

    expect(() =>
      buildReportModel(base.audit, base.profile, base.items, [], [], [], {
        referenceNow: 'tomorrow',
      }),
    ).toThrow(RangeError);

    // Inverted periodUnderReview range rejected
    expect(() =>
      buildReportModel(
        {
          ...base.audit,
          partyDetails: {
            purpose: 'ROUTINE_CONTROL_CHECK',
            independenceNote: 'Independent.',
            periodUnderReview: { start: '2026-04-10', end: '2026-04-01' },
          },
        },
        base.profile,
        base.items,
        [],
        [],
        [],
      ),
    ).toThrow(RangeError);

    // Control overrideStatus without overrideJustification rejected (SPEC FR-97)
    expect(() =>
      buildReportModel(base.audit, base.profile, base.items, [], [], [], {
        compliance: {
          frameworks: [
            {
              key: 'ISO27001-2022',
              name: 'ISO/IEC 27001:2022',
              controls: [
                {
                  controlId: 'A.5.1',
                  title: 'Information security policies',
                  derivedStatus: ControlStatus.NOT_MET,
                  overrideStatus: ControlStatus.MET,
                  overrideJustification: '   ',
                },
              ],
            },
          ],
        },
      }),
    ).toThrow(RangeError);

    // Out-of-range asset CIA rating rejected (SPEC FR-100)
    expect(() =>
      buildReportModel(base.audit, base.profile, base.items, [], [], [], {
        riskAssessment: {
          assets: [
            {
              id: 'a-1',
              name: 'Bad Asset',
              type: 'DB',
              confidentiality: 6,
              integrity: 3,
              availability: 3,
            },
          ],
        },
      }),
    ).toThrow(RangeError);

    // Invalid SE campaign metrics (clicked > delivered) rejected via campaignRates
    const pt = buildPentestWithSeReportFixture();
    expect(() =>
      buildReportModel(pt.audit, pt.profile, pt.items, [], [], [], {
        pentest: {
          seCampaigns: [
            {
              type: SeCampaignType.PHISHING,
              populationSize: 50,
              metrics: {
                sent: 50,
                delivered: 40,
                opened: 20,
                clicked: 45,
                submitted: 0,
                reported: 0,
              },
            },
          ],
        },
      }),
    ).toThrow();

    // Invalid finding status rejected
    expect(() =>
      buildReportModel(
        base.audit,
        base.profile,
        base.items,
        [
          {
            id: 'bad-f',
            code: 'F-999',
            title: 'Bad',
            description: 'Bad',
            areaKey: 'IG',
            likelihood: 2,
            impact: 2,
            status: 'UNKNOWN' as FindingStatus,
          },
        ],
        [],
        [],
      ),
    ).toThrow(RangeError);
  });
});
