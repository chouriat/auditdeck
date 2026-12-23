import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  AuditObjectiveValues,
  AuditPartyValues,
  AuditProfilesConfigSchema,
  DateRangeBaseSchema,
  deriveTargetKind,
  FindingScheme,
  formatReportTitle,
  recommend,
  refineDateRange,
  refineRulesOfEngagement,
  REPORT_SECTION_ORDER,
  ReportSectionKeyValues,
  resolveProfile,
  RulesOfEngagementBaseSchema,
  validateAuditDetails,
  type AuditObjective,
  type AuditParty,
  type AuditProfilesConfig,
} from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const auditProfilesPath = path.join(repoRoot, 'content', 'audit-profiles.yaml');

function loadRealProfilesConfig(): AuditProfilesConfig {
  const raw = parse(readFileSync(auditProfilesPath, 'utf8'));
  return AuditProfilesConfigSchema.parse(raw);
}

function nonEmptySubsets<T>(items: readonly T[]): T[][] {
  const subsets: T[][] = [];
  const total = 1 << items.length;
  for (let mask = 1; mask < total; mask += 1) {
    const subset: T[] = [];
    for (let i = 0; i < items.length; i += 1) {
      if ((mask & (1 << i)) !== 0) {
        subset.push(items[i]!);
      }
    }
    subsets.push(subset);
  }
  return subsets;
}

function permutations<T>(items: readonly T[]): T[][] {
  if (items.length <= 1) {
    return [[...items]];
  }
  const result: T[][] = [];
  for (let i = 0; i < items.length; i += 1) {
    const head = items[i]!;
    const tail = [...items.slice(0, i), ...items.slice(i + 1)];
    for (const perm of permutations(tail)) {
      result.push([head, ...perm]);
    }
  }
  return result;
}

describe('Task 1.8: resolveProfile & REPORT_SECTION_ORDER (FR-90, FR-91, FR-95, FR-96, FR-102)', () => {
  const config = loadRealProfilesConfig();
  const objectiveSubsets = nonEmptySubsets(AuditObjectiveValues);

  it('covers every ReportSectionKey in REPORT_SECTION_ORDER in FR-102 canonical order', () => {
    expect(REPORT_SECTION_ORDER).toHaveLength(ReportSectionKeyValues.length);
    expect(new Set(REPORT_SECTION_ORDER)).toEqual(new Set(ReportSectionKeyValues));

    // Verify key FR-102 ordering milestones
    const idx = (key: (typeof ReportSectionKeyValues)[number]) => REPORT_SECTION_ORDER.indexOf(key);
    expect(idx('assessor_statement')).toBeLessThan(idx('opinion'));
    expect(idx('opinion')).toBeLessThan(idx('trigger_summary'));
    expect(idx('trigger_summary')).toBeLessThan(idx('timeline'));
    expect(idx('timeline')).toBeLessThan(idx('control_conformity'));
    expect(idx('control_conformity')).toBeLessThan(idx('framework_coverage'));
    expect(idx('framework_coverage')).toBeLessThan(idx('risk_register'));
    expect(idx('risk_register')).toBeLessThan(idx('treatment_plan'));
    expect(idx('treatment_plan')).toBeLessThan(idx('retest_results'));
    expect(idx('retest_results')).toBeLessThan(idx('engagement_overview'));
    expect(idx('engagement_overview')).toBeLessThan(idx('attack_narrative'));
    expect(idx('attack_narrative')).toBeLessThan(idx('finding_details'));
    expect(idx('finding_details')).toBeLessThan(idx('social_engineering_results'));
    expect(idx('social_engineering_results')).toBeLessThan(idx('area_checklists'));
    expect(idx('area_checklists')).toBeLessThan(idx('corrective_action_plan'));
    expect(idx('corrective_action_plan')).toBeLessThan(idx('evidence_request_status'));
  });

  it('resolves all 3 parties x 31 non-empty objective subsets (93 combinations) without error', () => {
    expect(AuditPartyValues).toHaveLength(3);
    expect(objectiveSubsets).toHaveLength(31);

    let resolvedCount = 0;

    for (const party of AuditPartyValues) {
      for (const objectives of objectiveSubsets) {
        const profile = resolveProfile(config, party, objectives);
        resolvedCount += 1;

        expect(Object.isFrozen(profile)).toBe(true);
        expect(Object.isFrozen(profile.requiredFields)).toBe(true);
        expect(Object.isFrozen(profile.optionalFields)).toBe(true);
        expect(Object.isFrozen(profile.modules)).toBe(true);
        expect(Object.isFrozen(profile.suggestedTemplates)).toBe(true);
        expect(Object.isFrozen(profile.reportSections)).toBe(true);
        expect(Object.isFrozen(profile.publishGates)).toBe(true);
        expect(Object.isFrozen(profile.recommendations)).toBe(true);

        // Deduplication checks
        expect(new Set(profile.modules).size).toBe(profile.modules.length);
        expect(new Set(profile.suggestedTemplates).size).toBe(profile.suggestedTemplates.length);
        expect(new Set(profile.reportSections).size).toBe(profile.reportSections.length);
        expect(new Set(profile.publishGates).size).toBe(profile.publishGates.length);
        expect(profile.suggestedTemplates.length).toBeGreaterThan(0);

        // Report sections strictly follow FR-102 order
        const sectionRanks = profile.reportSections.map((s) => REPORT_SECTION_ORDER.indexOf(s));
        const sortedRanks = [...sectionRanks].sort((a, b) => a - b);
        expect(sectionRanks).toEqual(sortedRanks);
      }
    }

    expect(resolvedCount).toBe(93);
  });

  it('enforces party and objective invariants (EXTERNAL conformity/opinion, PENTEST RoE, INTERNAL/SECOND_PARTY)', () => {
    for (const objectives of objectiveSubsets) {
      const external = resolveProfile(config, 'EXTERNAL', objectives);
      expect(external.findingScheme).toBe(FindingScheme.CONFORMITY);
      expect(external.auditeeIsSelf).toBe(false);
      expect(external.publishGates).toContain('opinion_recorded');
      expect(external.publishGates).toContain('all_findings_classified');
      expect(external.publishGates).toContain('independence_declaration_present');
      expect(external.findingSchemeDef.classifications).toHaveLength(4);
      expect(external.findingSchemeDef.opinions).toHaveLength(4);

      const internal = resolveProfile(config, 'INTERNAL', objectives);
      expect(internal.auditeeIsSelf).toBe(true);
      expect(internal.findingScheme).toBe(FindingScheme.RISK_LEVEL);
      expect(internal.publishGates).toContain('independence_note_present');
      expect(internal.reportSections).toContain('internal_readiness');

      const secondParty = resolveProfile(config, 'SECOND_PARTY', objectives);
      expect(secondParty.auditeeIsSelf).toBe(false);
      expect(secondParty.findingScheme).toBe(FindingScheme.RISK_LEVEL);
      expect(secondParty.modules).toContain('auditee_responses');
      expect(secondParty.publishGates).toContain('contract_reference_present');
      expect(secondParty.reportSections).toContain('contract_requirements');
      expect(secondParty.reportSections).toContain('corrective_action_plan');

      if (objectives.includes('PENETRATION_SOCIAL_ENGINEERING')) {
        for (const party of AuditPartyValues) {
          const pentestProfile = resolveProfile(config, party, objectives);
          expect(pentestProfile.publishGates).toContain('rules_of_engagement_signed');
          expect(pentestProfile.publishGates).toContain('high_findings_manually_verified');
          expect(pentestProfile.publishGates).toContain('high_findings_have_cvss');
          expect(pentestProfile.publishGates).toContain('high_findings_have_repro_steps');
          expect(pentestProfile.publishGates).toContain('social_engineering_approved');
          expect(pentestProfile.modules).toContain('rules_of_engagement');
          expect(pentestProfile.modules).toContain('attack_narrative');
          expect(pentestProfile.modules).toContain('social_engineering_campaigns');
          expect(pentestProfile.reportSections).toContain('engagement_overview');
          expect(pentestProfile.reportSections).toContain('attack_narrative');
          expect(pentestProfile.reportSections).toContain('finding_details');
          expect(pentestProfile.reportSections).toContain('area_checklists');
          expect(pentestProfile.reportSections).toContain('social_engineering_results');
          if (objectives[0] === 'PENETRATION_SOCIAL_ENGINEERING') {
            expect(pentestProfile.summaryPosition).toBe('FIRST');
            expect(pentestProfile.retestReportTitle).toBe(
              'Penetration Re-test Report for {target}',
            );
          } else {
            expect(pentestProfile.summaryPosition).toBe('AFTER_SECTIONS');
            expect(pentestProfile.retestReportTitle).toBeNull();
          }
        }
      }
    }
  });

  it('guarantees objective order changes ONLY primary-objective title/summary metadata across all 3 x 325 = 975 permutations', () => {
    let checkedPermutations = 0;

    for (const party of AuditPartyValues) {
      for (const subset of objectiveSubsets) {
        const perms = permutations(subset);
        const baseline = resolveProfile(config, party, perms[0]!);
        const {
          reportTitle: baselineTitle,
          retestReportTitle: baselineRetestTitle,
          summaryPosition: baselineSummaryPos,
          ...baselineRest
        } = baseline;

        for (const perm of perms) {
          checkedPermutations += 1;
          const current = resolveProfile(config, party, perm);
          const {
            reportTitle: currentTitle,
            retestReportTitle: currentRetestTitle,
            summaryPosition: currentSummaryPos,
            ...currentRest
          } = current;

          expect(currentRest).toEqual(baselineRest);

          if (perm[0] === perms[0]![0]) {
            expect(currentTitle).toBe(baselineTitle);
            expect(currentRetestTitle).toBe(baselineRetestTitle);
            expect(currentSummaryPos).toBe(baselineSummaryPos);
          } else {
            expect(currentTitle).not.toBe(baselineTitle);
          }
        }
      }
    }

    expect(checkedPermutations).toBe(975);
  });

  it('gives CONFORMITY precedence over RISK_LEVEL even when declared on a secondary objective', () => {
    const syntheticRaw = JSON.parse(JSON.stringify(config)) as AuditProfilesConfig;
    const complianceObj = syntheticRaw.objectives.find((o) => o.key === 'COMPLIANCE')!;
    complianceObj.findingScheme = 'CONFORMITY';
    const syntheticConfig = AuditProfilesConfigSchema.parse(syntheticRaw);

    const primaryConformity = resolveProfile(syntheticConfig, 'INTERNAL', [
      'COMPLIANCE',
      'RISK_ASSESSMENT',
    ]);
    const secondaryConformity = resolveProfile(syntheticConfig, 'INTERNAL', [
      'RISK_ASSESSMENT',
      'COMPLIANCE',
    ]);

    expect(primaryConformity.findingScheme).toBe('CONFORMITY');
    expect(secondaryConformity.findingScheme).toBe('CONFORMITY');
  });

  it('formats reportTitle placeholders cleanly with single-pass context interpolation', () => {
    expect(deriveTargetKind(['WEBSITE'])).toBe('Website');
    expect(deriveTargetKind(['MOBILE_IOS'])).toBe('App');
    expect(deriveTargetKind(['MOBILE_ANDROID', 'WEB_API'])).toBe('App');
    expect(deriveTargetKind(['WEBSITE', 'MOBILE_IOS'])).toBe('Website');

    const webVuln = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION'], {
      targetTypes: ['WEBSITE'],
      target: 'Acme Customer Portal',
    });
    expect(webVuln.reportTitle).toBe('Website Security Audit Checklist for Acme Customer Portal');

    const appVuln = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION'], {
      targetTypes: ['MOBILE_IOS'],
      targets: ['Acme iOS', 'Acme Banking API'],
    });
    expect(appVuln.reportTitle).toBe('App Security Audit Checklist for Acme iOS, Acme Banking API');

    const compliance = resolveProfile(config, 'EXTERNAL', ['COMPLIANCE'], {
      frameworks: ['ISO27001-2022', 'SOC2'],
      auditee: 'Acme Corp',
    });
    expect(compliance.reportTitle).toBe(
      'Compliance Audit Report: ISO27001-2022, SOC2 for Acme Corp',
    );

    const incident = resolveProfile(config, 'INTERNAL', ['EVENT_DRIVEN'], {
      trigger: 'SECURITY_INCIDENT',
      auditee: 'Acme Corp',
    });
    expect(incident.reportTitle).toBe(
      'Event-Driven Security Review: SECURITY_INCIDENT at Acme Corp',
    );

    // Prevents second-order placeholder expansion when user values contain "{auditee}"
    expect(
      formatReportTitle('Penetration Test Report for {target}', {
        target: 'Portal {auditee}',
        auditee: 'Injected',
      }),
    ).toBe('Penetration Test Report for Portal {auditee}');
  });

  it('rejects empty objectives or unknown party/objective identifiers', () => {
    expect(() => resolveProfile(config, 'INTERNAL', [])).toThrow(
      /At least one audit objective is required/,
    );
    expect(() => resolveProfile(config, 'UNKNOWN_PARTY' as AuditParty, ['COMPLIANCE'])).toThrow(
      /Unknown audit party/,
    );
    expect(() => resolveProfile(config, 'INTERNAL', ['UNKNOWN_OBJ' as AuditObjective])).toThrow(
      /Unknown audit objective/,
    );
  });
});

describe('Task 1.8: recommend (SPEC §3A.3, PLAN 1.8)', () => {
  const config = loadRealProfilesConfig();

  it('returns non-blocking suggestions and omits objectives already selected', () => {
    // Wizard step 1 before selecting any objective
    const externalEmpty = recommend(config, 'EXTERNAL', []);
    expect(externalEmpty).toEqual([
      {
        suggestObjectives: ['COMPLIANCE'],
        note: 'External audits usually aim at certification or attestation; independent pentests are also common.',
      },
    ]);

    // External pentest still sees the non-blocking Compliance suggestion
    const externalPentest = recommend(config, 'EXTERNAL', ['PENETRATION_SOCIAL_ENGINEERING']);
    expect(externalPentest).toHaveLength(1);
    expect(externalPentest[0]?.suggestObjectives).toEqual(['COMPLIANCE']);

    // Once Compliance is selected on EXTERNAL, no redundant suggestion remains
    expect(recommend(config, 'EXTERNAL', ['COMPLIANCE'])).toEqual([]);

    // SECOND_PARTY suggests Compliance + vendor-security-assessment
    expect(recommend(config, 'SECOND_PARTY', ['RISK_ASSESSMENT'])).toEqual([
      {
        suggestObjectives: ['COMPLIANCE'],
        suggestTemplates: ['vendor-security-assessment'],
      },
    ]);
    // When Compliance is selected on SECOND_PARTY, template suggestion stays without nagging about Compliance
    expect(recommend(config, 'SECOND_PARTY', ['COMPLIANCE'])).toEqual([
      {
        suggestTemplates: ['vendor-security-assessment'],
      },
    ]);

    // EVENT_DRIVEN + SECURITY_INCIDENT suggests VULNERABILITY_CONFIGURATION
    expect(recommend(config, 'INTERNAL', ['EVENT_DRIVEN'])).toEqual([]);
    expect(recommend(config, 'INTERNAL', ['EVENT_DRIVEN'], 'DATA_BREACH')).toEqual([]);
    expect(recommend(config, 'INTERNAL', ['EVENT_DRIVEN'], 'SECURITY_INCIDENT')).toEqual([
      {
        suggestObjectives: ['VULNERABILITY_CONFIGURATION'],
        note: 'After an incident, re-check the affected systems technically as well.',
      },
    ]);
    expect(
      recommend(
        config,
        'INTERNAL',
        ['EVENT_DRIVEN', 'VULNERABILITY_CONFIGURATION'],
        'SECURITY_INCIDENT',
      ),
    ).toEqual([]);
  });
});

describe('Task 1.8: validateAuditDetails (FR-91, FR-95, FR-96, FR-99)', () => {
  const config = loadRealProfilesConfig();

  it('accepts valid partyDetails and nested objectiveDetails across all parties and objectives', () => {
    const internalAll = resolveProfile(config, 'INTERNAL', [...AuditObjectiveValues]);
    const validObjectives = {
      COMPLIANCE: { frameworks: ['ISO27001-2022', 'SOC2'] },
      VULNERABILITY_CONFIGURATION: { baselines: ['CIS Docker Benchmark v1.6'] },
      PENETRATION_SOCIAL_ENGINEERING: {
        rulesOfEngagement: {
          allowedTechniques: ['Authenticated web testing', 'Phishing simulation'],
          forbiddenTechniques: ['DoS / volumetric flooding'],
          testingWindows: '2026-12-10 to 2026-12-20 08:00-18:00 UTC',
          sourceIps: ['203.0.113.10/32'],
          emergencyStopContact: 'SOC Duty Lead (+1-555-0100)',
          dataHandling: 'Delete captured credentials and PII within 14 days of report publication.',
          signedBy: 'Jane Doe, CISO',
          signedDate: '2026-12-08',
        },
        testApproach: 'GREY_BOX',
      },
      RISK_ASSESSMENT: {
        methodology: 'ISO_27005',
        riskAppetite: 9,
      },
      EVENT_DRIVEN: {
        trigger: 'SECURITY_INCIDENT',
        triggerDate: '2026-12-01',
        deadline: '2026-12-15',
        triggerReference: 'INC-2026-042',
        // Workspace fields stored in objectiveDetails.EVENT_DRIVEN later (SPEC §8)
        rootCause: 'Compromised CI deploy token',
        lessonsLearned: 'Rotate tokens and enforce OIDC federation',
      },
    };

    const internalResult = validateAuditDetails(
      internalAll,
      {
        purpose: 'READINESS_FOR_EXTERNAL_AUDIT',
        independenceNote: 'Security engineering team independent from platform operations.',
        upcomingExternalAudit: 'ISO 27001 Stage 2 in Q1 2027',
      },
      validObjectives,
    );
    expect(internalResult).toEqual({ valid: true, errors: [], fieldErrors: {} });

    const secondPartyCompliance = resolveProfile(config, 'SECOND_PARTY', ['COMPLIANCE']);
    const secondPartyResult = validateAuditDetails(
      secondPartyCompliance,
      {
        auditee: 'aud_supplier_01',
        contractReference: 'MSA-2026-88 / DPA Annex B',
        dataShared: ['Customer contact data', 'Billing metadata'],
        contractualRequirements: ['Annual SOC 2 Type 2', 'Encryption at rest and in transit'],
        correctiveActionDeadlineDays: 30,
      },
      // Also verify flat objectiveDetails convenience works when no nested objective buckets are used
      { frameworks: ['SOC2'] },
    );
    expect(secondPartyResult).toEqual({ valid: true, errors: [], fieldErrors: {} });

    const externalCompliance = resolveProfile(config, 'EXTERNAL', ['COMPLIANCE']);
    const externalResult = validateAuditDetails(
      externalCompliance,
      {
        auditee: 'aud_client_01',
        assessorFirm: 'Independent Assurance Partners LLP',
        accreditation: 'ISO_CERTIFICATION_BODY',
        engagementType: 'ISO27001_STAGE2',
        independenceDeclaration: 'No financial, operational, or advisory conflicts with auditee.',
        periodUnderReview: { start: '2026-01-01', end: '2026-12-01' },
        samplingMethod: 'Random attribute sampling (n=25)',
      },
      { COMPLIANCE: { frameworks: ['ISO27001-2022'] } },
    );
    expect(externalResult).toEqual({ valid: true, errors: [], fieldErrors: {} });
  });

  it('reports REQUIRED errors when required party or objective fields are missing or empty', () => {
    const profile = resolveProfile(config, 'EXTERNAL', [
      'COMPLIANCE',
      'PENETRATION_SOCIAL_ENGINEERING',
    ]);

    const result = validateAuditDetails(
      profile,
      { assessorFirm: '   ' },
      { COMPLIANCE: { frameworks: [] } },
    );

    expect(result.valid).toBe(false);
    expect(Object.keys(result.fieldErrors)).toEqual(
      expect.arrayContaining([
        'auditee',
        'assessorFirm',
        'accreditation',
        'engagementType',
        'independenceDeclaration',
        'periodUnderReview',
        'frameworks',
        'rulesOfEngagement',
        'testApproach',
      ]),
    );
    for (const err of result.errors) {
      expect(err.code).toBe('REQUIRED');
    }
  });

  it('rejects invalid types and out-of-range values across all profile field types', () => {
    const externalRiskEvent = resolveProfile(config, 'EXTERNAL', [
      'COMPLIANCE',
      'PENETRATION_SOCIAL_ENGINEERING',
      'RISK_ASSESSMENT',
      'EVENT_DRIVEN',
    ]);

    const result = validateAuditDetails(
      externalRiskEvent,
      {
        auditee: 'aud_1',
        assessorFirm: 'Firm',
        accreditation: 'INVALID_ACCREDITATION',
        engagementType: 'SOC2_TYPE2',
        independenceDeclaration: 'Declared',
        periodUnderReview: { start: '2026-12-10', end: '2026-01-01' },
        samplingMethod: 12345,
      },
      {
        COMPLIANCE: { frameworks: ['ISO27001/invalid-slash'] },
        PENETRATION_SOCIAL_ENGINEERING: {
          rulesOfEngagement: {
            allowedTechniques: [],
            emergencyStopContact: 'SOC',
            dataHandling: 'Purge after 14d',
          },
          testApproach: 'PURPLE_BOX',
        },
        RISK_ASSESSMENT: {
          methodology: 'ISO_27005',
          riskAppetite: 26,
        },
        EVENT_DRIVEN: {
          trigger: 'SECURITY_INCIDENT',
          triggerDate: '2026-12-15',
          deadline: '2026-12-10',
        },
      },
    );

    expect(result.valid).toBe(false);
    expect(result.fieldErrors['accreditation']).toMatch(/must be one of/);
    expect(result.fieldErrors['periodUnderReview']).toMatch(/end must not be earlier than start/);
    expect(result.fieldErrors['samplingMethod']).toMatch(/must be a string/);
    expect(result.fieldErrors['frameworks']).toMatch(/invalid framework key/);
    expect(result.fieldErrors['rulesOfEngagement']).toMatch(/allowedTechniques/);
    expect(result.fieldErrors['testApproach']).toMatch(/must be one of/);
    expect(result.fieldErrors['riskAppetite']).toMatch(/integer between 1 and 25/);
    expect(result.fieldErrors['deadline']).toMatch(
      /must not be earlier than the date of the event/,
    );
  });

  it('rejects non-object details payloads and resists Object.prototype / __proto__ hazards', () => {
    const internalCompliance = resolveProfile(config, 'INTERNAL', ['COMPLIANCE']);
    const nonObj = validateAuditDetails(internalCompliance, ['not-an-object'], 'also-bad');
    expect(nonObj.valid).toBe(false);
    expect(nonObj.fieldErrors['partyDetails']).toMatch(/must be a JSON object/);
    expect(nonObj.fieldErrors['objectiveDetails']).toMatch(/must be a JSON object/);

    // Synthetic profile with hostile field keys ("toString" and "__proto__")
    const hostileProfile = {
      requiredFields: [
        {
          key: 'toString',
          label: 'Inherited prototype name',
          type: 'text' as const,
          source: { kind: 'party' as const, party: 'INTERNAL' as const },
        },
        {
          key: '__proto__',
          label: 'Proto key',
          type: 'text' as const,
          source: { kind: 'party' as const, party: 'INTERNAL' as const },
        },
      ],
      optionalFields: [],
    };

    const hostileResult = validateAuditDetails(hostileProfile, {}, {});
    expect(hostileResult.valid).toBe(false);
    expect(hostileResult.errors).toHaveLength(2);
    expect(Object.getPrototypeOf(hostileResult.fieldErrors)).toBe(Object.prototype);
    expect(Object.keys(hostileResult.fieldErrors).sort()).toEqual(['__proto__', 'toString']);
    expect(Object.getOwnPropertyDescriptor(hostileResult.fieldErrors, '__proto__')?.value).toMatch(
      /Proto key/,
    );
  });

  it('supports Zod 4 .partial() derivation on DateRangeBaseSchema and RulesOfEngagementBaseSchema', () => {
    const partialDateRange = DateRangeBaseSchema.partial().superRefine(refineDateRange);
    expect(partialDateRange.safeParse({ start: '2026-01-01' }).success).toBe(true);
    expect(partialDateRange.safeParse({ start: '2026-12-01', end: '2026-01-01' }).success).toBe(
      false,
    );

    const partialRoe = RulesOfEngagementBaseSchema.partial().superRefine(refineRulesOfEngagement);
    expect(partialRoe.safeParse({ testingWindows: 'Weekends only' }).success).toBe(true);
    expect(partialRoe.safeParse({ signedDate: '2026-12-08' }).success).toBe(false);
  });
});
