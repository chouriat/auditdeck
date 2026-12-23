import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  ALLOWED_AUDIT_TRANSITIONS,
  ALLOWED_FINDING_TRANSITIONS,
  AuditProfilesConfigSchema,
  AuditStatusValues,
  canTransition,
  canTransitionFinding,
  evaluatePublishGate,
  FindingStatusValues,
  GateKeyValues,
  gates,
  publishBlockers,
  publishWarnings,
  refineSeCampaignApproval,
  resolveProfile,
  RoleValues,
  SeCampaignApprovalBaseSchema,
  type AuditForStatusCheck,
  type AuditProfilesConfig,
  type FindingStatus,
} from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const auditProfilesPath = path.join(repoRoot, 'content', 'audit-profiles.yaml');

function loadRealProfilesConfig(): AuditProfilesConfig {
  const raw = parse(readFileSync(auditProfilesPath, 'utf8'));
  return AuditProfilesConfigSchema.parse(raw);
}

const VALID_AUTH = {
  name: 'Alex Morgan',
  role: 'CISO',
  date: '2026-12-08',
  documentEvidenceId: 'ev_auth_01',
};

const VALID_SCOPE = {
  inScope: ['https://portal.example.com'],
  outOfScope: ['https://status.example.com'],
  windowStart: '2026-12-08',
  windowEnd: '2026-12-20',
};

const VALID_SIGNED_ROE = {
  allowedTechniques: ['Authenticated web testing', 'API fuzzing'],
  forbiddenTechniques: ['Volumetric DoS'],
  testingWindows: '08:00-18:00 UTC',
  sourceIps: ['203.0.113.10/32'],
  emergencyStopContact: 'SOC Lead (+1-555-0100)',
  dataHandling: 'Purge captured data within 14 days of publication.',
  signedBy: 'Alex Morgan, CISO',
  signedDate: '2026-12-08',
  documentEvidenceId: 'ev_roe_01',
};

describe('Task 1.4: gates map completeness', () => {
  it('implements a pure evaluator function for every GateKey in enums.ts', () => {
    expect(Object.isFrozen(gates)).toBe(true);
    expect(Object.keys(gates).sort()).toEqual([...GateKeyValues].sort());
    for (const key of GateKeyValues) {
      expect(typeof gates[key]).toBe('function');
    }
  });
});

describe('Task 1.4: audit status transition machine (FR-11, FR-31, FR-95, FR-96, FR-99)', () => {
  const config = loadRealProfilesConfig();
  const internalVulnProfile = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);

  const readyInternalAudit: AuditForStatusCheck = {
    authorization: VALID_AUTH,
    scope: VALID_SCOPE,
    partyDetails: {
      purpose: 'ROUTINE_CONTROL_CHECK',
      independenceNote: 'Security team does not operate the audited application.',
    },
    objectiveDetails: {},
  };

  it('enforces the complete 6 x 6 x 5 (180 combinations) status x role transition matrix', () => {
    const expectedAllowedEdges = new Set([
      'DRAFT->IN_PROGRESS',
      'IN_PROGRESS->IN_REVIEW',
      'IN_REVIEW->IN_PROGRESS',
      'IN_REVIEW->PUBLISHED',
      'PUBLISHED->CLOSED',
      'CLOSED->ARCHIVED',
    ]);
    const leadOnlyEdges = new Set([
      'IN_REVIEW->PUBLISHED',
      'PUBLISHED->CLOSED',
      'CLOSED->ARCHIVED',
    ]);

    let checked = 0;

    for (const from of AuditStatusValues) {
      for (const to of AuditStatusValues) {
        const edgeKey = `${from}->${to}`;
        const isEdgeValid = expectedAllowedEdges.has(edgeKey);

        expect(ALLOWED_AUDIT_TRANSITIONS[from].includes(to)).toBe(isEdgeValid);

        for (const role of RoleValues) {
          checked += 1;
          // Publishing needs child data (fails closed without it); an empty set is a clean audit.
          const res = canTransition(from, to, role, internalVulnProfile, readyInternalAudit, {});

          if (!isEdgeValid) {
            expect(res.allowed).toBe(false);
            expect(res.reasonCode).toBe('INVALID_TRANSITION');
            expect(res.reasons.length).toBeGreaterThan(0);
            continue;
          }

          const isRoleAllowed = leadOnlyEdges.has(edgeKey)
            ? role === 'OWNER' || role === 'LEAD_AUDITOR'
            : role === 'OWNER' || role === 'LEAD_AUDITOR' || role === 'AUDITOR';

          if (!isRoleAllowed) {
            expect(res.allowed).toBe(false);
            expect(res.reasonCode).toBe('FORBIDDEN_ROLE');
            expect(res.reasons[0]).toContain(role);
          } else {
            expect(res).toEqual({ allowed: true, reasons: [] });
          }
        }
      }
    }

    expect(checked).toBe(180);
  });

  it('checks FORBIDDEN_ROLE before preconditions so unauthorized roles do not leak 422 state', () => {
    const incompleteAudit: AuditForStatusCheck = {
      authorization: null,
      partyDetails: {},
      objectiveDetails: {},
    };

    const viewerStart = canTransition(
      'DRAFT',
      'IN_PROGRESS',
      'VIEWER',
      internalVulnProfile,
      incompleteAudit,
    );
    expect(viewerStart.allowed).toBe(false);
    expect(viewerStart.reasonCode).toBe('FORBIDDEN_ROLE');

    const auditorPublish = canTransition(
      'IN_REVIEW',
      'PUBLISHED',
      'AUDITOR',
      internalVulnProfile,
      incompleteAudit,
    );
    expect(auditorPublish.allowed).toBe(false);
    expect(auditorPublish.reasonCode).toBe('FORBIDDEN_ROLE');
  });

  it('blocks leaving DRAFT without authorization, valid scope, required fields, or signed RoE', () => {
    // 1. Missing authorization (FR-11)
    const noAuth = canTransition('DRAFT', 'IN_PROGRESS', 'LEAD_AUDITOR', internalVulnProfile, {
      ...readyInternalAudit,
      authorization: null,
    });
    expect(noAuth.allowed).toBe(false);
    expect(noAuth.reasonCode).toBe('PRECONDITION_FAILED');
    expect(noAuth.reasons.join(' ')).toMatch(/authorization/i);

    // Date object in authorization.date is accepted
    const dateObjAuth = canTransition('DRAFT', 'IN_PROGRESS', 'AUDITOR', internalVulnProfile, {
      ...readyInternalAudit,
      authorization: { ...VALID_AUTH, date: new Date('2026-12-08T00:00:00Z') },
    });
    expect(dateObjAuth.allowed).toBe(true);

    // 2. Invalid scope (windowEnd < windowStart)
    const badScope = canTransition('DRAFT', 'IN_PROGRESS', 'LEAD_AUDITOR', internalVulnProfile, {
      ...readyInternalAudit,
      scope: { inScope: ['https://a.test'], windowStart: '2026-12-20', windowEnd: '2026-12-10' },
    });
    expect(badScope.allowed).toBe(false);
    expect(badScope.reasonCode).toBe('PRECONDITION_FAILED');
    expect(badScope.reasons.join(' ')).toMatch(/windowEnd/i);

    // 3. External audit missing independenceDeclaration & required party/objective fields (FR-95)
    const externalCompliance = resolveProfile(config, 'EXTERNAL', ['COMPLIANCE']);
    const missingExternal = canTransition(
      'DRAFT',
      'IN_PROGRESS',
      'LEAD_AUDITOR',
      externalCompliance,
      {
        authorization: VALID_AUTH,
        partyDetails: { auditee: 'aud_1' },
        objectiveDetails: { COMPLIANCE: { frameworks: [] } },
      },
    );
    expect(missingExternal.allowed).toBe(false);
    expect(missingExternal.reasonCode).toBe('PRECONDITION_FAILED');
    expect(missingExternal.reasons.join(' ')).toMatch(/Independence/i);
    expect(missingExternal.reasons.join(' ')).toMatch(/Frameworks in scope/i);

    // 4. Penetration test with unsigned RoE cannot leave DRAFT (FR-99 / PLAN 5.8)
    const pentestProfile = resolveProfile(config, 'INTERNAL', ['PENETRATION_SOCIAL_ENGINEERING']);
    const {
      signedBy: _sb,
      signedDate: _sd,
      documentEvidenceId: _ev,
      ...unsignedRoe
    } = VALID_SIGNED_ROE;
    const unsignedStart = canTransition('DRAFT', 'IN_PROGRESS', 'LEAD_AUDITOR', pentestProfile, {
      ...readyInternalAudit,
      objectiveDetails: {
        PENETRATION_SOCIAL_ENGINEERING: {
          rulesOfEngagement: unsignedRoe,
          testApproach: 'GREY_BOX',
        },
      },
    });
    expect(unsignedStart.allowed).toBe(false);
    expect(unsignedStart.reasonCode).toBe('PRECONDITION_FAILED');
    expect(unsignedStart.reasons.join(' ')).toMatch(
      /Rules of engagement must be completed and signed/,
    );

    const signedStart = canTransition('DRAFT', 'IN_PROGRESS', 'LEAD_AUDITOR', pentestProfile, {
      ...readyInternalAudit,
      objectiveDetails: {
        PENETRATION_SOCIAL_ENGINEERING: {
          rulesOfEngagement: {
            ...VALID_SIGNED_ROE,
            signedDate: '2026-12-08T00:00:00Z',
          },
          testApproach: 'GREY_BOX',
        },
      },
    });
    expect(signedStart).toEqual({ allowed: true, reasons: [] });
  });

  it('enforces publish gates on IN_REVIEW -> PUBLISHED via canTransition', () => {
    const externalVuln = resolveProfile(config, 'EXTERNAL', ['VULNERABILITY_CONFIGURATION']);
    const externalAuditNoOpinion: AuditForStatusCheck = {
      authorization: VALID_AUTH,
      partyDetails: {
        auditee: 'aud_client',
        assessorFirm: 'Assurance Partners',
        accreditation: 'CPA_FIRM_AICPA',
        engagementType: 'INDEPENDENT_PENTEST',
        independenceDeclaration: 'No conflicts.',
        periodUnderReview: { start: '2026-01-01', end: '2026-12-01' },
      },
      objectiveDetails: {},
    };

    // Blocked when opinion is missing even without passing child data
    const blockedNoOpinion = canTransition(
      'IN_REVIEW',
      'PUBLISHED',
      'LEAD_AUDITOR',
      externalVuln,
      externalAuditNoOpinion,
    );
    expect(blockedNoOpinion.allowed).toBe(false);
    expect(blockedNoOpinion.reasonCode).toBe('PRECONDITION_FAILED');
    expect(blockedNoOpinion.reasons.join(' ')).toMatch(/opinion/i);

    const externalAuditWithOpinion: AuditForStatusCheck = {
      ...externalAuditNoOpinion,
      opinion: { value: 'CONFORMS', statement: 'Controls operated effectively.' },
    };

    // Blocked when data contains an unverified High finding
    const blockedUnverifiedFinding = canTransition(
      'IN_REVIEW',
      'PUBLISHED',
      'LEAD_AUDITOR',
      externalVuln,
      externalAuditWithOpinion,
      {
        findings: [
          {
            code: 'F-001',
            likelihood: 4,
            impact: 4,
            manuallyVerified: false,
            classification: 'MAJOR_NONCONFORMITY',
          },
        ],
      },
    );
    expect(blockedUnverifiedFinding.allowed).toBe(false);
    expect(blockedUnverifiedFinding.reasons.join(' ')).toMatch(/F-001/);

    // Allowed once verified
    const allowedPublish = canTransition(
      'IN_REVIEW',
      'PUBLISHED',
      'OWNER',
      externalVuln,
      externalAuditWithOpinion,
      {
        findings: [
          {
            code: 'F-001',
            likelihood: 4,
            impact: 4,
            manuallyVerified: true,
            classification: 'MAJOR_NONCONFORMITY',
          },
        ],
      },
    );
    expect(allowedPublish).toEqual({ allowed: true, reasons: [] });

    // Fails closed when child data is omitted, even if every audit-resident gate passes:
    // otherwise an unverified High finding (FR-43) could be published by skipping `data`.
    const noData = canTransition(
      'IN_REVIEW',
      'PUBLISHED',
      'LEAD_AUDITOR',
      externalVuln,
      externalAuditWithOpinion,
    );
    expect(noData.allowed).toBe(false);
    expect(noData.reasonCode).toBe('PRECONDITION_FAILED');
    expect(noData.reasons.join(' ')).toMatch(/must be supplied/i);
  });

  it('rejects prototype keys as status values instead of throwing', () => {
    const profile = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);
    for (const key of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
      const audit = canTransition(key as never, 'PUBLISHED', 'OWNER', profile, {});
      expect(audit.reasonCode).toBe('INVALID_TRANSITION');
      const finding = canTransitionFinding(key as never, 'OPEN');
      expect(finding.reasonCode).toBe('INVALID_TRANSITION');
    }
  });
});

describe('Task 1.4: publishBlockers, all 13 GateKeys, and publishWarnings', () => {
  const config = loadRealProfilesConfig();

  const baseInternalParty = {
    purpose: 'ROUTINE_CONTROL_CHECK',
    independenceNote: 'Independent team.',
  };

  it('always blocks missing authorization and unverified High/Critical findings (FR-11, FR-43) without duplicates', () => {
    // Even on INTERNAL + COMPLIANCE (which does not list high_findings_manually_verified in YAML), FR-43 is enforced
    const internalCompliance = resolveProfile(config, 'INTERNAL', ['COMPLIANCE']);
    const auditNoAuth: AuditForStatusCheck = {
      authorization: undefined,
      partyDetails: baseInternalParty,
      objectiveDetails: { COMPLIANCE: { frameworks: ['SOC2'] } },
    };

    const blockers = publishBlockers(auditNoAuth, internalCompliance, {
      controlStatuses: [{ controlRef: 'SOC2/CC6.1', derivedStatus: 'MET' }],
      findings: [
        { code: 'F-001', riskLevel: 'HIGH', manuallyVerified: false },
        { code: 'F-002', riskLevel: 'CRITICAL', manuallyVerified: false },
        { code: 'F-003', riskLevel: 'MEDIUM', manuallyVerified: false },
        {
          code: 'F-004',
          riskLevel: 'CRITICAL',
          status: 'FALSE_POSITIVE',
          manuallyVerified: false,
        },
        // Stale riskLevel: LOW with 4x4 coordinates must still be caught as HIGH
        { code: 'F-005', likelihood: 4, impact: 4, riskLevel: 'LOW', manuallyVerified: false },
      ],
    });

    expect(blockers.map((b) => b.code)).toEqual([
      'missing_authorization',
      'high_findings_manually_verified',
    ]);
    const fr43Message = blockers[1]!.message;
    expect(fr43Message).toContain('F-001');
    expect(fr43Message).toContain('F-002');
    expect(fr43Message).toContain('F-005');
    expect(fr43Message).not.toContain('F-003');
    expect(fr43Message).not.toContain('F-004');

    // On VULNERABILITY_CONFIGURATION (which lists high_findings_manually_verified in YAML), it still fires once
    const internalVuln = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);
    const vulnBlockers = publishBlockers(
      { authorization: VALID_AUTH, partyDetails: baseInternalParty, objectiveDetails: {} },
      internalVuln,
      { findings: [{ code: 'F-010', likelihood: 5, impact: 4, manuallyVerified: false }] },
    );
    expect(vulnBlockers).toHaveLength(1);
    expect(vulnBlockers[0]?.code).toBe('high_findings_manually_verified');
  });

  it('blocks publishing while AI-drafted text is unreviewed (FR-82)', () => {
    const internalVuln = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);
    const audit: AuditForStatusCheck = {
      authorization: VALID_AUTH,
      partyDetails: baseInternalParty,
      objectiveDetails: {},
    };
    const blockers = publishBlockers(audit, internalVuln, {
      summaryOverviewIsAiDraft: true,
      findings: [
        { code: 'F-001', riskLevel: 'LOW', remediationIsAiDraft: true },
        { code: 'F-002', riskLevel: 'LOW', remediationIsAiDraft: false },
        { code: 'F-003', riskLevel: 'LOW', status: 'FALSE_POSITIVE', remediationIsAiDraft: true },
      ],
    });
    expect(blockers.map((b) => [b.code, b.field])).toEqual([
      ['unreviewed_ai_draft', 'summaryOverview'],
      ['unreviewed_ai_draft', 'remediation'],
    ]);
    expect(blockers[1]?.message).toContain('F-001');
    expect(blockers[1]?.message).not.toContain('F-002');
    expect(blockers[1]?.message).not.toContain('F-003');

    expect(
      publishBlockers(audit, internalVuln, {
        summaryOverviewIsAiDraft: false,
        findings: [{ code: 'F-001', riskLevel: 'LOW', remediationIsAiDraft: false }],
      }),
    ).toEqual([]);
  });

  it('enforces party gates: independence_note_present, contract_reference_present, independence_declaration_present', () => {
    const internalVuln = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);
    const b1 = publishBlockers(
      {
        authorization: VALID_AUTH,
        partyDetails: { purpose: 'OTHER', independenceNote: '  ' },
        objectiveDetails: {},
      },
      internalVuln,
    );
    expect(b1.map((b) => b.code)).toEqual(['independence_note_present']);

    const secondPartyVuln = resolveProfile(config, 'SECOND_PARTY', ['VULNERABILITY_CONFIGURATION']);
    const b2 = publishBlockers(
      {
        authorization: VALID_AUTH,
        partyDetails: {
          auditee: 'aud_1',
          contractReference: '',
          dataShared: ['PII'],
          contractualRequirements: ['SOC 2'],
        },
        objectiveDetails: {},
      },
      secondPartyVuln,
    );
    expect(b2.map((b) => b.code)).toEqual(['contract_reference_present']);

    const externalVuln = resolveProfile(config, 'EXTERNAL', ['VULNERABILITY_CONFIGURATION']);
    const b3 = publishBlockers(
      {
        authorization: VALID_AUTH,
        partyDetails: {
          auditee: 'aud_1',
          assessorFirm: 'Firm',
          accreditation: 'PCI_QSA',
          engagementType: 'PCI_DSS_ROC',
          independenceDeclaration: '',
          periodUnderReview: { start: '2026-01-01', end: '2026-12-01' },
        },
        objectiveDetails: {},
        opinion: { value: 'CONFORMS', statement: 'Conforms in all material respects.' },
      },
      externalVuln,
    );
    expect(b3.map((b) => b.code)).toEqual(['independence_declaration_present']);
  });

  it('enforces EXTERNAL gates: opinion_recorded and all_findings_classified (FR-95)', () => {
    const externalVuln = resolveProfile(config, 'EXTERNAL', ['VULNERABILITY_CONFIGURATION']);
    const validExternalParty = {
      auditee: 'aud_1',
      assessorFirm: 'Firm',
      accreditation: 'ISO_CERTIFICATION_BODY',
      engagementType: 'ISO27001_STAGE2',
      independenceDeclaration: 'Independent.',
      periodUnderReview: { start: '2026-01-01', end: '2026-12-01' },
    };

    const blocked = publishBlockers(
      {
        authorization: VALID_AUTH,
        partyDetails: validExternalParty,
        objectiveDetails: {},
        opinion: { value: 'CONFORMS', statement: '   ' },
      },
      externalVuln,
      {
        findings: [
          { code: 'F-001', likelihood: 2, impact: 2 },
          { code: 'F-002', likelihood: 2, impact: 2, status: 'FALSE_POSITIVE' },
        ],
      },
    );

    expect(blocked.map((b) => b.code)).toEqual(
      expect.arrayContaining(['opinion_recorded', 'all_findings_classified']),
    );
    const classMsg = blocked.find((b) => b.code === 'all_findings_classified')!.message;
    expect(classMsg).toContain('F-001');
    expect(classMsg).not.toContain('F-002');

    const unblocked = publishBlockers(
      {
        authorization: VALID_AUTH,
        partyDetails: validExternalParty,
        objectiveDetails: {},
        opinion: {
          value: 'CONFORMS_WITH_EXCEPTIONS',
          statement: 'Minor nonconformity noted on logging retention.',
          decidedAt: new Date('2026-12-08T15:00:00Z'),
        },
      },
      externalVuln,
      {
        findings: [
          {
            code: 'F-001',
            likelihood: 2,
            impact: 2,
            classification: 'MINOR_NONCONFORMITY',
          },
          { code: 'F-002', likelihood: 2, impact: 2, status: 'FALSE_POSITIVE' },
        ],
      },
    );
    expect(unblocked).toEqual([]);
  });

  it('enforces COMPLIANCE gate: every_in_scope_control_has_status (FR-97)', () => {
    const internalCompliance = resolveProfile(config, 'INTERNAL', ['COMPLIANCE']);
    const audit: AuditForStatusCheck = {
      authorization: VALID_AUTH,
      partyDetails: baseInternalParty,
      objectiveDetails: { COMPLIANCE: { frameworks: ['ISO27001-2022'] } },
    };

    // Empty controlStatuses blocks
    expect(publishBlockers(audit, internalCompliance, { controlStatuses: [] })).toHaveLength(1);

    // NOT_ASSESSED and override without justification both block
    const blocked = publishBlockers(audit, internalCompliance, {
      controlStatuses: [
        { controlRef: 'ISO27001-2022/A.5.1', derivedStatus: 'NOT_ASSESSED' },
        {
          controlRef: 'ISO27001-2022/A.8.8',
          derivedStatus: 'NOT_MET',
          overrideStatus: 'MET',
          overrideJustification: '  ',
        },
      ],
    });
    expect(blocked).toHaveLength(2);
    expect(blocked[0]?.message).toContain('ISO27001-2022/A.5.1');
    expect(blocked[1]?.message).toContain('ISO27001-2022/A.8.8');

    // Large catalogs name the first 10 controls and count the rest
    const manyUnassessed = publishBlockers(audit, internalCompliance, {
      controlStatuses: Array.from({ length: 253 }, (_, idx) => ({
        controlRef: `C-${idx + 1}`,
        derivedStatus: 'NOT_ASSESSED' as const,
      })),
    });
    expect(manyUnassessed[0]?.message).toContain('253 unassessed: C-1, ');
    expect(manyUnassessed[0]?.message).toContain('C-10 and 243 more)');
    expect(manyUnassessed[0]?.message).not.toContain('C-11');

    // MET, PARTIALLY_MET, NOT_MET, NOT_COVERED, and justified override all pass
    const passed = publishBlockers(audit, internalCompliance, {
      controlStatuses: [
        { controlRef: 'ISO27001-2022/A.5.1', derivedStatus: 'MET' },
        { controlRef: 'ISO27001-2022/A.5.2', derivedStatus: 'PARTIALLY_MET' },
        { controlRef: 'ISO27001-2022/A.5.3', derivedStatus: 'NOT_MET' },
        { controlRef: 'ISO27001-2022/A.8.24', derivedStatus: 'NOT_COVERED' },
        {
          controlRef: 'ISO27001-2022/A.8.8',
          derivedStatus: 'NOT_ASSESSED',
          overrideStatus: 'MET',
          overrideJustification: 'Verified via out-of-band patch management evidence.',
        },
      ],
    });
    expect(passed).toEqual([]);
  });

  it('enforces PENTEST/SE gates: rules_of_engagement_signed, high_findings_have_cvss, social_engineering_approved (FR-99)', () => {
    const pentestProfile = resolveProfile(config, 'INTERNAL', ['PENETRATION_SOCIAL_ENGINEERING']);
    const validAudit: AuditForStatusCheck = {
      authorization: VALID_AUTH,
      partyDetails: baseInternalParty,
      objectiveDetails: {
        PENETRATION_SOCIAL_ENGINEERING: {
          rulesOfEngagement: VALID_SIGNED_ROE,
          testApproach: 'BLACK_BOX',
        },
      },
    };

    // High finding with CVSS 3.1 (not 4.0) and SE campaign without evidenceId both block
    const blocked = publishBlockers(validAudit, pentestProfile, {
      findings: [
        {
          code: 'F-001',
          likelihood: 4,
          impact: 4,
          manuallyVerified: true,
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        },
        {
          code: 'F-002',
          likelihood: 2,
          impact: 2,
          manuallyVerified: false,
        },
      ],
      seCampaigns: [
        {
          id: 'se_1',
          type: 'PHISHING',
          approval: { name: 'Alex Morgan', role: 'CISO', date: '2026-12-08' },
        },
      ],
    });
    expect(blocked.map((b) => b.code)).toEqual(
      expect.arrayContaining(['high_findings_have_cvss', 'social_engineering_approved']),
    );
    expect(blocked.find((b) => b.code === 'high_findings_have_cvss')?.message).toContain('F-001');
    expect(blocked.find((b) => b.code === 'high_findings_have_cvss')?.message).not.toContain(
      'F-002',
    );

    // Technical pentest with 0 SE campaigns, valid CVSS 4.0, and repro steps passes
    const passedZeroSe = publishBlockers(validAudit, pentestProfile, {
      findings: [
        {
          code: 'F-001',
          likelihood: 4,
          impact: 4,
          manuallyVerified: true,
          cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
          hasReproSteps: true,
        },
      ],
      seCampaigns: [],
    });
    expect(passedZeroSe).toEqual([]);

    // Approved SE campaign passes
    const passedWithSe = publishBlockers(validAudit, pentestProfile, {
      seCampaigns: [
        {
          id: 'se_1',
          type: 'PHISHING',
          approval: {
            name: 'Alex Morgan',
            role: 'CISO',
            date: new Date('2026-12-08T00:00:00Z'),
            evidenceId: 'ev_se_approval_1',
          },
        },
      ],
    });
    expect(passedWithSe).toEqual([]);

    // Zod 4 .partial() derivation works on SeCampaignApprovalBaseSchema
    const partialApproval =
      SeCampaignApprovalBaseSchema.partial().superRefine(refineSeCampaignApproval);
    expect(partialApproval.safeParse({ name: 'Alex', evidenceId: 'ev_1' }).success).toBe(true);
    expect(partialApproval.safeParse({ name: 'Alex' }).success).toBe(false);
  });

  it('enforces RISK_ASSESSMENT gates: risks_above_appetite_have_treatment and accepted_risks_have_approver (FR-100)', () => {
    const riskProfile = resolveProfile(config, 'INTERNAL', ['RISK_ASSESSMENT']);
    const audit: AuditForStatusCheck = {
      authorization: VALID_AUTH,
      partyDetails: baseInternalParty,
      objectiveDetails: {
        RISK_ASSESSMENT: {
          methodology: 'ISO_27005',
          riskAppetite: 9,
        },
      },
    };

    const blocked = publishBlockers(audit, riskProfile, {
      riskEntries: [
        // Score 9 <= appetite 9: untreated is fine
        { code: 'R-001', residualLikelihood: 3, residualImpact: 3, treatment: null },
        // Score 12 > appetite 9: untreated blocks!
        { code: 'R-002', residualLikelihood: 4, residualImpact: 3, treatment: null },
        // Accepted by AUDITOR role blocks!
        {
          code: 'R-003',
          residualLikelihood: 4,
          residualImpact: 4,
          treatment: 'ACCEPT',
          acceptedById: 'usr_auditor',
          acceptedByRole: 'AUDITOR',
          acceptedAt: '2026-12-08',
        },
        // Accepted without date blocks!
        {
          code: 'R-004',
          residualLikelihood: 2,
          residualImpact: 2,
          treatment: 'ACCEPT',
          acceptedByExternal: 'VP of Risk',
          acceptedAt: null,
        },
      ],
    });

    expect(blocked.map((b) => b.code)).toEqual([
      'risks_above_appetite_have_treatment',
      'accepted_risks_have_approver',
    ]);
    expect(blocked[0]?.message).toContain('R-002');
    expect(blocked[0]?.message).not.toContain('R-001');
    expect(blocked[1]?.message).toContain('R-003');
    expect(blocked[1]?.message).toContain('R-004');

    const passed = publishBlockers(audit, riskProfile, {
      riskEntries: [
        { code: 'R-001', residualLikelihood: 3, residualImpact: 3, treatment: null },
        { code: 'R-002', residualLikelihood: 4, residualImpact: 3, treatment: 'MITIGATE' },
        {
          code: 'R-003',
          residualLikelihood: 4,
          residualImpact: 4,
          treatment: 'ACCEPT',
          acceptedById: 'usr_lead',
          acceptedByRole: 'LEAD_AUDITOR',
          acceptedAt: new Date('2026-12-08T12:00:00Z'),
        },
        {
          code: 'R-004',
          residualLikelihood: 3,
          residualImpact: 4,
          treatment: 'ACCEPT',
          acceptedByExternal: 'Jane Doe, VP Risk',
          acceptedAt: '2026-12-08',
        },
      ],
    });
    expect(passed).toEqual([]);
  });

  it('enforces EVENT_DRIVEN gate: root_cause_recorded_for_incidents only for incidents and data breaches (FR-101)', () => {
    const eventProfile = resolveProfile(config, 'INTERNAL', ['EVENT_DRIVEN']);

    for (const incidentTrigger of ['SECURITY_INCIDENT', 'DATA_BREACH'] as const) {
      const missingRootCause: AuditForStatusCheck = {
        authorization: VALID_AUTH,
        partyDetails: baseInternalParty,
        objectiveDetails: {
          EVENT_DRIVEN: {
            trigger: incidentTrigger,
            triggerDate: '2026-12-01',
            deadline: '2026-12-15',
          },
        },
      };
      const blocked = publishBlockers(missingRootCause, eventProfile);
      expect(blocked.map((b) => b.code)).toEqual(['root_cause_recorded_for_incidents']);

      const withRootCause: AuditForStatusCheck = {
        ...missingRootCause,
        objectiveDetails: {
          EVENT_DRIVEN: {
            trigger: incidentTrigger,
            triggerDate: '2026-12-01',
            deadline: '2026-12-15',
            rootCause: 'Leaked long-lived service account key in build log.',
          },
        },
      };
      expect(publishBlockers(withRootCause, eventProfile)).toEqual([]);
    }

    // Non-incident trigger (NEW_CRITICAL_VENDOR) does not require rootCause
    const vendorEvent: AuditForStatusCheck = {
      authorization: VALID_AUTH,
      partyDetails: baseInternalParty,
      objectiveDetails: {
        EVENT_DRIVEN: {
          trigger: 'NEW_CRITICAL_VENDOR',
          triggerDate: '2026-12-01',
          deadline: '2026-12-15',
        },
      },
    };
    expect(publishBlockers(vendorEvent, eventProfile)).toEqual([]);
  });

  it('reports NOT_STARTED items and findings without remediation as non-blocking warnings', () => {
    const internalVuln = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);
    const audit: AuditForStatusCheck = {
      authorization: VALID_AUTH,
      partyDetails: baseInternalParty,
      objectiveDetails: {},
    };

    const gate = evaluatePublishGate(audit, internalVuln, {
      items: [
        { itemKey: 'AC-01', result: 'PASS' },
        { itemKey: 'AC-02', result: 'NOT_STARTED' },
        { itemKey: 'AC-03', result: 'NOT_STARTED' },
      ],
      findings: [
        { code: 'F-001', likelihood: 2, impact: 2, remediation: '' },
        { code: 'F-002', likelihood: 2, impact: 2, remediation: 'Enable HSTS preload.' },
        { code: 'F-003', likelihood: 3, impact: 3, status: 'FALSE_POSITIVE', remediation: null },
      ],
    });

    expect(gate.canPublish).toBe(true);
    expect(gate.blockers).toEqual([]);
    expect(gate.warnings).toEqual([
      {
        code: 'items_not_started',
        severity: 'warning',
        count: 2,
        message: '2 checklist items are still NOT_STARTED.',
      },
      {
        code: 'findings_without_remediation',
        severity: 'warning',
        count: 1,
        message: '1 finding has no remediation guidance.',
      },
    ]);
    expect(publishWarnings({})).toEqual([]);
  });

  it('emits non-blocking missing_executive_summary warning when summaryPosition is FIRST and no reviewed overview is present (FR-114)', () => {
    const pentestProfile = resolveProfile(config, 'INTERNAL', ['PENETRATION_SOCIAL_ENGINEERING']);
    const internalVuln = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);
    const readyPentestAudit: AuditForStatusCheck = {
      authorization: VALID_AUTH,
      scope: VALID_SCOPE,
      partyDetails: baseInternalParty,
      objectiveDetails: {
        PENETRATION_SOCIAL_ENGINEERING: {
          rulesOfEngagement: VALID_SIGNED_ROE,
          testApproach: 'GREY_BOX',
        },
      },
    };

    // Missing overview on FIRST summaryPosition -> non-blocking warning
    const gateMissing = evaluatePublishGate(readyPentestAudit, pentestProfile, {
      hasReviewedSummaryOverview: false,
    });
    expect(gateMissing.canPublish).toBe(true);
    expect(gateMissing.blockers).toEqual([]);
    expect(gateMissing.warnings).toEqual([
      {
        code: 'missing_executive_summary',
        severity: 'warning',
        count: 1,
        message: 'No reviewed executive summary has been written for this report.',
      },
    ]);

    // Unreviewed AI draft also warns for missing reviewed executive summary (in addition to AI draft blocker)
    const gateAiDraft = evaluatePublishGate(readyPentestAudit, pentestProfile, {
      summaryOverviewIsAiDraft: true,
      hasReviewedSummaryOverview: true,
    });
    expect(gateAiDraft.warnings.map((w) => w.code)).toContain('missing_executive_summary');

    // Reviewed overview present -> warning cleared
    const gateWithOverview = evaluatePublishGate(readyPentestAudit, pentestProfile, {
      summaryOverviewIsAiDraft: false,
      hasReviewedSummaryOverview: true,
    });
    expect(gateWithOverview.canPublish).toBe(true);
    expect(gateWithOverview.warnings).toEqual([]);

    // AFTER_SECTIONS profile never emits missing_executive_summary
    expect(publishWarnings({ hasReviewedSummaryOverview: false }, internalVuln)).toEqual([]);
  });
});

describe('Task 1.4: finding status transitions (FR-40, PLAN 1.4)', () => {
  it('enforces the complete 6 x 6 finding transition matrix with VERIFIED reachable ONLY from FIXED', () => {
    const expectedMap: Record<FindingStatus, readonly FindingStatus[]> = {
      OPEN: ['IN_REMEDIATION', 'FIXED', 'ACCEPTED_RISK', 'FALSE_POSITIVE'],
      IN_REMEDIATION: ['OPEN', 'FIXED', 'ACCEPTED_RISK', 'FALSE_POSITIVE'],
      FIXED: ['VERIFIED', 'IN_REMEDIATION', 'OPEN'],
      VERIFIED: ['OPEN'],
      ACCEPTED_RISK: ['OPEN'],
      FALSE_POSITIVE: ['OPEN'],
    };

    for (const from of FindingStatusValues) {
      expect(ALLOWED_FINDING_TRANSITIONS[from]).toEqual(expectedMap[from]);

      for (const to of FindingStatusValues) {
        const res = canTransitionFinding(from, to);
        const shouldAllow = expectedMap[from].includes(to);

        expect(res.allowed).toBe(shouldAllow);
        if (to === 'VERIFIED') {
          expect(res.allowed).toBe(from === 'FIXED');
        }
        if (!shouldAllow) {
          expect(res.reasonCode).toBe('INVALID_TRANSITION');
        }
      }
    }
  });

  it('enforces role restrictions on finding transitions when role is provided', () => {
    // AUDITOR can move OPEN -> FIXED and FIXED -> VERIFIED, but cannot accept or revoke ACCEPTED_RISK
    expect(canTransitionFinding('OPEN', 'FIXED', 'AUDITOR').allowed).toBe(true);
    expect(canTransitionFinding('FIXED', 'VERIFIED', 'AUDITOR').allowed).toBe(true);

    const auditorAccept = canTransitionFinding('OPEN', 'ACCEPTED_RISK', 'AUDITOR');
    expect(auditorAccept.allowed).toBe(false);
    expect(auditorAccept.reasonCode).toBe('FORBIDDEN_ROLE');

    const auditorRevokeAccept = canTransitionFinding('ACCEPTED_RISK', 'OPEN', 'AUDITOR');
    expect(auditorRevokeAccept.allowed).toBe(false);
    expect(auditorRevokeAccept.reasonCode).toBe('FORBIDDEN_ROLE');

    expect(canTransitionFinding('OPEN', 'ACCEPTED_RISK', 'LEAD_AUDITOR').allowed).toBe(true);
    expect(canTransitionFinding('ACCEPTED_RISK', 'OPEN', 'OWNER').allowed).toBe(true);

    // VIEWER and AUDITEE_RESPONDER cannot change finding status
    for (const restrictedRole of ['VIEWER', 'AUDITEE_RESPONDER'] as const) {
      const res = canTransitionFinding('OPEN', 'IN_REMEDIATION', restrictedRole);
      expect(res.allowed).toBe(false);
      expect(res.reasonCode).toBe('FORBIDDEN_ROLE');
    }
  });
});
