import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  ActivityAction,
  ActivityEntityType,
  ALLOWED_FINDING_TRANSITIONS,
  AuditProfilesConfigSchema,
  AuditStatusValues,
  canTransition,
  canTransitionFinding,
  DEFAULT_REAUDIT_MONTHS,
  DEFAULT_SLA_DAYS,
  describeAuditActivityEntry,
  FindingStatusValues,
  isAuditEditableForRetest,
  isRetestSeedableFindingStatus,
  ProposedRulesOfEngagementHtmlInputSchema,
  proposeFollowUps,
  publishBlockers,
  resolveProfile,
  RetestOutcomeValues,
  retestResultStatus,
  UpdateRetestItemInputSchema,
  validateRetestItemOutcome,
  type AuditForStatusCheck,
  type AuditProfilesConfig,
  type FindingStatus,
  type RetestOutcome,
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
  allowedTechniques: ['Authenticated web testing'],
  forbiddenTechniques: ['Volumetric DoS'],
  testingWindows: '08:00-18:00 UTC',
  sourceIps: ['203.0.113.10/32'],
  emergencyStopContact: 'SOC Lead (+1-555-0100)',
  dataHandling: 'Purge captured data within 14 days of publication.',
  signedBy: 'Alex Morgan, CISO',
  signedDate: '2026-12-08',
  documentEvidenceId: 'ev_roe_01',
};

describe('Task 10.4 — Re-test core domain rules (FR-113)', () => {
  describe('retestResultStatus across every (FindingStatus × RetestOutcome) pair', () => {
    const EXPECTED_MATRIX: Readonly<
      Record<FindingStatus, Readonly<Record<RetestOutcome, FindingStatus>>>
    > = {
      OPEN: {
        PENDING: 'OPEN',
        FIXED: 'VERIFIED',
        PARTIALLY_FIXED: 'OPEN',
        NOT_FIXED: 'OPEN',
        NOT_TESTED: 'OPEN',
      },
      IN_REMEDIATION: {
        PENDING: 'IN_REMEDIATION',
        FIXED: 'VERIFIED',
        PARTIALLY_FIXED: 'IN_REMEDIATION',
        NOT_FIXED: 'IN_REMEDIATION',
        NOT_TESTED: 'IN_REMEDIATION',
      },
      FIXED: {
        PENDING: 'FIXED',
        FIXED: 'VERIFIED',
        PARTIALLY_FIXED: 'OPEN',
        NOT_FIXED: 'OPEN',
        NOT_TESTED: 'FIXED',
      },
      VERIFIED: {
        PENDING: 'VERIFIED',
        FIXED: 'VERIFIED',
        PARTIALLY_FIXED: 'OPEN',
        NOT_FIXED: 'OPEN',
        NOT_TESTED: 'VERIFIED',
      },
      ACCEPTED_RISK: {
        PENDING: 'ACCEPTED_RISK',
        FIXED: 'ACCEPTED_RISK',
        PARTIALLY_FIXED: 'ACCEPTED_RISK',
        NOT_FIXED: 'ACCEPTED_RISK',
        NOT_TESTED: 'ACCEPTED_RISK',
      },
      FALSE_POSITIVE: {
        PENDING: 'FALSE_POSITIVE',
        FIXED: 'FALSE_POSITIVE',
        PARTIALLY_FIXED: 'FALSE_POSITIVE',
        NOT_FIXED: 'FALSE_POSITIVE',
        NOT_TESTED: 'FALSE_POSITIVE',
      },
    };

    for (const status of FindingStatusValues) {
      for (const outcome of RetestOutcomeValues) {
        const expected = EXPECTED_MATRIX[status][outcome];
        it(`maps (${status}, ${outcome}) -> ${expected}`, () => {
          expect(retestResultStatus(status, outcome)).toBe(expected);
        });
      }
    }

    it('keeps ALLOWED_FINDING_TRANSITIONS untouched (OPEN cannot directly transition to VERIFIED manually)', () => {
      expect(ALLOWED_FINDING_TRANSITIONS.OPEN).not.toContain('VERIFIED');
      expect(canTransitionFinding('OPEN', 'VERIFIED', 'LEAD_AUDITOR').allowed).toBe(false);
    });
  });

  describe('seedable finding statuses and audit editability for re-tests', () => {
    it('includes only OPEN, IN_REMEDIATION, and FIXED when seeding re-test items', () => {
      expect(FindingStatusValues.filter((status) => isRetestSeedableFindingStatus(status))).toEqual(
        ['OPEN', 'IN_REMEDIATION', 'FIXED'],
      );
    });

    it('allows recording re-test outcomes only in IN_PROGRESS and IN_REVIEW', () => {
      expect(AuditStatusValues.filter((status) => isAuditEditableForRetest(status))).toEqual([
        'IN_PROGRESS',
        'IN_REVIEW',
      ]);
    });
  });

  describe('validateRetestItemOutcome and UpdateRetestItemInputSchema', () => {
    it('requires notes for PARTIALLY_FIXED, NOT_FIXED, and NOT_TESTED', () => {
      for (const outcome of ['PARTIALLY_FIXED', 'NOT_FIXED', 'NOT_TESTED'] as const) {
        expect(
          validateRetestItemOutcome({
            outcome,
            notes: '   ',
            evidenceIds: ['ev_01'],
          }).ok,
        ).toBe(false);
        expect(
          validateRetestItemOutcome({
            outcome,
            notes: 'Verified residual exposure on staging endpoint.',
            evidenceIds: [],
          }).ok,
        ).toBe(true);
      }
    });

    it('requires notes or at least one evidence file for FIXED, and allows empty on PENDING', () => {
      expect(
        validateRetestItemOutcome({
          outcome: 'FIXED',
          notes: null,
          evidenceIds: [],
        }).ok,
      ).toBe(false);
      expect(
        validateRetestItemOutcome({
          outcome: 'FIXED',
          notes: 'Patched in v2.4.1 and verified.',
          evidenceIds: [],
        }).ok,
      ).toBe(true);
      expect(
        validateRetestItemOutcome({
          outcome: 'FIXED',
          notes: '',
          evidenceIds: ['ev_retest_01'],
        }).ok,
      ).toBe(true);
      expect(
        validateRetestItemOutcome({
          outcome: 'PENDING',
          notes: null,
          evidenceIds: [],
        }).ok,
      ).toBe(true);
    });

    it('requires at least one field in UpdateRetestItemInputSchema and rejects NUL bytes', () => {
      expect(UpdateRetestItemInputSchema.safeParse({}).success).toBe(false);
      expect(
        UpdateRetestItemInputSchema.safeParse({
          outcome: 'FIXED',
          notes: 'Verified patch.',
        }).success,
      ).toBe(true);
      expect(
        UpdateRetestItemInputSchema.safeParse({
          notes: 'bad\u0000note',
        }).success,
      ).toBe(false);
    });
  });

  describe('retest_outcomes_missing publish blocker', () => {
    const profilesConfig = loadRealProfilesConfig();
    const pentestProfile = resolveProfile(profilesConfig, 'INTERNAL', [
      'PENETRATION_SOCIAL_ENGINEERING',
    ]);
    const vulnProfile = resolveProfile(profilesConfig, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);

    const readyPentestAudit: AuditForStatusCheck = {
      status: 'IN_REVIEW',
      authorization: VALID_AUTH,
      scope: VALID_SCOPE,
      partyDetails: {
        purpose: 'ROUTINE_CONTROL_CHECK',
        independenceNote: 'Security team does not operate the audited application.',
      },
      objectiveDetails: {
        PENETRATION_SOCIAL_ENGINEERING: {
          testApproach: 'GREY_BOX',
          rulesOfEngagement: VALID_SIGNED_ROE,
        },
      },
    };

    const readyInternalVulnAudit: AuditForStatusCheck = {
      status: 'IN_REVIEW',
      authorization: VALID_AUTH,
      scope: VALID_SCOPE,
      partyDetails: {
        purpose: 'ROUTINE_CONTROL_CHECK',
        independenceNote: 'Assessed by separate platform security team.',
      },
      objectiveDetails: {},
    };

    it('does not emit retest_outcomes_missing when retestItems is empty or all items have outcomes', () => {
      expect(publishBlockers(readyPentestAudit, pentestProfile, {})).toEqual([]);
      expect(
        publishBlockers(readyPentestAudit, pentestProfile, {
          retestItems: [
            { id: 'ri_1', code: 'F-001', outcome: 'FIXED' },
            { id: 'ri_2', code: 'F-002', outcome: 'PARTIALLY_FIXED' },
            { id: 'ri_3', code: 'F-003', outcome: 'NOT_FIXED' },
            { id: 'ri_4', code: 'F-004', outcome: 'NOT_TESTED' },
          ],
        }),
      ).toEqual([]);
    });

    it('blocks publishing across any profile when any item is PENDING and caps named codes to 10', () => {
      const twoPending = [
        { id: 'ri_1', code: 'F-001', outcome: 'PENDING' as const },
        { id: 'ri_2', code: 'F-002', outcome: 'FIXED' as const },
        { id: 'ri_3', code: 'F-003', outcome: 'PENDING' as const },
      ];

      const pentestBlockers = publishBlockers(readyPentestAudit, pentestProfile, {
        retestItems: twoPending,
      });
      expect(pentestBlockers).toHaveLength(1);
      expect(pentestBlockers[0]).toMatchObject({
        code: 'retest_outcomes_missing',
        severity: 'blocker',
        field: 'retestItems',
      });
      expect(pentestBlockers[0]?.message).toContain('F-001, F-003');

      // Data-driven across non-pentest profiles as well
      const vulnBlockers = publishBlockers(readyInternalVulnAudit, vulnProfile, {
        retestItems: twoPending,
      });
      expect(vulnBlockers.map((b) => b.code)).toContain('retest_outcomes_missing');

      const twelvePending = Array.from({ length: 12 }, (_, idx) => ({
        id: `ri_${idx + 1}`,
        code: `F-${String(idx + 1).padStart(3, '0')}`,
        outcome: 'PENDING' as const,
      }));
      const cappedBlockers = publishBlockers(readyPentestAudit, pentestProfile, {
        retestItems: twelvePending,
      });
      expect(cappedBlockers).toHaveLength(1);
      expect(cappedBlockers[0]?.message).toContain(
        'F-001, F-002, F-003, F-004, F-005, F-006, F-007, F-008, F-009, F-010 and 2 more',
      );
      expect(cappedBlockers[0]?.message).not.toContain('F-011');

      const transitionDenied = canTransition(
        'IN_REVIEW',
        'PUBLISHED',
        'LEAD_AUDITOR',
        pentestProfile,
        readyPentestAudit,
        { retestItems: twoPending },
      );
      expect(transitionDenied.allowed).toBe(false);
      expect(transitionDenied.reasonCode).toBe('PRECONDITION_FAILED');
    });
  });

  describe('proposeFollowUps with re-test items (Rule 6)', () => {
    const publishDate = new Date('2026-12-10T00:00:00.000Z');
    const settings = {
      slaDays: DEFAULT_SLA_DAYS, // CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180
      reauditMonths: DEFAULT_REAUDIT_MONTHS,
    };

    it('proposes only PERIODIC when all re-test items are FIXED and there are no new open findings', () => {
      const proposals = proposeFollowUps(
        {
          id: 'aud_retest_1',
          targetIds: ['tgt_1'],
          publishedAt: publishDate,
          retestItems: [
            {
              outcome: 'FIXED',
              sourceSnapshot: { likelihood: 5, impact: 5, riskLevel: 'CRITICAL' },
            },
          ],
        },
        [],
        settings,
        publishDate,
      );
      expect(proposals.map((p) => p.kind)).toEqual(['PERIODIC']);
    });

    it('proposes a next RETEST when a High or Critical re-test item is not FIXED, using snapshot likelihood & impact', () => {
      const proposals = proposeFollowUps(
        {
          id: 'aud_retest_1',
          targetIds: ['tgt_1'],
          publishedAt: publishDate,
          retestItems: [
            {
              outcome: 'PARTIALLY_FIXED',
              // 4 x 4 = 16 -> HIGH -> 30 days SLA + 7 days buffer = 37 days -> 2027-01-16
              sourceSnapshot: { likelihood: 4, impact: 4 },
            },
            {
              outcome: 'NOT_FIXED',
              // 5 x 5 = 25 -> CRITICAL -> 7 days SLA + 7 days buffer = 14 days
              sourceSnapshot: { likelihood: 5, impact: 5 },
            },
          ],
        },
        [],
        settings,
        publishDate,
      );

      expect(proposals.map((p) => p.kind)).toEqual(['RETEST', 'PERIODIC']);
      const retestProposal = proposals.find((p) => p.kind === 'RETEST');
      expect(retestProposal?.dueDate.toISOString()).toBe('2027-01-16T00:00:00.000Z');
      expect(retestProposal?.sourceAuditId).toBe('aud_retest_1');
      expect(retestProposal?.targetIds).toEqual(['tgt_1']);
    });

    it('does not propose RETEST when non-FIXED re-test items are only Medium or Low', () => {
      const proposals = proposeFollowUps(
        {
          id: 'aud_retest_2',
          targetIds: ['tgt_1'],
          publishedAt: publishDate,
          retestItems: [
            {
              outcome: 'NOT_FIXED',
              sourceSnapshot: { likelihood: 3, impact: 3 },
            },
            {
              outcome: 'NOT_TESTED',
              sourceSnapshot: { likelihood: 2, impact: 2 },
            },
          ],
        },
        [],
        settings,
        publishDate,
      );
      expect(proposals.map((p) => p.kind)).toEqual(['PERIODIC']);
    });
  });

  describe('activity formatting, NUL evidenceIds rejection, and proposed RoE HTML schema', () => {
    it('formats finding.retested and retest_item.updated using sentence-case labels instead of raw enum names', () => {
      expect(
        describeAuditActivityEntry({
          action: ActivityAction.RETEST_ITEM_UPDATED,
          entityType: ActivityEntityType.RETEST_ITEM,
          actorName: 'Nadia Lead',
          meta: {
            code: 'F-001',
            outcome: 'PARTIALLY_FIXED',
          },
        }),
      ).toBe('Nadia Lead recorded re-test outcome Partially fixed for F-001');

      expect(
        describeAuditActivityEntry({
          action: ActivityAction.FINDING_RETESTED,
          entityType: ActivityEntityType.FINDING,
          actorName: 'Nadia Lead',
          meta: {
            code: 'F-001',
            oldStatus: 'OPEN',
            newStatus: 'VERIFIED',
            outcome: 'FIXED',
          },
        }),
      ).toBe('Nadia Lead updated finding F-001 from Open to Verified via re-test (Fixed)');

      expect(
        describeAuditActivityEntry({
          action: ActivityAction.FINDING_RETESTED,
          entityType: ActivityEntityType.FINDING,
          actorName: 'Nadia Lead',
          meta: {
            code: 'F-002',
            oldStatus: 'IN_REMEDIATION',
            newStatus: 'OPEN',
            outcome: 'NOT_FIXED',
          },
        }),
      ).toBe(
        'Nadia Lead updated finding F-002 from In remediation to Open via re-test (Not fixed)',
      );
    });

    it('rejects NUL characters in UpdateRetestItemInputSchema evidenceIds as well as notes', () => {
      expect(
        UpdateRetestItemInputSchema.safeParse({
          evidenceIds: ['ev_valid', 'ev_bad\u0000id'],
        }).success,
      ).toBe(false);

      expect(
        UpdateRetestItemInputSchema.safeParse({
          notes: 'bad\u0000note',
        }).success,
      ).toBe(false);
    });

    it('validates proposed scope and rulesOfEngagement for POST /rules-of-engagement/html', () => {
      const ok = ProposedRulesOfEngagementHtmlInputSchema.safeParse({
        scope: {
          inScope: ['https://api.example.test'],
          outOfScope: ['https://status.example.test'],
          windowStart: '2026-12-20',
          windowEnd: '2026-12-30',
        },
        rulesOfEngagement: {
          allowedTechniques: ['Authenticated API testing'],
          emergencyStopContact: 'soc@example.test',
          dataHandling: 'Purge captured data within 7 days.',
        },
      });
      expect(ok.success).toBe(true);

      // Empty inScope or windowEnd < windowStart or empty allowedTechniques -> invalid
      expect(
        ProposedRulesOfEngagementHtmlInputSchema.safeParse({
          scope: { inScope: [] },
          rulesOfEngagement: {
            allowedTechniques: ['Authenticated API testing'],
            emergencyStopContact: 'soc@example.test',
            dataHandling: 'Purge captured data within 7 days.',
          },
        }).success,
      ).toBe(false);

      expect(
        ProposedRulesOfEngagementHtmlInputSchema.safeParse({
          scope: {
            inScope: ['https://api.example.test'],
            windowStart: '2026-12-30',
            windowEnd: '2026-12-20',
          },
          rulesOfEngagement: {
            allowedTechniques: ['Authenticated API testing'],
            emergencyStopContact: 'soc@example.test',
            dataHandling: 'Purge captured data within 7 days.',
          },
        }).success,
      ).toBe(false);

      expect(
        ProposedRulesOfEngagementHtmlInputSchema.safeParse({
          scope: { inScope: ['https://api.example.test'] },
          rulesOfEngagement: {
            allowedTechniques: [],
            emergencyStopContact: 'soc@example.test',
            dataHandling: 'Purge captured data within 7 days.',
          },
        }).success,
      ).toBe(false);
    });
  });
});
