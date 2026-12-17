import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  ActivityEntityType,
  buildActionFromAcceptedCap,
  computeCapDeadlineInfo,
  CreateCorrectiveActionPlanInputSchema,
  DecideCorrectiveActionPlanInputSchema,
  DEFAULT_CORRECTIVE_ACTION_DEADLINE_DAYS,
  describeAuditActivityEntry,
  doesProfileIncludeAuditeeResponses,
  evaluateCapSubmissionEligibility,
  ExternalOwnerSchema,
  extractCorrectiveActionDeadlineDays,
  formatCapExternalOwnerName,
  isAuditAcceptingCaps,
  isFindingSharedWithAuditee,
  summarizeCorrectiveActionPlans,
} from '../src/index.js';

describe('corrective-action-plans (@auditdeck/core, Task 5.7 / FR-94)', () => {
  it('checks profile module inclusion via resolved modules without hardcoded party checks', () => {
    expect(doesProfileIncludeAuditeeResponses({ modules: ['auditee_responses'] })).toBe(true);
    expect(
      doesProfileIncludeAuditeeResponses({
        modules: ['control_mapping', 'evidence_requests'],
      }),
    ).toBe(false);
  });

  it('treats internalOnly findings as never shared with the auditee even if sharedWithAuditee is true', () => {
    expect(isFindingSharedWithAuditee({ sharedWithAuditee: true, internalOnly: false })).toBe(true);
    expect(isFindingSharedWithAuditee({ sharedWithAuditee: false, internalOnly: false })).toBe(
      false,
    );
    expect(isFindingSharedWithAuditee({ sharedWithAuditee: true, internalOnly: true })).toBe(false);
  });

  it('allows CAP mutations on active and published audits, blocking CLOSED and ARCHIVED', () => {
    expect(isAuditAcceptingCaps('DRAFT')).toBe(true);
    expect(isAuditAcceptingCaps('IN_PROGRESS')).toBe(true);
    expect(isAuditAcceptingCaps('IN_REVIEW')).toBe(true);
    expect(isAuditAcceptingCaps('PUBLISHED')).toBe(true);
    expect(isAuditAcceptingCaps('CLOSED')).toBe(false);
    expect(isAuditAcceptingCaps('ARCHIVED')).toBe(false);
  });

  it('extracts correctiveActionDeadlineDays from partyDetails and computes publish + deadlineDays', () => {
    expect(extractCorrectiveActionDeadlineDays(null)).toBe(DEFAULT_CORRECTIVE_ACTION_DEADLINE_DAYS);
    expect(extractCorrectiveActionDeadlineDays({ correctiveActionDeadlineDays: 14 })).toBe(14);
    expect(extractCorrectiveActionDeadlineDays({ correctiveActionDeadlineDays: '21' })).toBe(21);
    expect(extractCorrectiveActionDeadlineDays({ correctiveActionDeadlineDays: 0 })).toBe(30);

    const prePublish = computeCapDeadlineInfo({
      publishedAt: null,
      partyDetails: { correctiveActionDeadlineDays: 15 },
    });
    expect(prePublish).toEqual({
      deadlineDays: 15,
      dueDate: null,
      status: null,
      daysRemaining: null,
    });

    const postPublishOnTrack = computeCapDeadlineInfo({
      publishedAt: '2026-06-01T10:00:00.000Z',
      partyDetails: { correctiveActionDeadlineDays: 14 },
      now: new Date('2026-06-05T12:00:00.000Z'),
    });
    expect(postPublishOnTrack.dueDate).toBe('2026-06-15');
    expect(postPublishOnTrack.status).toBe('ON_TRACK');

    const postPublishOverdue = computeCapDeadlineInfo({
      publishedAt: '2026-06-01T10:00:00.000Z',
      partyDetails: { correctiveActionDeadlineDays: 14 },
      now: new Date('2026-06-20T00:00:00.000Z'),
    });
    expect(postPublishOverdue.dueDate).toBe('2026-06-15');
    expect(postPublishOverdue.status).toBe('OVERDUE');
  });

  it('evaluates CAP submission eligibility and allows resubmission after REJECTED', () => {
    const enabledProfile = { modules: ['auditee_responses'] as const };
    const sharedFinding = { sharedWithAuditee: true, internalOnly: false };

    expect(
      evaluateCapSubmissionEligibility({
        profile: { modules: [] },
        auditStatus: 'IN_PROGRESS',
        finding: sharedFinding,
        existingDecisions: [],
      }),
    ).toMatchObject({ allowed: false, reasonCode: 'MODULE_DISABLED' });

    expect(
      evaluateCapSubmissionEligibility({
        profile: enabledProfile,
        auditStatus: 'IN_PROGRESS',
        finding: { sharedWithAuditee: false, internalOnly: false },
        existingDecisions: [],
      }),
    ).toMatchObject({ allowed: false, reasonCode: 'FINDING_NOT_SHARED' });

    expect(
      evaluateCapSubmissionEligibility({
        profile: enabledProfile,
        auditStatus: 'CLOSED',
        finding: sharedFinding,
        existingDecisions: [],
      }),
    ).toMatchObject({ allowed: false, reasonCode: 'AUDIT_CLOSED' });

    expect(
      evaluateCapSubmissionEligibility({
        profile: enabledProfile,
        auditStatus: 'IN_PROGRESS',
        finding: sharedFinding,
        existingDecisions: ['PENDING'],
      }),
    ).toMatchObject({ allowed: false, reasonCode: 'ALREADY_PENDING' });

    expect(
      evaluateCapSubmissionEligibility({
        profile: enabledProfile,
        auditStatus: 'IN_PROGRESS',
        finding: sharedFinding,
        existingDecisions: ['REJECTED', 'ACCEPTED'],
      }),
    ).toMatchObject({ allowed: false, reasonCode: 'ALREADY_ACCEPTED' });

    // Resubmission after REJECTED is permitted
    expect(
      evaluateCapSubmissionEligibility({
        profile: enabledProfile,
        auditStatus: 'IN_PROGRESS',
        finding: sharedFinding,
        existingDecisions: ['REJECTED'],
      }),
    ).toEqual({ allowed: true });
  });

  it('builds a valid Next Steps external action owned by the auditee with the CAP target date', () => {
    const draft = buildActionFromAcceptedCap({
      findingId: 'finding_123',
      findingCode: 'F-002',
      findingTitle: 'Supplier webhook lacks HMAC verification',
      plannedAction:
        'Enforce HMAC-SHA256 signature verification on all inbound webhooks.\nRotate shared secrets in production.',
      ownerName: 'Nadia Khelifi',
      auditeeName: 'Acme Payments Ltd',
      targetDate: '2026-08-15',
      comment: 'Change request CR-4821 scheduled for August sprint.',
    });

    expect(draft.title).toBe(
      '[F-002] Enforce HMAC-SHA256 signature verification on all inbound webhooks.',
    );
    expect(draft.description).toContain('Rotate shared secrets in production.');
    expect(draft.description).toContain(
      'Auditee comment: Change request CR-4821 scheduled for August sprint.',
    );
    expect(draft.ownerExternal).toEqual({
      name: 'Nadia Khelifi (Acme Payments Ltd)',
    });
    expect(ExternalOwnerSchema.safeParse(draft.ownerExternal).success).toBe(true);
    expect(draft.dueDate.toISOString().slice(0, 10)).toBe('2026-08-15');
    expect(draft.linkedFindingIds).toEqual(['finding_123']);

    // Does not duplicate auditee name if already included
    expect(
      formatCapExternalOwnerName('Nadia Khelifi - Acme Payments Ltd', 'Acme Payments Ltd'),
    ).toBe('Nadia Khelifi - Acme Payments Ltd');
  });

  it('validates CAP creation and decision Zod schemas and summarizes CAP counts', () => {
    const parsedCreate = CreateCorrectiveActionPlanInputSchema.parse({
      plannedAction: '  Deploy mTLS on supplier gateway  ',
      ownerName: '  Karim Mansouri  ',
      targetDate: '2026-09-01',
      comment: '  Tracked in JIRA SUP-99  ',
    });
    expect(parsedCreate).toEqual({
      plannedAction: 'Deploy mTLS on supplier gateway',
      ownerName: 'Karim Mansouri',
      targetDate: '2026-09-01',
      comment: 'Tracked in JIRA SUP-99',
    });

    expect(
      DecideCorrectiveActionPlanInputSchema.safeParse({
        decision: 'PENDING',
      }).success,
    ).toBe(false);

    expect(
      DecideCorrectiveActionPlanInputSchema.parse({
        decision: 'ACCEPTED',
        decisionComment: '  Approved — aligns with contractual 30-day SLA.  ',
      }),
    ).toEqual({
      decision: 'ACCEPTED',
      decisionComment: 'Approved — aligns with contractual 30-day SLA.',
    });

    const summary = summarizeCorrectiveActionPlans({
      findings: [
        { id: 'f1', sharedWithAuditee: true, internalOnly: false },
        { id: 'f2', sharedWithAuditee: true, internalOnly: false },
        { id: 'f3', sharedWithAuditee: true, internalOnly: false },
        { id: 'f4', sharedWithAuditee: true, internalOnly: true },
      ],
      caps: [
        { findingId: 'f1', decision: 'PENDING' },
        { findingId: 'f2', decision: 'REJECTED' },
      ],
    });
    expect(summary).toEqual({
      sharedFindingsCount: 3,
      awaitingSubmissionCount: 2, // f2 (only REJECTED) + f3 (no CAP)
      totalCaps: 2,
      byDecision: {
        PENDING: 1,
        ACCEPTED: 0,
        REJECTED: 1,
      },
    });
  });

  it('formats CAP activity log entries cleanly', () => {
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.CAP_SUBMITTED,
        entityType: ActivityEntityType.CORRECTIVE_ACTION_PLAN,
        actorName: 'Nadia Khelifi',
        meta: { findingCode: 'F-001' },
      }),
    ).toBe('Nadia Khelifi submitted a corrective action plan for F-001');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.CAP_DECIDED,
        entityType: ActivityEntityType.CORRECTIVE_ACTION_PLAN,
        actorName: 'Lead Auditor',
        meta: { findingCode: 'F-001', decision: 'ACCEPTED' },
      }),
    ).toBe('Lead Auditor accepted corrective action plan for F-001');
  });
});
