import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  ActionStatus,
  AuditListQuerySchema,
  AuditObjective,
  AuditParty,
  AuditProfilesConfigSchema,
  AuditStatus,
  buildDashboardSummary,
  CapDecision,
  DashboardQuerySchema,
  DeadlineStatus,
  EventTrigger,
  FindingStatus,
  isActionOverdue,
  isOpenAuditStatus,
  isUnpublishedAuditStatus,
  RiskLevel,
  ScheduledAuditKind,
  TargetType,
  type AuditProfilesConfig,
  type DashboardSourceInput,
} from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const auditProfilesPath = path.join(repoRoot, 'content', 'audit-profiles.yaml');

function loadRealProfilesConfig(): AuditProfilesConfig {
  return AuditProfilesConfigSchema.parse(parse(readFileSync(auditProfilesPath, 'utf8')));
}

function createSeededDashboardFixture(profilesConfig: AuditProfilesConfig): DashboardSourceInput {
  return {
    profilesConfig,
    audits: [
      {
        id: 'aud-1-int-vuln',
        title: 'Customer Portal Security Audit',
        status: AuditStatus.IN_PROGRESS,
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        partyDetails: { independenceNote: 'Internal AppSec team' },
        objectiveDetails: {},
        auditee: { id: 'auditee-self', name: 'Acme Corp', isSelf: true },
        lead: { id: 'user-lead', name: 'Lead Alice' },
        targets: [
          {
            id: 'tgt-portal',
            name: 'Customer Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
          },
        ],
        itemCount: 80,
        createdAt: '2026-11-10T10:00:00.000Z',
      },
      {
        id: 'aud-2-int-event-overdue',
        title: 'Incident Review: Credential Stuffing',
        status: AuditStatus.IN_REVIEW,
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.EVENT_DRIVEN],
        partyDetails: { independenceNote: 'IR Lead' },
        objectiveDetails: {
          EVENT_DRIVEN: {
            trigger: EventTrigger.SECURITY_INCIDENT,
            triggerDate: '2026-11-25',
            deadline: '2026-12-10',
          },
        },
        auditee: { id: 'auditee-self', name: 'Acme Corp', isSelf: true },
        lead: { id: 'user-lead', name: 'Lead Alice' },
        targets: [
          {
            id: 'tgt-api',
            name: 'Auth Gateway API',
            type: TargetType.WEB_API,
            environment: 'production',
          },
        ],
        itemCount: 14,
        createdAt: '2026-11-26T09:00:00.000Z',
      },
      {
        id: 'aud-3-int-event-published',
        title: 'Post-Release Review Q3',
        status: AuditStatus.PUBLISHED,
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.EVENT_DRIVEN],
        partyDetails: { independenceNote: 'Release team' },
        objectiveDetails: {
          EVENT_DRIVEN: {
            trigger: EventTrigger.MAJOR_CHANGE_OR_RELEASE,
            triggerDate: '2026-09-01',
            deadline: '2026-09-15',
          },
        },
        auditee: { id: 'auditee-self', name: 'Acme Corp', isSelf: true },
        lead: { id: 'user-lead', name: 'Lead Alice' },
        targets: [
          {
            id: 'tgt-portal',
            name: 'Customer Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
          },
        ],
        itemCount: 10,
        createdAt: '2026-09-02T09:00:00.000Z',
      },
      {
        id: 'aud-4-sp-vendor',
        title: 'Nimbus Cloud Vendor Security Assessment',
        status: AuditStatus.PUBLISHED,
        party: AuditParty.SECOND_PARTY,
        objectives: [AuditObjective.COMPLIANCE, AuditObjective.RISK_ASSESSMENT],
        partyDetails: { contractReference: 'MSA-2026-09', correctiveActionDeadlineDays: 30 },
        objectiveDetails: {
          COMPLIANCE: { frameworks: ['ISO27001-2022'] },
          RISK_ASSESSMENT: { methodology: 'ISO_27005', riskAppetite: 9 },
        },
        auditee: { id: 'auditee-nimbus', name: 'Nimbus Cloud SAS', isSelf: false },
        lead: { id: 'user-lead', name: 'Lead Alice' },
        targets: [
          {
            id: 'tgt-nimbus',
            name: 'Nimbus Billing API',
            type: TargetType.WEB_API,
            environment: 'production',
          },
        ],
        itemCount: 45,
        createdAt: '2026-10-15T12:00:00.000Z',
      },
      {
        id: 'aud-5-ext-pentest-draft',
        title: 'Annual External Penetration Test',
        status: AuditStatus.DRAFT,
        party: AuditParty.EXTERNAL,
        objectives: [
          AuditObjective.PENETRATION_SOCIAL_ENGINEERING,
          AuditObjective.VULNERABILITY_CONFIGURATION,
        ],
        partyDetails: {},
        objectiveDetails: {},
        auditee: { id: 'auditee-client', name: 'Helios Bank', isSelf: false },
        lead: { id: 'user-lead', name: 'Lead Alice' },
        targets: [
          {
            id: 'tgt-helios',
            name: 'Helios Mobile Banking',
            type: TargetType.MOBILE_IOS,
            environment: 'production',
          },
        ],
        itemCount: 95,
        createdAt: '2026-12-01T14:00:00.000Z',
      },
      {
        id: 'aud-6-ext-closed',
        title: 'Helios ISO 27001 Certification Audit',
        status: AuditStatus.CLOSED,
        party: AuditParty.EXTERNAL,
        objectives: [AuditObjective.COMPLIANCE],
        partyDetails: {},
        objectiveDetails: {},
        auditee: { id: 'auditee-client', name: 'Helios Bank', isSelf: false },
        lead: { id: 'user-lead', name: 'Lead Alice' },
        targets: [
          {
            id: 'tgt-helios-org',
            name: 'Helios HQ',
            type: TargetType.ORGANIZATION,
            environment: 'production',
          },
        ],
        itemCount: 30,
        createdAt: '2026-06-01T08:00:00.000Z',
      },
    ],
    findings: [
      {
        id: 'f-1',
        auditId: 'aud-1-int-vuln',
        code: 'F-001',
        title: 'SQL Injection on search endpoint',
        riskLevel: RiskLevel.CRITICAL,
        riskScore: 25,
        status: FindingStatus.OPEN,
      },
      {
        id: 'f-2',
        auditId: 'aud-1-int-vuln',
        code: 'F-002',
        title: 'Missing rate limit on OTP endpoint',
        riskLevel: RiskLevel.HIGH,
        riskScore: 16,
        status: FindingStatus.IN_REMEDIATION,
      },
      {
        id: 'f-3-verified',
        auditId: 'aud-1-int-vuln',
        code: 'F-003',
        title: 'Verbose stack trace (already fixed)',
        riskLevel: RiskLevel.MEDIUM,
        riskScore: 6,
        status: FindingStatus.VERIFIED,
      },
      {
        id: 'f-4-fp',
        auditId: 'aud-1-int-vuln',
        code: 'F-004',
        title: 'False positive scanner alert',
        riskLevel: RiskLevel.HIGH,
        riskScore: 12,
        status: FindingStatus.FALSE_POSITIVE,
      },
      {
        id: 'f-5-sp',
        auditId: 'aud-4-sp-vendor',
        code: 'F-001',
        title: 'Unencrypted backup bucket',
        riskLevel: RiskLevel.HIGH,
        riskScore: 15,
        status: FindingStatus.OPEN,
      },
      {
        id: 'f-6-sp',
        auditId: 'aud-4-sp-vendor',
        code: 'F-002',
        title: 'Stale IAM service accounts',
        riskLevel: RiskLevel.MEDIUM,
        riskScore: 9,
        status: FindingStatus.OPEN,
      },
      {
        id: 'f-7-event',
        auditId: 'aud-2-int-event-overdue',
        code: 'F-001',
        title: 'Missing credential stuffing lockout alert',
        riskLevel: RiskLevel.LOW,
        riskScore: 4,
        status: FindingStatus.OPEN,
      },
    ],
    actions: [
      {
        id: 'act-1-overdue',
        auditId: 'aud-1-int-vuln',
        title: 'Parameterize search SQL queries',
        ownerName: 'Lead Alice',
        dueDate: '2026-12-05T00:00:00.000Z',
        status: ActionStatus.TODO,
      },
      {
        id: 'act-2-due-today',
        auditId: 'aud-1-int-vuln',
        title: 'Deploy OTP rate limit rules',
        ownerName: 'Lead Alice',
        dueDate: '2026-12-15T00:00:00.000Z',
        status: ActionStatus.IN_PROGRESS,
      },
      {
        id: 'act-3-done-past',
        auditId: 'aud-3-int-event-published',
        title: 'Rotate release signing key',
        ownerName: 'Lead Alice',
        dueDate: '2026-10-01T00:00:00.000Z',
        status: ActionStatus.DONE,
      },
      {
        id: 'act-4-overdue-sp',
        auditId: 'aud-4-sp-vendor',
        title: 'Enable KMS encryption on backup bucket',
        ownerName: 'Nimbus Ops',
        dueDate: '2026-12-01T00:00:00.000Z',
        status: ActionStatus.BLOCKED,
      },
    ],
    followUps: [
      {
        id: 'fu-1-retest',
        kind: ScheduledAuditKind.RETEST,
        dueDate: '2026-12-28T00:00:00.000Z',
        target: {
          id: 'tgt-nimbus',
          auditeeId: 'auditee-nimbus',
          name: 'Nimbus Billing API',
          type: TargetType.WEB_API,
          environment: 'production',
        },
        targets: [
          {
            id: 'tgt-nimbus',
            name: 'Nimbus Billing API',
            type: TargetType.WEB_API,
            environment: 'production',
          },
        ],
        sourceAudit: {
          id: 'aud-4-sp-vendor',
          title: 'Nimbus Cloud Vendor Security Assessment',
          status: AuditStatus.PUBLISHED,
          party: AuditParty.SECOND_PARTY,
          objectives: [AuditObjective.COMPLIANCE, AuditObjective.RISK_ASSESSMENT],
        },
        createdAuditId: null,
        isPending: true,
      },
      {
        id: 'fu-2-periodic',
        kind: ScheduledAuditKind.PERIODIC,
        dueDate: '2027-09-02T00:00:00.000Z',
        target: {
          id: 'tgt-portal',
          auditeeId: 'auditee-self',
          name: 'Customer Portal',
          type: TargetType.WEBSITE,
          environment: 'production',
        },
        targets: [
          {
            id: 'tgt-portal',
            name: 'Customer Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
          },
        ],
        sourceAudit: {
          id: 'aud-3-int-event-published',
          title: 'Post-Release Review Q3',
          status: AuditStatus.PUBLISHED,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.EVENT_DRIVEN],
        },
        createdAuditId: null,
        isPending: true,
      },
      {
        id: 'fu-3-already-started',
        kind: ScheduledAuditKind.RETEST,
        dueDate: '2026-10-01T00:00:00.000Z',
        target: {
          id: 'tgt-portal',
          auditeeId: 'auditee-self',
          name: 'Customer Portal',
          type: TargetType.WEBSITE,
          environment: 'production',
        },
        targets: [
          {
            id: 'tgt-portal',
            name: 'Customer Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
          },
        ],
        sourceAudit: {
          id: 'aud-3-int-event-published',
          title: 'Post-Release Review Q3',
          status: AuditStatus.PUBLISHED,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.EVENT_DRIVEN],
        },
        createdAuditId: 'aud-started',
        isPending: false,
      },
    ],
    correctiveActionPlans: [
      {
        id: 'cap-1-pending',
        findingId: 'f-5-sp',
        auditId: 'aud-4-sp-vendor',
        findingCode: 'F-001',
        findingTitle: 'Unencrypted backup bucket',
        findingRiskLevel: RiskLevel.HIGH,
        plannedAction: 'Migrate backups to SSE-KMS encrypted S3 bucket',
        ownerName: 'Clara Vendor',
        targetDate: '2027-01-10T00:00:00.000Z',
        decision: CapDecision.PENDING,
        createdAt: '2026-12-10T11:00:00.000Z',
      },
      {
        id: 'cap-2-pending',
        findingId: 'f-6-sp',
        auditId: 'aud-4-sp-vendor',
        findingCode: 'F-002',
        findingTitle: 'Stale IAM service accounts',
        findingRiskLevel: RiskLevel.MEDIUM,
        plannedAction: 'Automate 90-day IAM service account key rotation',
        ownerName: 'Clara Vendor',
        targetDate: '2027-01-05T00:00:00.000Z',
        decision: CapDecision.PENDING,
        createdAt: '2026-12-11T11:00:00.000Z',
      },
      {
        id: 'cap-3-accepted',
        findingId: 'f-5-sp',
        auditId: 'aud-4-sp-vendor',
        findingCode: 'F-001',
        findingTitle: 'Unencrypted backup bucket',
        findingRiskLevel: RiskLevel.HIGH,
        plannedAction: 'Restrict bucket ACL immediately',
        ownerName: 'Clara Vendor',
        targetDate: '2026-12-20T00:00:00.000Z',
        decision: CapDecision.ACCEPTED,
        createdAt: '2026-12-09T11:00:00.000Z',
      },
      {
        id: 'cap-4-rejected',
        findingId: 'f-6-sp',
        auditId: 'aud-4-sp-vendor',
        findingCode: 'F-002',
        findingTitle: 'Stale IAM service accounts',
        findingRiskLevel: RiskLevel.MEDIUM,
        plannedAction: 'Defer review until next year',
        ownerName: 'Clara Vendor',
        targetDate: '2027-06-01T00:00:00.000Z',
        decision: CapDecision.REJECTED,
        createdAt: '2026-12-08T11:00:00.000Z',
      },
    ],
  };
}

describe('Dashboard pure aggregation & filtering (Task 6.5 / FR-70, FR-103)', () => {
  const profilesConfig = loadRealProfilesConfig();
  const referenceNow = new Date('2026-12-15T12:00:00.000Z');

  it('classifies open vs closed/archived audit statuses and overdue actions accurately', () => {
    expect(isOpenAuditStatus(AuditStatus.DRAFT)).toBe(true);
    expect(isOpenAuditStatus(AuditStatus.IN_PROGRESS)).toBe(true);
    expect(isOpenAuditStatus(AuditStatus.IN_REVIEW)).toBe(true);
    expect(isOpenAuditStatus(AuditStatus.PUBLISHED)).toBe(true);
    expect(isOpenAuditStatus(AuditStatus.CLOSED)).toBe(false);
    expect(isOpenAuditStatus(AuditStatus.ARCHIVED)).toBe(false);

    expect(isUnpublishedAuditStatus(AuditStatus.DRAFT)).toBe(true);
    expect(isUnpublishedAuditStatus(AuditStatus.IN_PROGRESS)).toBe(true);
    expect(isUnpublishedAuditStatus(AuditStatus.IN_REVIEW)).toBe(true);
    expect(isUnpublishedAuditStatus(AuditStatus.PUBLISHED)).toBe(false);

    // Same-day dueDate is not overdue; yesterday is overdue unless DONE
    expect(
      isActionOverdue({ status: ActionStatus.TODO, dueDate: '2026-12-15' }, referenceNow),
    ).toBe(false);
    expect(
      isActionOverdue({ status: ActionStatus.TODO, dueDate: '2026-12-14' }, referenceNow),
    ).toBe(true);
    expect(
      isActionOverdue({ status: ActionStatus.DONE, dueDate: '2026-12-01' }, referenceNow),
    ).toBe(false);
  });

  it('computes exact unfiltered counts matching the seeded fixture (PLAN 6.5 Verify)', () => {
    const fixture = createSeededDashboardFixture(profilesConfig);
    const summary = buildDashboardSummary(fixture, { now: referenceNow });

    expect(summary.counts.totalAudits).toBe(6);
    expect(summary.counts.openAudits).toBe(5);
    expect(summary.counts.auditsByStatus).toEqual({
      DRAFT: 1,
      IN_PROGRESS: 1,
      IN_REVIEW: 1,
      PUBLISHED: 2,
      CLOSED: 1,
      ARCHIVED: 0,
    });

    expect(summary.counts.byParty).toEqual({
      INTERNAL: { total: 3, open: 3 },
      SECOND_PARTY: { total: 1, open: 1 },
      EXTERNAL: { total: 2, open: 1 },
    });

    expect(summary.counts.byObjective).toEqual({
      COMPLIANCE: { total: 2, open: 1 },
      VULNERABILITY_CONFIGURATION: { total: 2, open: 2 },
      PENETRATION_SOCIAL_ENGINEERING: { total: 1, open: 1 },
      RISK_ASSESSMENT: { total: 1, open: 1 },
      EVENT_DRIVEN: { total: 2, open: 2 },
    });

    // Open findings exclude VERIFIED and FALSE_POSITIVE
    expect(summary.counts.totalOpenFindings).toBe(5);
    expect(summary.counts.openFindingsByRiskLevel).toEqual({
      CRITICAL: 1,
      HIGH: 2,
      MEDIUM: 1,
      LOW: 1,
    });

    // Overdue actions exclude DONE and actions due today (2026-12-15)
    expect(summary.counts.overdueActions).toBe(2);
    expect(summary.overdueActions.map((a) => a.id)).toEqual(['act-4-overdue-sp', 'act-1-overdue']);

    // Upcoming follow-ups include only pending ScheduledAudits
    expect(summary.counts.upcomingFollowUps).toBe(2);
    expect(summary.upcomingFollowUps.map((f) => f.id)).toEqual(['fu-1-retest', 'fu-2-periodic']);

    // Overdue event-driven deadlines include only uncompleted (DRAFT/IN_PROGRESS/IN_REVIEW) audits past deadline
    expect(summary.counts.overdueEventDeadlines).toBe(1);
    expect(summary.overdueEventDeadlines).toEqual([
      {
        auditId: 'aud-2-int-event-overdue',
        title: 'Incident Review: Credential Stuffing',
        status: AuditStatus.IN_REVIEW,
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.EVENT_DRIVEN],
        auditeeName: 'Acme Corp',
        trigger: EventTrigger.SECURITY_INCIDENT,
        deadline: '2026-12-10',
        deadlineStatus: DeadlineStatus.OVERDUE,
      },
    ]);

    // Open CAPs awaiting decision include only CapDecision.PENDING (excluding ACCEPTED and REJECTED)
    expect(summary.counts.openCapsAwaitingDecision).toBe(2);
    expect(summary.openCapsAwaitingDecision.map((cap) => cap.id)).toEqual([
      'cap-2-pending',
      'cap-1-pending',
    ]);
  });

  it('filters counts and lists by party, objective, status, and search query while preserving unfiltered facets', () => {
    const fixture = createSeededDashboardFixture(profilesConfig);

    const secondPartyOnly = buildDashboardSummary(fixture, {
      now: referenceNow,
      filter: { party: AuditParty.SECOND_PARTY },
    });
    expect(secondPartyOnly.counts.totalAudits).toBe(1);
    expect(secondPartyOnly.counts.openAudits).toBe(1);
    expect(secondPartyOnly.counts.totalOpenFindings).toBe(2);
    expect(secondPartyOnly.counts.openFindingsByRiskLevel).toEqual({
      CRITICAL: 0,
      HIGH: 1,
      MEDIUM: 1,
      LOW: 0,
    });
    expect(secondPartyOnly.counts.overdueActions).toBe(1);
    expect(secondPartyOnly.counts.upcomingFollowUps).toBe(1);
    expect(secondPartyOnly.counts.overdueEventDeadlines).toBe(0);
    expect(secondPartyOnly.counts.openCapsAwaitingDecision).toBe(2);
    // Facets remain unfiltered so party/objective filter chips still display org-wide counts
    expect(secondPartyOnly.facets.totalAudits).toBe(6);
    expect(secondPartyOnly.facets.byParty.INTERNAL).toEqual({ total: 3, open: 3 });

    const eventDrivenSearch = buildDashboardSummary(fixture, {
      now: referenceNow,
      filter: {
        objective: AuditObjective.EVENT_DRIVEN,
        q: 'auth gateway',
      },
    });
    expect(eventDrivenSearch.counts.totalAudits).toBe(1);
    expect(eventDrivenSearch.audits[0]?.id).toBe('aud-2-int-event-overdue');
    expect(eventDrivenSearch.counts.overdueEventDeadlines).toBe(1);
    expect(eventDrivenSearch.counts.openCapsAwaitingDecision).toBe(0);
  });

  it('validates DashboardQuerySchema and AuditListQuerySchema strictly', () => {
    expect(
      DashboardQuerySchema.parse({
        party: 'INTERNAL',
        objective: 'EVENT_DRIVEN',
        status: 'IN_REVIEW',
        q: '  credential  ',
      }),
    ).toEqual({
      party: 'INTERNAL',
      objective: 'EVENT_DRIVEN',
      status: 'IN_REVIEW',
      q: 'credential',
    });

    expect(DashboardQuerySchema.parse({ q: '   ' })).toEqual({ q: undefined });
    expect(DashboardQuerySchema.safeParse({ party: 'UNKNOWN' }).success).toBe(false);
    expect(DashboardQuerySchema.safeParse({ extraField: '1' }).success).toBe(false);
    expect(AuditListQuerySchema.parse({ q: 'portal', party: 'EXTERNAL' })).toEqual({
      q: 'portal',
      party: 'EXTERNAL',
    });
  });
});
