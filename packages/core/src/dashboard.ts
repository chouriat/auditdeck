import { extractProfileEventTrigger } from './audit-wizard.js';
import {
  ActionStatus,
  AuditObjectiveValues,
  AuditPartyValues,
  AuditStatus,
  AuditStatusValues,
  CapDecision,
  DeadlineStatus,
  RiskLevelValues,
  type ActionStatus as ActionStatusType,
  type AuditObjective,
  type AuditParty,
  type AuditStatus as AuditStatusType,
  type CapDecision as CapDecisionType,
  type EventTrigger,
  type FindingStatus,
  type RiskLevel,
  type ScheduledAuditKind,
  type TargetType,
} from './enums.js';
import { deadlineStatus } from './modules.js';
import { resolveProfile } from './profile.js';
import { isOpenFindingStatus } from './risk.js';
import { type AuditProfilesConfig, type DashboardQuery } from './schemas.js';
import { extractProfileDeadlineInfo, type ProfileDeadlineInfo } from './workspace.js';

/**
 * Audit statuses considered "open" on the org dashboard (`FR-103`: open audits per type):
 * active engagements and published audits still under remediation (`DRAFT`, `IN_PROGRESS`,
 * `IN_REVIEW`, `PUBLISHED`), excluding `CLOSED` and `ARCHIVED`.
 */
export const OPEN_AUDIT_STATUSES = [
  AuditStatus.DRAFT,
  AuditStatus.IN_PROGRESS,
  AuditStatus.IN_REVIEW,
  AuditStatus.PUBLISHED,
] as const;

export function isOpenAuditStatus(status: AuditStatusType): boolean {
  return status !== AuditStatus.CLOSED && status !== AuditStatus.ARCHIVED;
}

/**
 * Audit statuses whose completion/publish deadline is still active (`DRAFT`, `IN_PROGRESS`,
 * `IN_REVIEW`). Once an audit reaches `PUBLISHED`, `CLOSED`, or `ARCHIVED`, its audit completion
 * deadline (`content/audit-profiles.yaml` `deadline`) has been finished (`FR-101`, `FR-103`).
 */
export const UNPUBLISHED_AUDIT_STATUSES = [
  AuditStatus.DRAFT,
  AuditStatus.IN_PROGRESS,
  AuditStatus.IN_REVIEW,
] as const;

export function isUnpublishedAuditStatus(status: AuditStatusType): boolean {
  return (
    status === AuditStatus.DRAFT ||
    status === AuditStatus.IN_PROGRESS ||
    status === AuditStatus.IN_REVIEW
  );
}

export interface DashboardAuditTargetSource {
  readonly id: string;
  readonly name: string;
  readonly type: TargetType;
  readonly environment: string;
}

export interface DashboardAuditSource {
  readonly id: string;
  readonly title: string;
  readonly status: AuditStatusType;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly partyDetails?: unknown;
  readonly objectiveDetails?: unknown;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly lead: {
    readonly id: string;
    readonly name: string;
  };
  readonly targets: readonly DashboardAuditTargetSource[];
  readonly itemCount: number;
  readonly createdAt: Date | string;
}

export interface DashboardFindingSource {
  readonly id: string;
  readonly auditId: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
  readonly riskScore: number;
  readonly status: FindingStatus;
}

export interface DashboardActionSource {
  readonly id: string;
  readonly auditId: string;
  readonly title: string;
  readonly ownerName: string | null;
  readonly dueDate: Date | string;
  readonly status: ActionStatusType;
}

export interface DashboardFollowUpSource {
  readonly id: string;
  readonly kind: ScheduledAuditKind;
  readonly dueDate: Date | string;
  readonly target: {
    readonly id: string;
    readonly auditeeId: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  };
  readonly targets: readonly DashboardAuditTargetSource[];
  readonly sourceAudit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatusType;
    readonly party: AuditParty;
    readonly objectives: readonly AuditObjective[];
  } | null;
  readonly createdAuditId: string | null;
  readonly isPending: boolean;
}

export interface DashboardCapSource {
  readonly id: string;
  readonly findingId: string;
  readonly auditId: string;
  readonly findingCode: string;
  readonly findingTitle: string;
  readonly findingRiskLevel: RiskLevel;
  readonly plannedAction: string;
  readonly ownerName: string;
  readonly targetDate: Date | string;
  readonly decision: CapDecisionType;
  readonly createdAt: Date | string;
}

export interface DashboardSourceInput {
  readonly profilesConfig: AuditProfilesConfig;
  readonly audits: readonly DashboardAuditSource[];
  readonly findings: readonly DashboardFindingSource[];
  readonly actions: readonly DashboardActionSource[];
  readonly followUps: readonly DashboardFollowUpSource[];
  readonly correctiveActionPlans: readonly DashboardCapSource[];
}

export interface DashboardTypeCount {
  readonly total: number;
  readonly open: number;
}

export interface DashboardAuditSummaryItem {
  readonly id: string;
  readonly title: string;
  readonly status: AuditStatusType;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly lead: {
    readonly id: string;
    readonly name: string;
  };
  readonly targets: readonly DashboardAuditTargetSource[];
  readonly itemCount: number;
  readonly openFindingCount: number;
  readonly overdueActionCount: number;
  readonly deadline: ProfileDeadlineInfo | null;
  readonly trigger: EventTrigger | null;
  readonly createdAt: string;
}

export interface DashboardOverdueActionItem {
  readonly id: string;
  readonly auditId: string;
  readonly auditTitle: string;
  readonly auditeeName: string;
  readonly title: string;
  readonly ownerName: string | null;
  readonly dueDate: string;
  readonly status: ActionStatusType;
}

export interface DashboardFollowUpItem {
  readonly id: string;
  readonly kind: ScheduledAuditKind;
  readonly dueDate: string;
  readonly target: {
    readonly id: string;
    readonly auditeeId: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  };
  readonly targets: readonly DashboardAuditTargetSource[];
  readonly sourceAudit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatusType;
    readonly party: AuditParty;
    readonly objectives: readonly AuditObjective[];
  } | null;
  readonly createdAuditId: string | null;
  readonly isPending: boolean;
}

export interface DashboardOverdueDeadlineItem {
  readonly auditId: string;
  readonly title: string;
  readonly status: AuditStatusType;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly auditeeName: string;
  readonly trigger: EventTrigger | null;
  readonly deadline: string;
  readonly deadlineStatus: 'OVERDUE';
}

export interface DashboardPendingCapItem {
  readonly id: string;
  readonly auditId: string;
  readonly auditTitle: string;
  readonly auditeeName: string;
  readonly findingId: string;
  readonly findingCode: string;
  readonly findingTitle: string;
  readonly findingRiskLevel: RiskLevel;
  readonly plannedAction: string;
  readonly ownerName: string;
  readonly targetDate: string;
  readonly createdAt: string;
}

export interface DashboardSummary {
  readonly filters: {
    readonly party: AuditParty | null;
    readonly objective: AuditObjective | null;
    readonly status: AuditStatusType | null;
    readonly q: string | null;
  };
  readonly counts: {
    readonly totalAudits: number;
    readonly openAudits: number;
    readonly auditsByStatus: Readonly<Record<AuditStatusType, number>>;
    readonly byParty: Readonly<Record<AuditParty, DashboardTypeCount>>;
    readonly byObjective: Readonly<Record<AuditObjective, DashboardTypeCount>>;
    readonly totalOpenFindings: number;
    readonly openFindingsByRiskLevel: Readonly<Record<RiskLevel, number>>;
    readonly overdueActions: number;
    readonly upcomingFollowUps: number;
    readonly overdueEventDeadlines: number;
    readonly openCapsAwaitingDecision: number;
  };
  readonly facets: {
    readonly totalAudits: number;
    readonly openAudits: number;
    readonly byParty: Readonly<Record<AuditParty, DashboardTypeCount>>;
    readonly byObjective: Readonly<Record<AuditObjective, DashboardTypeCount>>;
    readonly byStatus: Readonly<Record<AuditStatusType, number>>;
  };
  readonly audits: readonly DashboardAuditSummaryItem[];
  readonly overdueActions: readonly DashboardOverdueActionItem[];
  readonly upcomingFollowUps: readonly DashboardFollowUpItem[];
  readonly overdueEventDeadlines: readonly DashboardOverdueDeadlineItem[];
  readonly openCapsAwaitingDecision: readonly DashboardPendingCapItem[];
}

function toPlainRecord(value: unknown): Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Readonly<Record<string, unknown>>)
    : {};
}

function toIsoString(value: Date | string, label: string): string {
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new RangeError(`Invalid ${label} Date`);
    }
    return value.toISOString();
  }
  const trimmed = value.trim();
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) {
    throw new RangeError(`Invalid ${label} timestamp: ${value}`);
  }
  return new Date(parsed).toISOString();
}

function toUtcDateDay(value: Date | string, label: string): string {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
      return trimmed;
    }
  }
  return toIsoString(value, label).slice(0, 10);
}

/**
 * Evaluates whether a Next Steps remediation action is overdue in UTC (`FR-70`):
 * - `DONE` actions are never overdue.
 * - Calendar `dueDate` (`YYYY-MM-DD`) counts through the end of that UTC day (`23:59:59.999Z`),
 *   matching `deadlineStatus` (`packages/core/src/modules.ts`) and `ActionsWorkspacePanel`.
 */
export function isActionOverdue(
  action: {
    readonly status: ActionStatusType;
    readonly dueDate: Date | string;
  },
  now: Date = new Date(),
): boolean {
  if (action.status === ActionStatus.DONE) {
    return false;
  }
  const dueDay = toUtcDateDay(action.dueDate, 'action.dueDate');
  return deadlineStatus(dueDay, now) === DeadlineStatus.OVERDUE;
}

/**
 * Evaluates whether an audit matches the active dashboard/list filter (`FR-103` & `PLAN 6.5`).
 */
export function matchesDashboardAuditFilter(
  audit: Pick<
    DashboardAuditSource,
    'title' | 'status' | 'party' | 'objectives' | 'auditee' | 'targets'
  >,
  filter?: DashboardQuery,
): boolean {
  if (!filter) {
    return true;
  }
  if (filter.party !== undefined && audit.party !== filter.party) {
    return false;
  }
  if (filter.objective !== undefined && !audit.objectives.includes(filter.objective)) {
    return false;
  }
  if (filter.status !== undefined && audit.status !== filter.status) {
    return false;
  }
  if (filter.q !== undefined && filter.q.trim().length > 0) {
    const needle = filter.q.trim().toLowerCase();
    const matchesTitle = audit.title.toLowerCase().includes(needle);
    const matchesAuditee = audit.auditee.name.toLowerCase().includes(needle);
    const matchesTarget = audit.targets.some((target) =>
      target.name.toLowerCase().includes(needle),
    );
    if (!matchesTitle && !matchesAuditee && !matchesTarget) {
      return false;
    }
  }
  return true;
}

function createEmptyStatusCounts(): Record<AuditStatusType, number> {
  return Object.fromEntries(AuditStatusValues.map((status) => [status, 0])) as Record<
    AuditStatusType,
    number
  >;
}

function createEmptyPartyCounts(): Record<AuditParty, { total: number; open: number }> {
  return Object.fromEntries(
    AuditPartyValues.map((party) => [party, { total: 0, open: 0 }]),
  ) as Record<AuditParty, { total: number; open: number }>;
}

function createEmptyObjectiveCounts(): Record<AuditObjective, { total: number; open: number }> {
  return Object.fromEntries(
    AuditObjectiveValues.map((objective) => [objective, { total: 0, open: 0 }]),
  ) as Record<AuditObjective, { total: number; open: number }>;
}

function createEmptyRiskCounts(): Record<RiskLevel, number> {
  return Object.fromEntries(RiskLevelValues.map((level) => [level, 0])) as Record<
    RiskLevel,
    number
  >;
}

function computeAuditBreakdowns(audits: readonly DashboardAuditSource[]): {
  readonly totalAudits: number;
  readonly openAudits: number;
  readonly byStatus: Readonly<Record<AuditStatusType, number>>;
  readonly byParty: Readonly<Record<AuditParty, DashboardTypeCount>>;
  readonly byObjective: Readonly<Record<AuditObjective, DashboardTypeCount>>;
} {
  const byStatus = createEmptyStatusCounts();
  const byParty = createEmptyPartyCounts();
  const byObjective = createEmptyObjectiveCounts();
  let openAudits = 0;

  for (const audit of audits) {
    const isOpen = isOpenAuditStatus(audit.status);
    byStatus[audit.status] += 1;
    if (isOpen) {
      openAudits += 1;
    }

    byParty[audit.party].total += 1;
    if (isOpen) {
      byParty[audit.party].open += 1;
    }

    const seenObjectives = new Set<AuditObjective>();
    for (const objective of audit.objectives) {
      if (seenObjectives.has(objective)) {
        continue;
      }
      seenObjectives.add(objective);
      byObjective[objective].total += 1;
      if (isOpen) {
        byObjective[objective].open += 1;
      }
    }
  }

  return Object.freeze({
    totalAudits: audits.length,
    openAudits,
    byStatus: Object.freeze(byStatus),
    byParty: Object.freeze(
      Object.fromEntries(
        AuditPartyValues.map((party) => [party, Object.freeze({ ...byParty[party] })]),
      ) as Record<AuditParty, DashboardTypeCount>,
    ),
    byObjective: Object.freeze(
      Object.fromEntries(
        AuditObjectiveValues.map((objective) => [
          objective,
          Object.freeze({ ...byObjective[objective] }),
        ]),
      ) as Record<AuditObjective, DashboardTypeCount>,
    ),
  });
}

/**
 * Pure org dashboard model builder (`SPEC FR-70`, `FR-103`, `PLAN 6.5`):
 * - Computes unfiltered type facets (`facets`) alongside filtered summary counts (`counts`) by
 *   `party`, `objective`, `status`, and search query `q`.
 * - Aggregates audits by status, open audits per party & objective, open findings by risk level,
 *   overdue remediation actions, upcoming follow-up audits (`FR-52`), overdue event-driven
 *   completion deadlines (via profile-resolved `extractProfileDeadlineInfo`), and open corrective
 *   action plans (`CapDecision.PENDING`) awaiting Lead Auditor decision (`FR-94`).
 */
export function buildDashboardSummary(
  source: DashboardSourceInput,
  options?: {
    readonly filter?: DashboardQuery | undefined;
    readonly now?: Date | undefined;
  },
): DashboardSummary {
  const now = options?.now ?? new Date();
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
    throw new RangeError('Invalid reference date "now"');
  }

  const rawFilter = options?.filter;
  const normalizedQ =
    rawFilter?.q !== undefined && rawFilter.q.trim().length > 0 ? rawFilter.q.trim() : null;
  const effectiveFilter: DashboardQuery | undefined =
    rawFilter !== undefined
      ? {
          ...(rawFilter.party !== undefined ? { party: rawFilter.party } : {}),
          ...(rawFilter.objective !== undefined ? { objective: rawFilter.objective } : {}),
          ...(rawFilter.status !== undefined ? { status: rawFilter.status } : {}),
          ...(normalizedQ !== null ? { q: normalizedQ } : {}),
        }
      : undefined;

  const hasAuditTypeOrStatusFilter =
    effectiveFilter?.party !== undefined ||
    effectiveFilter?.objective !== undefined ||
    effectiveFilter?.status !== undefined;

  const facets = computeAuditBreakdowns(source.audits);
  const matchingAudits = source.audits.filter((audit) =>
    matchesDashboardAuditFilter(audit, effectiveFilter),
  );
  const filteredBreakdowns = computeAuditBreakdowns(matchingAudits);

  const matchingAuditById = new Map<string, DashboardAuditSource>();
  for (const audit of matchingAudits) {
    matchingAuditById.set(audit.id, audit);
  }

  // 1. Open findings by risk level across matching audits (FR-70)
  const openFindingsByRiskLevel = createEmptyRiskCounts();
  const openFindingCountByAuditId = new Map<string, number>();
  let totalOpenFindings = 0;

  for (const finding of source.findings) {
    if (!matchingAuditById.has(finding.auditId)) {
      continue;
    }
    if (!isOpenFindingStatus(finding.status)) {
      continue;
    }
    openFindingsByRiskLevel[finding.riskLevel] += 1;
    totalOpenFindings += 1;
    openFindingCountByAuditId.set(
      finding.auditId,
      (openFindingCountByAuditId.get(finding.auditId) ?? 0) + 1,
    );
  }

  // 2. Overdue remediation actions across matching audits (FR-70)
  const overdueActions: DashboardOverdueActionItem[] = [];
  const overdueActionCountByAuditId = new Map<string, number>();

  for (const action of source.actions) {
    const parentAudit = matchingAuditById.get(action.auditId);
    if (!parentAudit || parentAudit.status === AuditStatus.ARCHIVED) {
      continue;
    }
    if (!isActionOverdue(action, now)) {
      continue;
    }
    overdueActionCountByAuditId.set(
      parentAudit.id,
      (overdueActionCountByAuditId.get(parentAudit.id) ?? 0) + 1,
    );
    overdueActions.push(
      Object.freeze({
        id: action.id,
        auditId: parentAudit.id,
        auditTitle: parentAudit.title,
        auditeeName: parentAudit.auditee.name,
        title: action.title,
        ownerName: action.ownerName,
        dueDate: toIsoString(action.dueDate, 'action.dueDate'),
        status: action.status,
      }),
    );
  }

  overdueActions.sort((a, b) => a.dueDate.localeCompare(b.dueDate) || a.id.localeCompare(b.id));

  // 3. Profile-resolved completion deadlines & overdue event-driven deadlines (FR-101, FR-103, PLAN 6.5)
  const overdueEventDeadlines: DashboardOverdueDeadlineItem[] = [];
  const auditSummaryItems: DashboardAuditSummaryItem[] = [];

  for (const audit of matchingAudits) {
    const partyDetails = toPlainRecord(audit.partyDetails);
    const objectiveDetails = toPlainRecord(audit.objectiveDetails);
    const profile = resolveProfile(source.profilesConfig, audit.party, audit.objectives);
    const trigger = extractProfileEventTrigger(profile, partyDetails, objectiveDetails) ?? null;
    const deadlineInfo = extractProfileDeadlineInfo(profile, partyDetails, objectiveDetails, now);

    if (
      deadlineInfo !== null &&
      deadlineInfo.status === DeadlineStatus.OVERDUE &&
      isUnpublishedAuditStatus(audit.status)
    ) {
      overdueEventDeadlines.push(
        Object.freeze({
          auditId: audit.id,
          title: audit.title,
          status: audit.status,
          party: audit.party,
          objectives: Object.freeze([...audit.objectives]),
          auditeeName: audit.auditee.name,
          trigger,
          deadline: deadlineInfo.deadline,
          deadlineStatus: DeadlineStatus.OVERDUE,
        }),
      );
    }

    auditSummaryItems.push(
      Object.freeze({
        id: audit.id,
        title: audit.title,
        status: audit.status,
        party: audit.party,
        objectives: Object.freeze([...audit.objectives]),
        auditee: Object.freeze({ ...audit.auditee }),
        lead: Object.freeze({ ...audit.lead }),
        targets: Object.freeze(audit.targets.map((target) => Object.freeze({ ...target }))),
        itemCount: audit.itemCount,
        openFindingCount: openFindingCountByAuditId.get(audit.id) ?? 0,
        overdueActionCount: overdueActionCountByAuditId.get(audit.id) ?? 0,
        deadline: deadlineInfo,
        trigger,
        createdAt: toIsoString(audit.createdAt, 'audit.createdAt'),
      }),
    );
  }

  overdueEventDeadlines.sort(
    (a, b) => a.deadline.localeCompare(b.deadline) || a.auditId.localeCompare(b.auditId),
  );

  // 4. Upcoming pending follow-up audits (FR-52, FR-70)
  const upcomingFollowUps: DashboardFollowUpItem[] = [];
  for (const followUp of source.followUps) {
    if (!followUp.isPending) {
      continue;
    }

    if (followUp.sourceAudit !== null) {
      if (!matchingAuditById.has(followUp.sourceAudit.id)) {
        continue;
      }
    } else {
      if (hasAuditTypeOrStatusFilter) {
        continue;
      }
      if (normalizedQ !== null) {
        const needle = normalizedQ.toLowerCase();
        const matchesTarget =
          followUp.target.name.toLowerCase().includes(needle) ||
          followUp.targets.some((t) => t.name.toLowerCase().includes(needle));
        if (!matchesTarget) {
          continue;
        }
      }
    }

    upcomingFollowUps.push(
      Object.freeze({
        id: followUp.id,
        kind: followUp.kind,
        dueDate: toIsoString(followUp.dueDate, 'followUp.dueDate'),
        target: Object.freeze({ ...followUp.target }),
        targets: Object.freeze(followUp.targets.map((target) => Object.freeze({ ...target }))),
        sourceAudit: followUp.sourceAudit
          ? Object.freeze({
              ...followUp.sourceAudit,
              objectives: Object.freeze([...followUp.sourceAudit.objectives]),
            })
          : null,
        createdAuditId: followUp.createdAuditId,
        isPending: followUp.isPending,
      }),
    );
  }

  upcomingFollowUps.sort((a, b) => a.dueDate.localeCompare(b.dueDate) || a.id.localeCompare(b.id));

  // 5. Open corrective action plans awaiting Lead Auditor decision (FR-94, PLAN 6.5)
  const openCapsAwaitingDecision: DashboardPendingCapItem[] = [];
  for (const cap of source.correctiveActionPlans) {
    if (cap.decision !== CapDecision.PENDING) {
      continue;
    }
    const parentAudit = matchingAuditById.get(cap.auditId);
    if (!parentAudit || parentAudit.status === AuditStatus.ARCHIVED) {
      continue;
    }
    openCapsAwaitingDecision.push(
      Object.freeze({
        id: cap.id,
        auditId: parentAudit.id,
        auditTitle: parentAudit.title,
        auditeeName: parentAudit.auditee.name,
        findingId: cap.findingId,
        findingCode: cap.findingCode,
        findingTitle: cap.findingTitle,
        findingRiskLevel: cap.findingRiskLevel,
        plannedAction: cap.plannedAction,
        ownerName: cap.ownerName,
        targetDate: toIsoString(cap.targetDate, 'cap.targetDate'),
        createdAt: toIsoString(cap.createdAt, 'cap.createdAt'),
      }),
    );
  }

  openCapsAwaitingDecision.sort(
    (a, b) =>
      a.targetDate.localeCompare(b.targetDate) ||
      a.createdAt.localeCompare(b.createdAt) ||
      a.id.localeCompare(b.id),
  );

  return Object.freeze({
    filters: Object.freeze({
      party: effectiveFilter?.party ?? null,
      objective: effectiveFilter?.objective ?? null,
      status: effectiveFilter?.status ?? null,
      q: normalizedQ,
    }),
    counts: Object.freeze({
      totalAudits: filteredBreakdowns.totalAudits,
      openAudits: filteredBreakdowns.openAudits,
      auditsByStatus: filteredBreakdowns.byStatus,
      byParty: filteredBreakdowns.byParty,
      byObjective: filteredBreakdowns.byObjective,
      totalOpenFindings,
      openFindingsByRiskLevel: Object.freeze(openFindingsByRiskLevel),
      overdueActions: overdueActions.length,
      upcomingFollowUps: upcomingFollowUps.length,
      overdueEventDeadlines: overdueEventDeadlines.length,
      openCapsAwaitingDecision: openCapsAwaitingDecision.length,
    }),
    facets: Object.freeze({
      totalAudits: facets.totalAudits,
      openAudits: facets.openAudits,
      byParty: facets.byParty,
      byObjective: facets.byObjective,
      byStatus: facets.byStatus,
    }),
    audits: Object.freeze(auditSummaryItems),
    overdueActions: Object.freeze(overdueActions),
    upcomingFollowUps: Object.freeze(upcomingFollowUps),
    overdueEventDeadlines: Object.freeze(overdueEventDeadlines),
    openCapsAwaitingDecision: Object.freeze(openCapsAwaitingDecision),
  });
}
