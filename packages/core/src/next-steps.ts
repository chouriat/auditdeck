import { z } from 'zod';

import {
  ActionStatus,
  FindingStatusSchema,
  RetestOutcome,
  RetestOutcomeSchema,
  RiskLevel,
  RiskLevelValues,
  ScheduledAuditKind,
  type FindingStatus,
  type RetestOutcome as RetestOutcomeType,
  type RiskLevel as RiskLevelType,
  type ScheduledAuditKind as ScheduledAuditKindType,
} from './enums.js';
import { dueDateFor, isOpenFindingStatus, riskLevel, riskScore } from './risk.js';
import {
  DEFAULT_SLA_DAYS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  type OrgSettings,
} from './schemas.js';

const MS_PER_DAY = 86_400_000;
const RETEST_BUFFER_DAYS = 7;
const isoDateOrDateTime = z.union([z.iso.datetime(), z.iso.date()]);

export const MAX_ACTION_TITLE_LENGTH = 300;
export const DEFAULT_REAUDIT_MONTHS = 12;

export interface DraftActionFindingInput {
  readonly id: string;
  readonly code?: string | null;
  readonly title: string;
  readonly likelihood?: number;
  readonly impact?: number;
  readonly riskLevel?: RiskLevelType;
  readonly status?: FindingStatus;
  readonly remediation?: string | null;
}

export interface DraftAction {
  readonly title: string;
  readonly description: string | null;
  readonly linkedFindingIds: readonly string[];
  readonly highestRiskLevel: RiskLevelType;
  readonly dueDate: Date;
  readonly status: typeof ActionStatus.TODO;
  readonly ownerUserId: null;
  readonly ownerExternal: null;
  readonly resources: null;
}

export interface FollowUpRetestItemInput {
  readonly outcome: RetestOutcomeType;
  readonly sourceSnapshot: {
    readonly likelihood?: number;
    readonly impact?: number;
    readonly riskLevel?: RiskLevelType;
  };
}

export interface FollowUpAuditInput {
  readonly id?: string | null;
  readonly targetId?: string | null;
  readonly targetIds?: readonly string[];
  readonly publishedAt?: Date | string | null;
  /** Re-test items on the audit (`FR-113`); non-`FIXED` items count as open findings for the next re-test. */
  readonly retestItems?: readonly FollowUpRetestItemInput[];
}

export interface FollowUpFindingInput {
  readonly id?: string;
  readonly likelihood?: number;
  readonly impact?: number;
  readonly riskLevel?: RiskLevelType;
  readonly status?: FindingStatus;
  /** Optional explicit due date (e.g. from a Lead-edited remediation action) overriding default SLA. */
  readonly dueDate?: Date | string | null;
}

export interface ProposedFollowUp {
  readonly kind: ScheduledAuditKindType;
  readonly dueDate: Date;
  readonly sourceAuditId: string | null;
  readonly targetId: string | null;
  readonly targetIds: readonly string[];
}

export interface FollowUpLinkedActionInput {
  readonly dueDate: Date | string;
  readonly linkedFindingIds?: readonly string[] | undefined;
}

const RISK_LEVEL_RANK: Readonly<Record<RiskLevelType, number>> = Object.freeze({
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
});

function assertValidDateInstance(value: Date, label: string): void {
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new RangeError(`Invalid "${label}" date`);
  }
}

function parseDateOrIso(value: Date | string, label: string): Date {
  if (value instanceof Date) {
    assertValidDateInstance(value, label);
    return new Date(value.getTime());
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (isoDateOrDateTime.safeParse(trimmed).success) {
      const parsedMs = Date.parse(trimmed);
      if (!Number.isNaN(parsedMs)) {
        return new Date(parsedMs);
      }
    }
  }
  throw new RangeError(`Invalid "${label}" date`);
}

function assertValidSlaSettings(settings: Pick<OrgSettings, 'slaDays'>): void {
  if (
    typeof settings !== 'object' ||
    settings === null ||
    typeof settings.slaDays !== 'object' ||
    settings.slaDays === null
  ) {
    throw new RangeError('settings.slaDays must be an object');
  }
  for (const level of RiskLevelValues) {
    const days = Object.hasOwn(settings.slaDays, level) ? settings.slaDays[level] : undefined;
    if (typeof days !== 'number' || !Number.isInteger(days) || days < 1) {
      throw new RangeError(
        `SLA days for ${level} must be a positive integer (received ${String(days)})`,
      );
    }
  }
}

function resolveValidatedRiskLevel(input: {
  readonly likelihood?: number;
  readonly impact?: number;
  readonly riskLevel?: RiskLevelType;
}): RiskLevelType {
  if (input.likelihood !== undefined || input.impact !== undefined) {
    if (input.likelihood === undefined || input.impact === undefined) {
      throw new RangeError('Both likelihood and impact must be supplied together');
    }
    return riskLevel(riskScore(input.likelihood, input.impact));
  }

  if (input.riskLevel !== undefined && Object.hasOwn(RISK_LEVEL_RANK, input.riskLevel)) {
    return input.riskLevel;
  }

  throw new RangeError('Finding must supply valid (likelihood, impact) or riskLevel');
}

function isOpenOrDefaultStatus(status: FindingStatus | undefined): boolean {
  if (status === undefined) {
    return true;
  }
  if (!FindingStatusSchema.safeParse(status).success) {
    throw new RangeError(`Invalid finding status: ${String(status)}`);
  }
  return isOpenFindingStatus(status);
}

function truncateActionTitle(text: string): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (normalized.length <= MAX_ACTION_TITLE_LENGTH) {
    return normalized;
  }
  return `${normalized.slice(0, MAX_ACTION_TITLE_LENGTH - 1).trimEnd()}…`;
}

function buildSingleFindingTitle(finding: {
  readonly code?: string | null;
  readonly title: string;
}): string {
  const cleanTitle = finding.title.trim();
  const cleanCode = typeof finding.code === 'string' ? finding.code.trim() : '';
  const raw =
    cleanCode.length > 0 ? `Remediate ${cleanCode}: ${cleanTitle}` : `Remediate: ${cleanTitle}`;
  return truncateActionTitle(raw);
}

function buildGroupedRemediationTitle(remediation: string, findingCount: number): string {
  const lines = remediation
    .split(/\r?\n/)
    .map((line) => line.replace(/^(?:[-*•]|\d+[.)])\s+/, '').trim())
    .filter((line) => line.length > 0);
  const firstLine = lines[0];
  if (!firstLine) {
    return truncateActionTitle(`Remediate ${findingCount} findings`);
  }
  return truncateActionTitle(firstLine);
}

/**
 * Adds `months` (`1..60`) calendar months to `from` in UTC, clamping the day-of-month to the last
 * valid day of the target month (e.g. `2026-08-31 + 3m -> 2026-11-30`, `2028-02-29 + 12m -> 2029-02-28`)
 * so periodic re-audit dates never overflow into the following month (SPEC FR-52 & NFR-6).
 */
export function addUtcMonths(from: Date, months: number): Date {
  assertValidDateInstance(from, 'from');
  if (!Number.isInteger(months) || months < 1 || months > 60) {
    throw new RangeError(
      `reauditMonths must be an integer between 1 and 60 (received ${String(months)})`,
    );
  }

  const sourceYear = from.getUTCFullYear();
  const sourceMonth = from.getUTCMonth();
  const sourceDay = from.getUTCDate();

  const totalMonths = sourceMonth + months;
  const targetYear = sourceYear + Math.floor(totalMonths / 12);
  const targetMonth = totalMonths % 12;

  const daysInTargetMonth = new Date(Date.UTC(targetYear, targetMonth + 1, 0)).getUTCDate();
  const clampedDay = Math.min(sourceDay, daysInTargetMonth);

  return new Date(
    Date.UTC(
      targetYear,
      targetMonth,
      clampedDay,
      from.getUTCHours(),
      from.getUTCMinutes(),
      from.getUTCSeconds(),
      from.getUTCMilliseconds(),
    ),
  );
}

interface ActionBucket {
  readonly firstSeenIndex: number;
  readonly remediation: string | null;
  readonly findings: Array<{
    readonly id: string;
    readonly code?: string | null;
    readonly title: string;
    readonly level: RiskLevelType;
  }>;
  highestRiskLevel: RiskLevelType;
}

/**
 * Computes the default remediation due date for a manually created action from the SLA of its
 * highest-risk linked finding, falling back to `MEDIUM` SLA when no findings are linked
 * (SPEC FR-44, FR-50 & PLAN 6.1).
 */
export function defaultActionDueDate(
  linkedFindings: ReadonlyArray<{
    readonly likelihood?: number;
    readonly impact?: number;
    readonly riskLevel?: RiskLevelType;
  }>,
  settings: Pick<OrgSettings, 'slaDays'> = { slaDays: DEFAULT_SLA_DAYS },
  now: Date = new Date(),
): Date {
  assertValidDateInstance(now, 'now');
  assertValidSlaSettings(settings);

  if (linkedFindings.length === 0) {
    return dueDateFor(RiskLevel.MEDIUM, now, settings);
  }

  let highest: RiskLevelType | null = null;
  for (const finding of linkedFindings) {
    const level = resolveValidatedRiskLevel(finding);
    if (highest === null || RISK_LEVEL_RANK[level] > RISK_LEVEL_RANK[highest]) {
      highest = level;
    }
  }

  return dueDateFor(highest ?? RiskLevel.MEDIUM, now, settings);
}

/**
 * Filters `findings` down to entries whose IDs are not already covered by an existing
 * remediation action on the audit, so repeated clicks of "Generate next steps" (`FR-51`)
 * never duplicate actions for findings that already have a linked action.
 */
export function selectUncoveredFindingsForDrafting<T extends { readonly id: string }>(
  findings: readonly T[],
  existingCoveredFindingIds: Iterable<string>,
): readonly T[] {
  const covered = new Set<string>();
  for (const rawId of existingCoveredFindingIds) {
    if (typeof rawId === 'string' && rawId.trim().length > 0) {
      covered.add(rawId.trim());
    }
  }
  return Object.freeze(findings.filter((finding) => !covered.has(finding.id.trim())));
}

/**
 * Generates draft Next Steps actions from open findings (SPEC FR-50, FR-51 & PLAN 1.6):
 * - Skips closed/resolved findings (`FIXED`, `VERIFIED`, `ACCEPTED_RISK`, `FALSE_POSITIVE`).
 * - Groups open findings that share identical non-empty trimmed `remediation` text; findings
 *   without remediation text remain separate (one action per finding).
 * - Sets each action's `dueDate` from the SLA of its highest-severity linked finding.
 * - Orders draft actions by `highestRiskLevel` descending, then `dueDate` ascending, then input order.
 */
export function draftActionsFromFindings(
  findings: readonly DraftActionFindingInput[],
  settings: Pick<OrgSettings, 'slaDays'> = { slaDays: DEFAULT_SLA_DAYS },
  now: Date = new Date(),
): readonly DraftAction[] {
  assertValidDateInstance(now, 'now');
  assertValidSlaSettings(settings);

  const seenIds = new Set<string>();
  const buckets: ActionBucket[] = [];
  const bucketsByRemediation = new Map<string, ActionBucket>();

  for (const [idx, finding] of findings.entries()) {
    if (
      typeof finding.id !== 'string' ||
      finding.id.trim().length === 0 ||
      finding.id.trim().length > MAX_SHORT_TEXT_LENGTH
    ) {
      throw new RangeError('Finding id must be a non-empty string of at most 200 characters');
    }
    const cleanId = finding.id.trim();
    if (seenIds.has(cleanId)) {
      throw new Error(`Duplicate finding id "${cleanId}" in draftActionsFromFindings`);
    }
    seenIds.add(cleanId);

    if (typeof finding.title !== 'string' || finding.title.trim().length === 0) {
      throw new RangeError(`Finding "${cleanId}" must have a non-empty title`);
    }

    if (
      finding.remediation !== undefined &&
      finding.remediation !== null &&
      (typeof finding.remediation !== 'string' || finding.remediation.length > MAX_LONG_TEXT_LENGTH)
    ) {
      throw new RangeError(
        `Finding "${cleanId}" remediation must be a string of at most ${MAX_LONG_TEXT_LENGTH} characters`,
      );
    }

    const level = resolveValidatedRiskLevel(finding);
    if (!isOpenOrDefaultStatus(finding.status)) {
      continue;
    }

    const trimmedRemediation =
      typeof finding.remediation === 'string' && finding.remediation.trim().length > 0
        ? finding.remediation.trim()
        : null;

    if (trimmedRemediation !== null) {
      const existing = bucketsByRemediation.get(trimmedRemediation);
      if (existing !== undefined) {
        existing.findings.push({
          id: cleanId,
          code: finding.code,
          title: finding.title,
          level,
        });
        if (RISK_LEVEL_RANK[level] > RISK_LEVEL_RANK[existing.highestRiskLevel]) {
          existing.highestRiskLevel = level;
        }
        continue;
      }
    }

    const newBucket: ActionBucket = {
      firstSeenIndex: idx,
      remediation: trimmedRemediation,
      findings: [
        {
          id: cleanId,
          code: finding.code,
          title: finding.title,
          level,
        },
      ],
      highestRiskLevel: level,
    };

    buckets.push(newBucket);
    if (trimmedRemediation !== null) {
      bucketsByRemediation.set(trimmedRemediation, newBucket);
    }
  }

  const drafted = buckets.map((bucket) => {
    const dueDate = dueDateFor(bucket.highestRiskLevel, now, settings);
    const title =
      bucket.findings.length === 1
        ? buildSingleFindingTitle(bucket.findings[0]!)
        : buildGroupedRemediationTitle(bucket.remediation!, bucket.findings.length);

    const action: DraftAction = Object.freeze({
      title,
      description: bucket.remediation,
      linkedFindingIds: Object.freeze(bucket.findings.map((f) => f.id)),
      highestRiskLevel: bucket.highestRiskLevel,
      dueDate,
      status: ActionStatus.TODO,
      ownerUserId: null,
      ownerExternal: null,
      resources: null,
    });

    return {
      action,
      rank: RISK_LEVEL_RANK[bucket.highestRiskLevel],
      dueMs: dueDate.getTime(),
      firstSeenIndex: bucket.firstSeenIndex,
    };
  });

  drafted.sort((a, b) => {
    if (b.rank !== a.rank) {
      return b.rank - a.rank;
    }
    if (a.dueMs !== b.dueMs) {
      return a.dueMs - b.dueMs;
    }
    return a.firstSeenIndex - b.firstSeenIndex;
  });

  return Object.freeze(drafted.map((entry) => entry.action));
}

function extractTargetIds(audit: FollowUpAuditInput): readonly string[] {
  const collected: string[] = [];
  if (typeof audit.targetId === 'string' && audit.targetId.trim().length > 0) {
    collected.push(audit.targetId.trim());
  }
  if (Array.isArray(audit.targetIds)) {
    for (const id of audit.targetIds) {
      if (typeof id === 'string' && id.trim().length > 0) {
        collected.push(id.trim());
      }
    }
  }
  return Object.freeze([...new Set(collected)]);
}

/**
 * Attaches the latest linked remediation action `dueDate` onto each finding in `findings` when
 * one or more actions in `actions` reference `finding.id` (`SPEC FR-52`, `PLAN 1.6` & `6.3`).
 * Findings with an explicit `finding.dueDate` retain it; findings without any linked action omit
 * `dueDate` so `proposeFollowUps` falls back to the organization's default SLA.
 */
export function attachActionDueDatesToFindings(
  findings: readonly FollowUpFindingInput[],
  actions: readonly FollowUpLinkedActionInput[],
): readonly FollowUpFindingInput[] {
  const latestDueByFindingId = new Map<string, Date>();

  for (const action of actions) {
    const parsedDue = parseDateOrIso(action.dueDate, 'action.dueDate');
    const dueMs = parsedDue.getTime();
    for (const rawFindingId of action.linkedFindingIds ?? []) {
      if (typeof rawFindingId !== 'string' || rawFindingId.trim().length === 0) {
        continue;
      }
      const findingId = rawFindingId.trim();
      const existing = latestDueByFindingId.get(findingId);
      if (existing === undefined || dueMs > existing.getTime()) {
        latestDueByFindingId.set(findingId, parsedDue);
      }
    }
  }

  return Object.freeze(
    findings.map((finding) => {
      if (finding.dueDate !== undefined && finding.dueDate !== null) {
        return Object.freeze({ ...finding });
      }
      const cleanId =
        typeof finding.id === 'string' && finding.id.trim().length > 0 ? finding.id.trim() : null;
      const actionDue = cleanId !== null ? latestDueByFindingId.get(cleanId) : undefined;
      if (actionDue === undefined) {
        return Object.freeze({ ...finding });
      }
      return Object.freeze({
        ...finding,
        dueDate: new Date(actionDue.getTime()),
      });
    }),
  );
}

/**
 * Proposes follow-up `ScheduledAudit` entries on report publication (SPEC FR-52 & PLAN 1.6):
 * - `RETEST` (only when >= 1 open `CRITICAL` or `HIGH` finding exists):
 *   `dueDate = latest Critical/High due date + 7 days` in UTC.
 * - `PERIODIC` (always): `dueDate = publishDate + settings.reauditMonths` calendar months in UTC.
 */
export function proposeFollowUps(
  audit: FollowUpAuditInput,
  findings: readonly FollowUpFindingInput[],
  settings: Pick<OrgSettings, 'slaDays' | 'reauditMonths'> = {
    slaDays: DEFAULT_SLA_DAYS,
    reauditMonths: DEFAULT_REAUDIT_MONTHS,
  },
  now: Date = new Date(),
): readonly ProposedFollowUp[] {
  assertValidDateInstance(now, 'now');
  assertValidSlaSettings(settings);

  const publishDate =
    audit.publishedAt !== undefined && audit.publishedAt !== null
      ? parseDateOrIso(audit.publishedAt, 'audit.publishedAt')
      : new Date(now.getTime());

  // Validate reauditMonths upfront via addUtcMonths before scanning findings.
  const periodicDueDate = addUtcMonths(publishDate, settings.reauditMonths);

  const sourceAuditId =
    typeof audit.id === 'string' && audit.id.trim().length > 0 ? audit.id.trim() : null;
  const targetIds = extractTargetIds(audit);
  const primaryTargetId = targetIds[0] ?? null;

  let latestHighOrCriticalDueMs: number | null = null;

  for (const finding of findings) {
    const level = resolveValidatedRiskLevel(finding);
    if (!isOpenOrDefaultStatus(finding.status)) {
      continue;
    }

    if (level !== RiskLevel.CRITICAL && level !== RiskLevel.HIGH) {
      continue;
    }

    const findingDue =
      finding.dueDate !== undefined && finding.dueDate !== null
        ? parseDateOrIso(finding.dueDate, 'finding.dueDate')
        : dueDateFor(level, publishDate, settings);

    const dueMs = findingDue.getTime();
    if (latestHighOrCriticalDueMs === null || dueMs > latestHighOrCriticalDueMs) {
      latestHighOrCriticalDueMs = dueMs;
    }
  }

  for (const item of audit.retestItems ?? []) {
    if (!RetestOutcomeSchema.safeParse(item.outcome).success) {
      throw new RangeError(`Invalid re-test outcome: ${String(item.outcome)}`);
    }
    if (item.outcome === RetestOutcome.FIXED) {
      continue;
    }
    const level = resolveValidatedRiskLevel(item.sourceSnapshot);
    if (level !== RiskLevel.CRITICAL && level !== RiskLevel.HIGH) {
      continue;
    }
    const itemDue = dueDateFor(level, publishDate, settings);
    const dueMs = itemDue.getTime();
    if (latestHighOrCriticalDueMs === null || dueMs > latestHighOrCriticalDueMs) {
      latestHighOrCriticalDueMs = dueMs;
    }
  }

  const proposals: ProposedFollowUp[] = [];

  if (latestHighOrCriticalDueMs !== null) {
    proposals.push(
      Object.freeze({
        kind: ScheduledAuditKind.RETEST,
        dueDate: new Date(latestHighOrCriticalDueMs + RETEST_BUFFER_DAYS * MS_PER_DAY),
        sourceAuditId,
        targetId: primaryTargetId,
        targetIds,
      }),
    );
  }

  proposals.push(
    Object.freeze({
      kind: ScheduledAuditKind.PERIODIC,
      dueDate: periodicDueDate,
      sourceAuditId,
      targetId: primaryTargetId,
      targetIds,
    }),
  );

  return Object.freeze(proposals);
}
