import {
  AuditStatus,
  CapDecision,
  CapDecisionValues,
  type AuditStatus as AuditStatusType,
  type CapDecision as CapDecisionType,
  type DeadlineStatus as DeadlineStatusType,
} from './enums.js';
import { deadlineStatus } from './modules.js';
import { type ResolvedProfile } from './profile.js';
import { MAX_LONG_TEXT_LENGTH, MAX_SHORT_TEXT_LENGTH } from './schemas.js';

export const DEFAULT_CORRECTIVE_ACTION_DEADLINE_DAYS = 30;

const MS_PER_DAY = 86_400_000;
const MAX_ACTION_TITLE_LENGTH = 300;

export type CapSubmissionRejectionReason =
  | 'MODULE_DISABLED'
  | 'FINDING_NOT_SHARED'
  | 'AUDIT_CLOSED'
  | 'ALREADY_ACCEPTED'
  | 'ALREADY_PENDING';

export interface CapSubmissionEligibility {
  readonly allowed: boolean;
  readonly reasonCode?: CapSubmissionRejectionReason;
  readonly message?: string;
}

export interface CapDeadlineInfo {
  readonly deadlineDays: number;
  readonly dueDate: string | null;
  readonly status: DeadlineStatusType | null;
  readonly daysRemaining: number | null;
}

export interface AcceptedCapActionSource {
  readonly findingId: string;
  readonly findingCode: string;
  readonly findingTitle: string;
  readonly plannedAction: string;
  readonly ownerName: string;
  readonly auditeeName?: string | null;
  readonly targetDate: Date | string;
  readonly comment?: string | null;
}

export interface AcceptedCapActionDraft {
  readonly title: string;
  readonly description: string;
  readonly ownerExternal: {
    readonly name: string;
  };
  readonly dueDate: Date;
  readonly linkedFindingIds: readonly [string];
}

export interface CorrectiveActionPlanSummary {
  readonly sharedFindingsCount: number;
  readonly awaitingSubmissionCount: number;
  readonly totalCaps: number;
  readonly byDecision: Readonly<Record<CapDecisionType, number>>;
}

/**
 * Returns `true` when the resolved audit profile turns on the `auditee_responses` module
 * (SPEC FR-91, FR-94 & PLAN 5B / 5.7 — zero hardcoded party/objective checks).
 */
export function doesProfileIncludeAuditeeResponses(
  profile: Pick<ResolvedProfile, 'modules'>,
): boolean {
  return profile.modules.includes('auditee_responses');
}

/**
 * Evaluates whether a finding is currently shared with auditee responders (`FR-94`).
 * Defense-in-depth: `internalOnly` findings are never visible to responders even if
 * `sharedWithAuditee` is `true`.
 */
export function isFindingSharedWithAuditee(finding: {
  readonly sharedWithAuditee: boolean;
  readonly internalOnly: boolean;
}): boolean {
  return finding.sharedWithAuditee === true && finding.internalOnly === false;
}

/**
 * CAP submissions and decisions are allowed while an audit is active or published under
 * remediation (`DRAFT | IN_PROGRESS | IN_REVIEW | PUBLISHED`), and locked once `CLOSED` or
 * `ARCHIVED` (SPEC FR-94: "Deadline = publish date + correctiveActionDeadlineDays").
 */
export function isAuditAcceptingCaps(status: AuditStatusType): boolean {
  return status !== AuditStatus.CLOSED && status !== AuditStatus.ARCHIVED;
}

/**
 * Extracts `correctiveActionDeadlineDays` from `audit.partyDetails`, falling back to `30` days
 * (`content/audit-profiles.yaml` `SECOND_PARTY.optionalFields.correctiveActionDeadlineDays`).
 */
export function extractCorrectiveActionDeadlineDays(partyDetails: unknown): number {
  if (typeof partyDetails === 'object' && partyDetails !== null && !Array.isArray(partyDetails)) {
    const raw = (partyDetails as Record<string, unknown>)['correctiveActionDeadlineDays'];
    if (typeof raw === 'number' && Number.isFinite(raw)) {
      const rounded = Math.trunc(raw);
      if (rounded >= 1 && rounded <= 3_650) {
        return rounded;
      }
    }
    if (typeof raw === 'string' && raw.trim().length > 0) {
      const parsed = Number(raw.trim());
      if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 3_650) {
        return parsed;
      }
    }
  }
  return DEFAULT_CORRECTIVE_ACTION_DEADLINE_DAYS;
}

/**
 * Computes the supplier corrective action plan submission deadline (`publish date + correctiveActionDeadlineDays`;
 * SPEC FR-94). Before publication (`publishedAt == null`), returns `{ deadlineDays, dueDate: null, ... }`.
 */
export function computeCapDeadlineInfo(options: {
  readonly publishedAt: Date | string | null | undefined;
  readonly partyDetails?: unknown;
  readonly now?: Date;
}): CapDeadlineInfo {
  const deadlineDays = extractCorrectiveActionDeadlineDays(options.partyDetails);
  if (options.publishedAt === null || options.publishedAt === undefined) {
    return Object.freeze({
      deadlineDays,
      dueDate: null,
      status: null,
      daysRemaining: null,
    });
  }

  const publishedDate =
    options.publishedAt instanceof Date ? options.publishedAt : new Date(options.publishedAt);
  if (Number.isNaN(publishedDate.getTime())) {
    return Object.freeze({
      deadlineDays,
      dueDate: null,
      status: null,
      daysRemaining: null,
    });
  }

  const now = options.now ?? new Date();
  const dueDateObj = new Date(publishedDate.getTime() + deadlineDays * MS_PER_DAY);
  const dueDateIso = dueDateObj.toISOString().slice(0, 10);
  const status = deadlineStatus(dueDateIso, now);
  const endOfDueDayMs = Date.parse(dueDateIso) + MS_PER_DAY - 1;
  const daysRemaining = Math.ceil((endOfDueDayMs - now.getTime()) / MS_PER_DAY);

  return Object.freeze({
    deadlineDays,
    dueDate: dueDateIso,
    status,
    daysRemaining,
  });
}

/**
 * Evaluates whether a new corrective action plan can be submitted on a finding (`FR-94`, `PLAN 5.7`):
 * - Requires `auditee_responses` module on the audit profile.
 * - Requires `finding.sharedWithAuditee === true && finding.internalOnly === false`.
 * - Requires the audit not to be `CLOSED` or `ARCHIVED`.
 * - Rejects duplicate submissions when an `ACCEPTED` or `PENDING` CAP already exists on the finding,
 *   while allowing resubmission when all prior CAPs on the finding were `REJECTED`.
 */
export function evaluateCapSubmissionEligibility(options: {
  readonly profile: Pick<ResolvedProfile, 'modules'>;
  readonly auditStatus: AuditStatusType;
  readonly finding: {
    readonly sharedWithAuditee: boolean;
    readonly internalOnly: boolean;
  };
  readonly existingDecisions: readonly CapDecisionType[];
}): CapSubmissionEligibility {
  if (!doesProfileIncludeAuditeeResponses(options.profile)) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'MODULE_DISABLED',
      message: 'Corrective action plans are not enabled for this audit profile.',
    });
  }

  if (!isFindingSharedWithAuditee(options.finding)) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'FINDING_NOT_SHARED',
      message: 'Corrective action plans can only be submitted on findings shared with the auditee.',
    });
  }

  if (!isAuditAcceptingCaps(options.auditStatus)) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'AUDIT_CLOSED',
      message: `Cannot submit corrective action plans while audit is ${options.auditStatus}.`,
    });
  }

  if (options.existingDecisions.includes(CapDecision.ACCEPTED)) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'ALREADY_ACCEPTED',
      message: 'An accepted corrective action plan already exists for this finding.',
    });
  }

  if (options.existingDecisions.includes(CapDecision.PENDING)) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'ALREADY_PENDING',
      message: 'A corrective action plan is already pending review for this finding.',
    });
  }

  return Object.freeze({ allowed: true });
}

/**
 * Formats the external Next Steps action owner display name for an accepted auditee CAP (`FR-94`, `PLAN 5.7`),
 * pairing the CAP owner with the audited supplier's organization name when not already present and
 * clamping to `MAX_SHORT_TEXT_LENGTH` so `ExternalOwnerSchema` always validates cleanly.
 */
export function formatCapExternalOwnerName(ownerName: string, auditeeName?: string | null): string {
  const cleanOwner = ownerName.trim();
  if (cleanOwner.length === 0) {
    throw new RangeError('CAP ownerName must not be empty');
  }
  const cleanAuditee = typeof auditeeName === 'string' ? auditeeName.trim() : '';
  if (cleanAuditee.length > 0 && !cleanOwner.toLowerCase().includes(cleanAuditee.toLowerCase())) {
    const combined = `${cleanOwner} (${cleanAuditee})`;
    if (combined.length <= MAX_SHORT_TEXT_LENGTH) {
      return combined;
    }
  }
  return cleanOwner.slice(0, MAX_SHORT_TEXT_LENGTH);
}

/**
 * Pure deterministic builder converting an `ACCEPTED` corrective action plan into a Next Steps
 * `Action` draft owned by the auditee with the CAP target date and linked to the finding
 * (`SPEC FR-94` & `PLAN 5.7`).
 */
export function buildActionFromAcceptedCap(
  source: AcceptedCapActionSource,
): AcceptedCapActionDraft {
  const cleanFindingId = source.findingId.trim();
  if (cleanFindingId.length === 0) {
    throw new RangeError('findingId must not be empty');
  }
  const cleanCode = source.findingCode.trim();
  const cleanPlanned = source.plannedAction.trim();
  if (cleanPlanned.length === 0) {
    throw new RangeError('plannedAction must not be empty');
  }

  const parsedTargetDate =
    source.targetDate instanceof Date
      ? new Date(source.targetDate.getTime())
      : new Date(source.targetDate);
  if (Number.isNaN(parsedTargetDate.getTime())) {
    throw new RangeError('Invalid CAP targetDate');
  }

  const firstLine =
    cleanPlanned
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.length > 0) ?? cleanPlanned;
  const rawTitle = cleanCode.length > 0 ? `[${cleanCode}] ${firstLine}` : firstLine;
  const title =
    rawTitle.length <= MAX_ACTION_TITLE_LENGTH
      ? rawTitle
      : `${rawTitle.slice(0, MAX_ACTION_TITLE_LENGTH - 1).trimEnd()}…`;

  const cleanComment = typeof source.comment === 'string' ? source.comment.trim() : '';
  const rawDescription =
    cleanComment.length > 0 ? `${cleanPlanned}\n\nAuditee comment: ${cleanComment}` : cleanPlanned;
  const description = rawDescription.slice(0, MAX_LONG_TEXT_LENGTH);

  const externalOwnerName = formatCapExternalOwnerName(source.ownerName, source.auditeeName);

  return Object.freeze({
    title,
    description,
    ownerExternal: Object.freeze({
      name: externalOwnerName,
    }),
    dueDate: parsedTargetDate,
    linkedFindingIds: Object.freeze([cleanFindingId] as const),
  });
}

/**
 * Summarizes shared findings and corrective action plan decision counts for an audit (`FR-94`).
 */
export function summarizeCorrectiveActionPlans(options: {
  readonly findings: readonly {
    readonly id: string;
    readonly sharedWithAuditee: boolean;
    readonly internalOnly: boolean;
  }[];
  readonly caps: readonly {
    readonly findingId: string;
    readonly decision: CapDecisionType;
  }[];
}): CorrectiveActionPlanSummary {
  const counts: Record<CapDecisionType, number> = {
    PENDING: 0,
    ACCEPTED: 0,
    REJECTED: 0,
  };

  const activeCapFindingIds = new Set<string>();
  for (const cap of options.caps) {
    counts[cap.decision] += 1;
    if (cap.decision === CapDecision.PENDING || cap.decision === CapDecision.ACCEPTED) {
      activeCapFindingIds.add(cap.findingId);
    }
  }

  let sharedFindingsCount = 0;
  let awaitingSubmissionCount = 0;
  for (const finding of options.findings) {
    if (isFindingSharedWithAuditee(finding)) {
      sharedFindingsCount += 1;
      if (!activeCapFindingIds.has(finding.id)) {
        awaitingSubmissionCount += 1;
      }
    }
  }

  const byDecision = Object.freeze(
    Object.fromEntries(CapDecisionValues.map((key) => [key, counts[key]])) as Record<
      CapDecisionType,
      number
    >,
  );

  return Object.freeze({
    sharedFindingsCount,
    awaitingSubmissionCount,
    totalCaps: options.caps.length,
    byDecision,
  });
}
