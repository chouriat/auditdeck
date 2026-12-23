import { z } from 'zod';

import {
  AuditStatus,
  FindingStatus,
  FindingStatusSchema,
  RetestOutcome,
  RetestOutcomeSchema,
  RiskLevelSchema,
  type AuditStatus as AuditStatusType,
  type FindingStatus as FindingStatusType,
  type RetestOutcome as RetestOutcomeType,
} from './enums.js';

/**
 * Frozen snapshot of the original finding captured on `RetestItem.sourceSnapshot` when a
 * re-test audit is created (`FR-113`), so the re-test card and report remain complete even if
 * the original finding or audit is later edited or deleted.
 */
export const RetestSourceSnapshotSchema = z.object({
  code: z.string(),
  title: z.string(),
  likelihood: z.number().int().min(1).max(5),
  impact: z.number().int().min(1).max(5),
  riskLevel: RiskLevelSchema,
  cvssVector: z.string().nullable(),
  cvssScore: z.number().nullable(),
  affectedAsset: z.string().nullable(),
  remediation: z.string().nullable(),
  sourceAuditTitle: z.string(),
});
export type RetestSourceSnapshot = z.infer<typeof RetestSourceSnapshotSchema>;

/**
 * Sentence-case labels for `RetestOutcome` values (`FR-113`), avoiding raw enum names in UI copy.
 */
export const RETEST_OUTCOME_LABELS: Readonly<Record<RetestOutcomeType, string>> = Object.freeze({
  PENDING: 'Pending',
  FIXED: 'Fixed',
  PARTIALLY_FIXED: 'Partially fixed',
  NOT_FIXED: 'Not fixed',
  NOT_TESTED: 'Not tested',
});

/**
 * Sentence-case labels for `FindingStatus` values, avoiding raw enum names in workspace/activity copy.
 */
export const SENTENCE_FINDING_STATUS_LABELS: Readonly<Record<FindingStatusType, string>> =
  Object.freeze({
    OPEN: 'Open',
    IN_REMEDIATION: 'In remediation',
    FIXED: 'Fixed',
    VERIFIED: 'Verified',
    ACCEPTED_RISK: 'Accepted risk',
    FALSE_POSITIVE: 'False positive',
  });

/**
 * Sentence-case labels for `AuditStatus` values, avoiding raw enum names in API/UI messages.
 */
export const SENTENCE_AUDIT_STATUS_LABELS: Readonly<Record<AuditStatusType, string>> =
  Object.freeze({
    DRAFT: 'Draft',
    IN_PROGRESS: 'In progress',
    IN_REVIEW: 'In review',
    PUBLISHED: 'Published',
    CLOSED: 'Closed',
    ARCHIVED: 'Archived',
  });

/**
 * Finding statuses included when seeding `RetestItem` rows for a re-test audit (`FR-113` Rules 1–2):
 * `OPEN`, `IN_REMEDIATION`, and `FIXED` (`VERIFIED`, `ACCEPTED_RISK`, and `FALSE_POSITIVE` are skipped).
 */
export function isRetestSeedableFindingStatus(status: FindingStatusType): boolean {
  return (
    status === FindingStatus.OPEN ||
    status === FindingStatus.IN_REMEDIATION ||
    status === FindingStatus.FIXED
  );
}

/**
 * Re-test item outcomes may only be recorded while the re-test audit is `IN_PROGRESS` or `IN_REVIEW`
 * (`FR-113`: `PATCH /api/v1/retest-items/:id` returns `409` in `DRAFT`, `PUBLISHED`, `CLOSED`, `ARCHIVED`).
 */
export function isAuditEditableForRetest(status: AuditStatusType): boolean {
  return status === AuditStatus.IN_PROGRESS || status === AuditStatus.IN_REVIEW;
}

/**
 * Maps a source finding's current status and a published re-test item's outcome to the finding's
 * resulting status (`FR-113` Rule 5):
 * - Findings currently in `ACCEPTED_RISK` or `FALSE_POSITIVE` are never modified.
 * - `FIXED` -> `VERIFIED` (the only path permitted to move directly from `OPEN`/`IN_REMEDIATION` to `VERIFIED`).
 * - `PARTIALLY_FIXED` or `NOT_FIXED` -> `OPEN` if the finding was `FIXED` or `VERIFIED`; otherwise unchanged.
 * - `NOT_TESTED` (or `PENDING`) -> unchanged.
 */
export function retestResultStatus(
  current: FindingStatusType,
  outcome: RetestOutcomeType,
): FindingStatusType {
  if (!FindingStatusSchema.safeParse(current).success) {
    throw new RangeError(`Invalid finding status: ${String(current)}`);
  }
  if (!RetestOutcomeSchema.safeParse(outcome).success) {
    throw new RangeError(`Invalid re-test outcome: ${String(outcome)}`);
  }

  if (current === FindingStatus.ACCEPTED_RISK || current === FindingStatus.FALSE_POSITIVE) {
    return current;
  }

  switch (outcome) {
    case RetestOutcome.FIXED:
      return FindingStatus.VERIFIED;
    case RetestOutcome.PARTIALLY_FIXED:
    case RetestOutcome.NOT_FIXED:
      return current === FindingStatus.FIXED || current === FindingStatus.VERIFIED
        ? FindingStatus.OPEN
        : current;
    case RetestOutcome.NOT_TESTED:
    case RetestOutcome.PENDING:
      return current;
  }
}

export type RetestOutcomeValidationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly field: 'notes' | 'evidenceIds';
      readonly message: string;
    };

/**
 * Validates the merged `{ outcome, notes, evidenceIds }` state of a `RetestItem` (`FR-113` Rule 3):
 * - `PARTIALLY_FIXED`, `NOT_FIXED`, and `NOT_TESTED` require non-empty `notes`.
 * - `FIXED` requires non-empty `notes` or at least one linked evidence file.
 * - `PENDING` allows empty notes and empty evidence.
 */
export function validateRetestItemOutcome(input: {
  readonly outcome: RetestOutcomeType;
  readonly notes: string | null | undefined;
  readonly evidenceIds: readonly string[] | null | undefined;
}): RetestOutcomeValidationResult {
  const hasNotes = typeof input.notes === 'string' && input.notes.trim().length > 0;
  const hasEvidence = Array.isArray(input.evidenceIds) && input.evidenceIds.length > 0;

  if (
    input.outcome === RetestOutcome.PARTIALLY_FIXED ||
    input.outcome === RetestOutcome.NOT_FIXED ||
    input.outcome === RetestOutcome.NOT_TESTED
  ) {
    if (!hasNotes) {
      return Object.freeze({
        ok: false,
        field: 'notes',
        message: `Notes are required when marking a re-test item as ${RETEST_OUTCOME_LABELS[input.outcome].toLowerCase()}.`,
      });
    }
    return Object.freeze({ ok: true });
  }

  if (input.outcome === RetestOutcome.FIXED) {
    if (!hasNotes && !hasEvidence) {
      return Object.freeze({
        ok: false,
        field: 'notes',
        message:
          'Marking a re-test item as fixed requires verification notes or at least one linked evidence file.',
      });
    }
    return Object.freeze({ ok: true });
  }

  return Object.freeze({ ok: true });
}
