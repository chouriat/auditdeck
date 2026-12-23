import { z } from 'zod';

import { ActivityAction } from './activity.js';
import {
  AuditStatus,
  FindingClassificationValues,
  FindingStatus,
  ItemResult,
  type AuditStatus as AuditStatusType,
  type DeadlineStatus,
  type FindingClassification,
  type FindingStatus as FindingStatusType,
  type ItemResult as ItemResultType,
  type RiskLevel as RiskLevelType,
  type Role as RoleType,
} from './enums.js';
import { deadlineStatus } from './modules.js';
import { AUDITOR_EXECUTION_ROLES, LEAD_ONLY_ROLES } from './permissions.js';
import { type ResolvedProfile, type ResolvedProfileField } from './profile.js';
import { RETEST_OUTCOME_LABELS, SENTENCE_FINDING_STATUS_LABELS } from './retest.js';
import { riskLevel, riskScore, severityToLikelihoodImpact } from './risk.js';
import { type FindingLocation, type TemplateContent } from './schemas.js';
import { ALLOWED_AUDIT_TRANSITIONS } from './status.js';

export const WorkspaceItemFilterValues = [
  'ALL',
  'NOT_STARTED',
  'FAILED',
  'NEEDS_REVIEW',
  'ASSIGNED_TO_ME',
] as const;

export const WorkspaceItemFilterSchema = z.enum(WorkspaceItemFilterValues);
export type WorkspaceItemFilter = z.infer<typeof WorkspaceItemFilterSchema>;
export const WorkspaceItemFilter = WorkspaceItemFilterSchema.enum;

export interface WorkspaceFilterableItem {
  readonly id: string;
  readonly result: ItemResultType;
  readonly testedBy?: { readonly id: string } | null;
}

export interface WorkspaceFilterContext {
  readonly currentUserId: string;
  readonly isAssignedToAudit: boolean;
}

export function matchesWorkspaceItemFilter(
  item: WorkspaceFilterableItem,
  filter: WorkspaceItemFilter,
  ctx: WorkspaceFilterContext,
): boolean {
  switch (filter) {
    case WorkspaceItemFilter.ALL:
      return true;
    case WorkspaceItemFilter.NOT_STARTED:
      return item.result === ItemResult.NOT_STARTED;
    case WorkspaceItemFilter.FAILED:
      return item.result === ItemResult.FAIL;
    case WorkspaceItemFilter.NEEDS_REVIEW:
      return item.result === ItemResult.NEEDS_REVIEW;
    case WorkspaceItemFilter.ASSIGNED_TO_ME:
      return (
        ctx.isAssignedToAudit ||
        (ctx.currentUserId.length > 0 && item.testedBy?.id === ctx.currentUserId)
      );
    default: {
      const exhaustive: never = filter;
      throw new RangeError(`Unknown workspace item filter: ${String(exhaustive)}`);
    }
  }
}

export function filterWorkspaceItems<T extends WorkspaceFilterableItem>(
  items: readonly T[],
  filter: WorkspaceItemFilter,
  ctx: WorkspaceFilterContext,
): readonly T[] {
  if (filter === WorkspaceItemFilter.ALL) {
    return Object.freeze([...items]);
  }
  return Object.freeze(items.filter((item) => matchesWorkspaceItemFilter(item, filter, ctx)));
}

export function countWorkspaceFilterMatches(
  items: readonly WorkspaceFilterableItem[],
  ctx: WorkspaceFilterContext,
): Readonly<Record<WorkspaceItemFilter, number>> {
  let notStarted = 0;
  let failed = 0;
  let needsReview = 0;
  let assignedToMe = 0;

  for (const item of items) {
    if (item.result === ItemResult.NOT_STARTED) {
      notStarted += 1;
    } else if (item.result === ItemResult.FAIL) {
      failed += 1;
    } else if (item.result === ItemResult.NEEDS_REVIEW) {
      needsReview += 1;
    }
    if (matchesWorkspaceItemFilter(item, WorkspaceItemFilter.ASSIGNED_TO_ME, ctx)) {
      assignedToMe += 1;
    }
  }

  return Object.freeze({
    ALL: items.length,
    NOT_STARTED: notStarted,
    FAILED: failed,
    NEEDS_REVIEW: needsReview,
    ASSIGNED_TO_ME: assignedToMe,
  });
}

/**
 * Audits allow checklist item result and notes updates while in `DRAFT`, `IN_PROGRESS`, or
 * `IN_REVIEW`. Once `PUBLISHED`, `CLOSED`, or `ARCHIVED`, checklist items are frozen.
 */
export function isAuditChecklistEditable(status: AuditStatusType): boolean {
  return (
    status === AuditStatus.DRAFT ||
    status === AuditStatus.IN_PROGRESS ||
    status === AuditStatus.IN_REVIEW
  );
}

/**
 * Lists the next `AuditStatus` transitions reachable from `currentStatus` that `actorRole`
 * has role permission to trigger (SPEC FR-31 & PLAN 4.5).
 *
 * Preconditions (`publishBlockers`, engagement authorization, profile fields) are evaluated
 * separately so Lead Auditors and Owners still see the "Publish audit" action alongside any
 * active blockers, while Auditors never see `PUBLISHED` / `CLOSED` / `ARCHIVED`.
 */
export function getPermittedNextAuditStatuses(
  currentStatus: AuditStatusType,
  actorRole: RoleType,
): readonly AuditStatusType[] {
  if (!Object.hasOwn(ALLOWED_AUDIT_TRANSITIONS, currentStatus)) {
    return Object.freeze([]);
  }
  const candidates = ALLOWED_AUDIT_TRANSITIONS[currentStatus];
  const filtered = candidates.filter((targetStatus) => {
    if (
      targetStatus === AuditStatus.PUBLISHED ||
      targetStatus === AuditStatus.CLOSED ||
      targetStatus === AuditStatus.ARCHIVED
    ) {
      return LEAD_ONLY_ROLES.includes(actorRole);
    }
    return AUDITOR_EXECUTION_ROLES.includes(actorRole);
  });
  return Object.freeze(filtered);
}

export interface WorkspaceKeyInput {
  readonly key: string;
  readonly isEditableTarget?: boolean;
  readonly metaKey?: boolean;
  readonly ctrlKey?: boolean;
  readonly altKey?: boolean;
}

export type WorkspaceKeyAction =
  | { readonly kind: 'set_result'; readonly result: ItemResultType }
  | { readonly kind: 'navigate'; readonly direction: 'next' | 'prev' };

/**
 * Resolves single-key workspace shortcuts (PLAN 4.2):
 * - `P` -> `PASS`
 * - `F` -> `FAIL`
 * - `R` -> `PARTIAL`
 * - `N` -> `NA`
 * - `J` / `K` -> `next` / `prev` item
 *
 * Suppressed when focus is inside an editable form control or when `Meta` / `Ctrl` / `Alt` is held.
 */
export function resolveWorkspaceKeyAction(event: WorkspaceKeyInput): WorkspaceKeyAction | null {
  if (
    event.isEditableTarget === true ||
    event.metaKey === true ||
    event.ctrlKey === true ||
    event.altKey === true
  ) {
    return null;
  }

  if (typeof event.key !== 'string' || event.key.length !== 1) {
    return null;
  }

  switch (event.key.toLowerCase()) {
    case 'p':
      return Object.freeze({ kind: 'set_result', result: ItemResult.PASS });
    case 'f':
      return Object.freeze({ kind: 'set_result', result: ItemResult.FAIL });
    case 'r':
      return Object.freeze({ kind: 'set_result', result: ItemResult.PARTIAL });
    case 'n':
      return Object.freeze({ kind: 'set_result', result: ItemResult.NA });
    case 'j':
      return Object.freeze({ kind: 'navigate', direction: 'next' });
    case 'k':
      return Object.freeze({ kind: 'navigate', direction: 'prev' });
    default:
      return null;
  }
}

export function selectAdjacentItemId(
  visibleItemIds: readonly string[],
  currentItemId: string | null,
  direction: 'next' | 'prev',
): string | null {
  if (visibleItemIds.length === 0) {
    return null;
  }
  if (currentItemId === null) {
    return visibleItemIds[0]!;
  }
  const currentIndex = visibleItemIds.indexOf(currentItemId);
  if (currentIndex === -1) {
    return visibleItemIds[0]!;
  }
  if (direction === 'next') {
    const nextIndex = Math.min(visibleItemIds.length - 1, currentIndex + 1);
    return visibleItemIds[nextIndex]!;
  }
  const prevIndex = Math.max(0, currentIndex - 1);
  return visibleItemIds[prevIndex]!;
}

export interface QueuedItemPatch {
  readonly result?: ItemResultType;
  readonly notes?: string | null;
}

export interface ItemPatchQueueEntry {
  readonly itemId: string;
  readonly patch: QueuedItemPatch;
}

/**
 * Enqueues or coalesces a per-field item patch in the offline/retry queue (SPEC FR-37 & PLAN 4.2).
 * Merging per field (`result` vs `notes`) preserves last-write-wins per field without clobbering
 * an unsent change on the other field of the same item.
 */
export function enqueueItemPatch(
  queue: readonly ItemPatchQueueEntry[],
  itemId: string,
  incomingPatch: QueuedItemPatch,
): readonly ItemPatchQueueEntry[] {
  const hasResult = Object.hasOwn(incomingPatch, 'result') && incomingPatch.result !== undefined;
  const hasNotes = Object.hasOwn(incomingPatch, 'notes') && incomingPatch.notes !== undefined;
  if (!hasResult && !hasNotes) {
    return queue;
  }

  let matched = false;
  const updated = queue.map((entry) => {
    if (entry.itemId !== itemId) {
      return entry;
    }
    matched = true;
    const mergedPatch: QueuedItemPatch = Object.freeze({
      ...(entry.patch.result !== undefined ? { result: entry.patch.result } : {}),
      ...(entry.patch.notes !== undefined ? { notes: entry.patch.notes } : {}),
      ...(hasResult ? { result: incomingPatch.result! } : {}),
      ...(hasNotes ? { notes: incomingPatch.notes! } : {}),
    });
    return Object.freeze({
      itemId,
      patch: mergedPatch,
    });
  });

  if (matched) {
    return Object.freeze(updated);
  }

  const freshPatch: QueuedItemPatch = Object.freeze({
    ...(hasResult ? { result: incomingPatch.result! } : {}),
    ...(hasNotes ? { notes: incomingPatch.notes! } : {}),
  });

  return Object.freeze([...queue, Object.freeze({ itemId, patch: freshPatch })]);
}

/**
 * Removes fields from `queue` that were successfully acknowledged by `PATCH /audits/:id/items/:itemId`.
 * If the user typed a newer value for a field while the request was in flight, the newer value stays queued.
 */
export function removeDeliveredItemPatch(
  queue: readonly ItemPatchQueueEntry[],
  itemId: string,
  deliveredPatch: QueuedItemPatch,
): readonly ItemPatchQueueEntry[] {
  const remaining: ItemPatchQueueEntry[] = [];

  for (const entry of queue) {
    if (entry.itemId !== itemId) {
      remaining.push(entry);
      continue;
    }

    const keepResult =
      entry.patch.result !== undefined &&
      (!Object.hasOwn(deliveredPatch, 'result') || deliveredPatch.result !== entry.patch.result);
    const keepNotes =
      entry.patch.notes !== undefined &&
      (!Object.hasOwn(deliveredPatch, 'notes') || deliveredPatch.notes !== entry.patch.notes);

    if (keepResult || keepNotes) {
      remaining.push(
        Object.freeze({
          itemId,
          patch: Object.freeze({
            ...(keepResult ? { result: entry.patch.result! } : {}),
            ...(keepNotes ? { notes: entry.patch.notes! } : {}),
          }),
        }),
      );
    }
  }

  return Object.freeze(remaining);
}

export interface ProfileDeadlineInfo {
  readonly deadline: string;
  readonly status: DeadlineStatus;
}

function readDetailValueForField(
  field: ResolvedProfileField,
  partyDetails: Readonly<Record<string, unknown>>,
  objectiveDetails: Readonly<Record<string, unknown>>,
): unknown {
  if (field.source.kind === 'party') {
    return Object.hasOwn(partyDetails, field.key) ? partyDetails[field.key] : undefined;
  }
  const objKey = field.source.objective;
  if (Object.hasOwn(objectiveDetails, objKey)) {
    const bucket = objectiveDetails[objKey];
    if (typeof bucket === 'object' && bucket !== null && !Array.isArray(bucket)) {
      const record = bucket as Readonly<Record<string, unknown>>;
      if (Object.hasOwn(record, field.key)) {
        return record[field.key];
      }
    }
  }
  return Object.hasOwn(objectiveDetails, field.key) ? objectiveDetails[field.key] : undefined;
}

/**
 * Extracts an audit's completion deadline and UTC `DeadlineStatus` strictly from the resolved
 * profile's field definitions (SPEC §9.5 & FR-101, avoiding hardcoded party/objective checks).
 */
export function extractProfileDeadlineInfo(
  profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'>,
  partyDetails: Readonly<Record<string, unknown>>,
  objectiveDetails: Readonly<Record<string, unknown>>,
  now: Date = new Date(),
): ProfileDeadlineInfo | null {
  const allFields = [...profile.requiredFields, ...profile.optionalFields];
  const deadlineField = allFields.find(
    (field) => field.key === 'deadline' && field.type === 'date',
  );
  if (!deadlineField) {
    return null;
  }

  const raw = readDetailValueForField(deadlineField, partyDetails, objectiveDetails);
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return null;
  }

  const trimmed = raw.trim();
  try {
    const status = deadlineStatus(trimmed, now);
    return Object.freeze({
      deadline: trimmed,
      status,
    });
  } catch {
    return null;
  }
}

// ---- Custom audit item target-area resolution & activity formatting (Task 4.3 / FR-35, FR-36) ----

export type ResolvedCustomItemTargetArea =
  | {
      readonly ok: true;
      readonly templateKey: string;
      readonly areaKey: string;
    }
  | {
      readonly ok: false;
      readonly field: 'templateKey' | 'areaKey';
      readonly message: string;
    };

/**
 * Validates that a custom audit item targets an actual `(templateKey, areaKey)` present in the
 * audit's attached templates (FR-35). When `templateKey` is omitted/null and `areaKey` belongs
 * uniquely to one attached template, auto-resolves that `templateKey`.
 */
export function resolveCustomItemTargetArea(
  templates: readonly Pick<TemplateContent, 'key' | 'areas'>[],
  input: {
    readonly templateKey?: string | null | undefined;
    readonly areaKey: string;
  },
): ResolvedCustomItemTargetArea {
  const cleanAreaKey = input.areaKey.trim();
  const explicitTemplateKey =
    typeof input.templateKey === 'string' && input.templateKey.trim().length > 0
      ? input.templateKey.trim()
      : null;

  if (explicitTemplateKey !== null) {
    const matchingTemplate = templates.find((tpl) => tpl.key === explicitTemplateKey);
    if (!matchingTemplate) {
      return Object.freeze({
        ok: false,
        field: 'templateKey',
        message: `Template "${explicitTemplateKey}" is not attached to this audit`,
      });
    }
    const matchingArea = matchingTemplate.areas.find((area) => area.key === cleanAreaKey);
    if (!matchingArea) {
      return Object.freeze({
        ok: false,
        field: 'areaKey',
        message: `Area "${cleanAreaKey}" does not exist in template "${explicitTemplateKey}"`,
      });
    }
    return Object.freeze({
      ok: true,
      templateKey: matchingTemplate.key,
      areaKey: matchingArea.key,
    });
  }

  const owningTemplates = templates.filter((tpl) =>
    tpl.areas.some((area) => area.key === cleanAreaKey),
  );
  if (owningTemplates.length === 0) {
    return Object.freeze({
      ok: false,
      field: 'areaKey',
      message: `Area "${cleanAreaKey}" does not exist in any template attached to this audit`,
    });
  }
  if (owningTemplates.length > 1) {
    return Object.freeze({
      ok: false,
      field: 'templateKey',
      message: `Area "${cleanAreaKey}" exists in multiple attached templates; specify templateKey`,
    });
  }

  return Object.freeze({
    ok: true,
    templateKey: owningTemplates[0]!.key,
    areaKey: cleanAreaKey,
  });
}

export interface AuditActivityDescriptorInput {
  readonly action: string;
  readonly entityType: string;
  readonly actorName?: string | null;
  readonly meta?: Readonly<Record<string, unknown>> | null;
}

function readMetaString(
  meta: Readonly<Record<string, unknown>> | null | undefined,
  key: string,
): string | null {
  if (!meta || !Object.hasOwn(meta, key)) {
    return null;
  }
  const val = meta[key];
  return typeof val === 'string' && val.trim().length > 0 ? val.trim() : null;
}

function readMetaStringList(
  meta: Readonly<Record<string, unknown>> | null | undefined,
  key: string,
): readonly string[] {
  if (!meta || !Object.hasOwn(meta, key)) {
    return [];
  }
  const val = meta[key];
  if (!Array.isArray(val)) {
    return [];
  }
  return val.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
}

/**
 * Produces a concise, plain-text description for an audit activity feed entry (SPEC FR-36).
 */
export function describeAuditActivityEntry(entry: AuditActivityDescriptorInput): string {
  const actorLabel =
    typeof entry.actorName === 'string' && entry.actorName.trim().length > 0
      ? entry.actorName.trim()
      : 'System';
  const meta = entry.meta ?? null;
  const itemKey = readMetaString(meta, 'itemKey');
  const areaKey = readMetaString(meta, 'areaKey');

  switch (entry.action) {
    case ActivityAction.AUDIT_CREATED:
      return `${actorLabel} created the audit`;

    case ActivityAction.AUDIT_UPDATED: {
      const updatedFields = readMetaStringList(meta, 'updatedFields');
      if (updatedFields.includes('authorization') && updatedFields.length === 1) {
        return `${actorLabel} recorded engagement authorization`;
      }
      if (
        meta !== null &&
        Object.hasOwn(meta, 'recordedIndependenceDeclaration') &&
        meta.recordedIndependenceDeclaration === true
      ) {
        return `${actorLabel} recorded independence declaration`;
      }
      if (
        meta !== null &&
        Object.hasOwn(meta, 'signatureCleared') &&
        meta.signatureCleared === true
      ) {
        return `${actorLabel} updated engagement terms and cleared the rules of engagement signature`;
      }
      if (
        meta !== null &&
        Object.hasOwn(meta, 'signatureReplaced') &&
        meta.signatureReplaced === true
      ) {
        return `${actorLabel} updated engagement terms with a newly signed rules of engagement document`;
      }
      if (
        meta !== null &&
        Object.hasOwn(meta, 'signedRulesOfEngagement') &&
        meta.signedRulesOfEngagement === true
      ) {
        return `${actorLabel} signed rules of engagement`;
      }
      return `${actorLabel} updated audit settings`;
    }

    case ActivityAction.AUDIT_OPINION_RECORDED: {
      const opinionValue = readMetaString(meta, 'opinion');
      return opinionValue
        ? `${actorLabel} recorded external audit opinion ${opinionValue}`
        : `${actorLabel} recorded external audit opinion`;
    }

    case ActivityAction.AUDIT_STATUS_CHANGED: {
      const fromStatus = readMetaString(meta, 'fromStatus');
      const toStatus = readMetaString(meta, 'toStatus') ?? readMetaString(meta, 'status');
      if (fromStatus && toStatus) {
        return `${actorLabel} changed audit status from ${fromStatus} to ${toStatus}`;
      }
      return toStatus
        ? `${actorLabel} changed audit status to ${toStatus}`
        : `${actorLabel} updated audit status`;
    }

    case ActivityAction.AUDIT_ASSIGNED:
      return `${actorLabel} updated audit assignees`;

    case ActivityAction.ITEM_RESULT_UPDATED: {
      const updatedFields = readMetaStringList(meta, 'updatedFields');
      const nextResult = readMetaString(meta, 'result');
      const prevResult = readMetaString(meta, 'previousResult');
      const targetLabel = itemKey ? `item ${itemKey}` : 'checklist item';
      const hasResult = updatedFields.includes('result') || nextResult !== null;
      const hasNotes = updatedFields.includes('notes');

      if (hasResult && nextResult) {
        const transitionText =
          prevResult && prevResult !== nextResult
            ? `${nextResult} (was ${prevResult})`
            : nextResult;
        return hasNotes
          ? `${actorLabel} marked ${targetLabel} as ${transitionText} and updated notes`
          : `${actorLabel} marked ${targetLabel} as ${transitionText}`;
      }
      if (hasNotes) {
        const notesCleared =
          meta !== null && Object.hasOwn(meta, 'notesCleared') && meta.notesCleared === true;
        return notesCleared
          ? `${actorLabel} cleared notes on ${targetLabel}`
          : `${actorLabel} updated notes on ${targetLabel}`;
      }
      return `${actorLabel} updated ${targetLabel}`;
    }

    case ActivityAction.ITEM_CUSTOM_CREATED: {
      if (itemKey && areaKey) {
        return `${actorLabel} added custom item ${itemKey} in area ${areaKey}`;
      }
      return itemKey
        ? `${actorLabel} added custom item ${itemKey}`
        : `${actorLabel} added a custom checklist item`;
    }

    case ActivityAction.COMMENT_CREATED: {
      const findingCode = readMetaString(meta, 'findingCode');
      if (itemKey) {
        return `${actorLabel} commented on item ${itemKey}`;
      }
      if (findingCode) {
        return `${actorLabel} commented on finding ${findingCode}`;
      }
      return `${actorLabel} posted a comment`;
    }

    case ActivityAction.FINDING_CREATED: {
      const code = readMetaString(meta, 'code');
      return code ? `${actorLabel} created finding ${code}` : `${actorLabel} created a finding`;
    }

    case ActivityAction.FINDING_UPDATED: {
      const code = readMetaString(meta, 'code');
      return code ? `${actorLabel} updated finding ${code}` : `${actorLabel} updated a finding`;
    }

    case ActivityAction.FINDING_DELETED: {
      const code = readMetaString(meta, 'code');
      return code ? `${actorLabel} deleted finding ${code}` : `${actorLabel} deleted a finding`;
    }

    case ActivityAction.FINDING_VERIFIED: {
      const code = readMetaString(meta, 'code');
      const hasNote = meta !== null && Object.hasOwn(meta, 'hasNote') && meta.hasNote === true;
      if (code) {
        return hasNote
          ? `${actorLabel} manually verified finding ${code} with a verification note`
          : `${actorLabel} manually verified finding ${code}`;
      }
      return hasNote
        ? `${actorLabel} manually verified a finding with a verification note`
        : `${actorLabel} manually verified a finding`;
    }

    case ActivityAction.FINDING_RETESTED: {
      const code = readMetaString(meta, 'code');
      const oldStatus = readMetaString(meta, 'oldStatus');
      const newStatus = readMetaString(meta, 'newStatus');
      const outcome = readMetaString(meta, 'outcome');
      const oldStatusLabel =
        oldStatus && Object.hasOwn(SENTENCE_FINDING_STATUS_LABELS, oldStatus)
          ? SENTENCE_FINDING_STATUS_LABELS[oldStatus as keyof typeof SENTENCE_FINDING_STATUS_LABELS]
          : oldStatus;
      const newStatusLabel =
        newStatus && Object.hasOwn(SENTENCE_FINDING_STATUS_LABELS, newStatus)
          ? SENTENCE_FINDING_STATUS_LABELS[newStatus as keyof typeof SENTENCE_FINDING_STATUS_LABELS]
          : newStatus;
      const outcomeLabel =
        outcome && Object.hasOwn(RETEST_OUTCOME_LABELS, outcome)
          ? RETEST_OUTCOME_LABELS[outcome as keyof typeof RETEST_OUTCOME_LABELS]
          : outcome;
      if (code && oldStatusLabel && newStatusLabel) {
        return outcomeLabel
          ? `${actorLabel} updated finding ${code} from ${oldStatusLabel} to ${newStatusLabel} via re-test (${outcomeLabel})`
          : `${actorLabel} updated finding ${code} from ${oldStatusLabel} to ${newStatusLabel} via re-test`;
      }
      return code
        ? `${actorLabel} updated finding ${code} via re-test`
        : `${actorLabel} updated a finding via re-test`;
    }

    case ActivityAction.RETEST_ITEM_UPDATED: {
      const code = readMetaString(meta, 'code');
      const outcome = readMetaString(meta, 'outcome');
      const outcomeLabel =
        outcome && Object.hasOwn(RETEST_OUTCOME_LABELS, outcome)
          ? RETEST_OUTCOME_LABELS[outcome as keyof typeof RETEST_OUTCOME_LABELS]
          : outcome;
      if (code && outcomeLabel) {
        return `${actorLabel} recorded re-test outcome ${outcomeLabel} for ${code}`;
      }
      return code
        ? `${actorLabel} updated re-test item ${code}`
        : `${actorLabel} updated a re-test item`;
    }

    case ActivityAction.ACTION_CREATED: {
      const title = readMetaString(meta, 'title');
      return title
        ? `${actorLabel} created remediation action "${title}"`
        : `${actorLabel} created a remediation action`;
    }

    case ActivityAction.ACTION_UPDATED: {
      const title = readMetaString(meta, 'title');
      const status = readMetaString(meta, 'status');
      const updatedFields = readMetaStringList(meta, 'updatedFields');
      if (updatedFields.length === 1 && updatedFields[0] === 'status' && status) {
        return title
          ? `${actorLabel} updated action "${title}" status to ${status}`
          : `${actorLabel} updated remediation action status to ${status}`;
      }
      return title
        ? `${actorLabel} updated remediation action "${title}"`
        : `${actorLabel} updated a remediation action`;
    }

    case ActivityAction.ACTION_DELETED: {
      const title = readMetaString(meta, 'title');
      return title
        ? `${actorLabel} deleted remediation action "${title}"`
        : `${actorLabel} deleted a remediation action`;
    }

    case ActivityAction.ACTION_GENERATED: {
      const createdCount =
        meta !== null &&
        Object.hasOwn(meta, 'createdCount') &&
        typeof meta.createdCount === 'number' &&
        Number.isInteger(meta.createdCount)
          ? meta.createdCount
          : null;
      if (createdCount !== null) {
        return createdCount === 1
          ? `${actorLabel} generated 1 draft remediation action from open findings`
          : `${actorLabel} generated ${createdCount} draft remediation actions from open findings`;
      }
      return `${actorLabel} generated draft remediation actions from open findings`;
    }

    case ActivityAction.EVIDENCE_UPLOADED: {
      const fileName = readMetaString(meta, 'fileName');
      const findingCode = readMetaString(meta, 'findingCode');
      if (fileName && itemKey) {
        return `${actorLabel} uploaded evidence ${fileName} on item ${itemKey}`;
      }
      if (fileName && findingCode) {
        return `${actorLabel} uploaded evidence ${fileName} on finding ${findingCode}`;
      }
      return fileName
        ? `${actorLabel} uploaded evidence ${fileName}`
        : `${actorLabel} uploaded evidence`;
    }

    case ActivityAction.EVIDENCE_UPDATED: {
      const fileName = readMetaString(meta, 'fileName');
      if (meta !== null && Object.hasOwn(meta, 'internalOnly')) {
        const visibilityLabel =
          meta.internalOnly === true ? 'internal-only' : 'shared with external viewers';
        return fileName
          ? `${actorLabel} marked evidence ${fileName} as ${visibilityLabel}`
          : `${actorLabel} marked evidence as ${visibilityLabel}`;
      }
      return fileName
        ? `${actorLabel} updated evidence ${fileName}`
        : `${actorLabel} updated evidence`;
    }

    case ActivityAction.EVIDENCE_DOWNLOADED: {
      const fileName = readMetaString(meta, 'fileName');
      return fileName
        ? `${actorLabel} downloaded evidence ${fileName}`
        : `${actorLabel} downloaded evidence`;
    }

    case ActivityAction.REPORT_PUBLISHED:
      return `${actorLabel} published the audit report`;

    case ActivityAction.SHARE_LINK_CREATED: {
      const expiresAt = readMetaString(meta, 'expiresAt');
      return expiresAt
        ? `${actorLabel} created an expiring report share link (expires ${expiresAt.slice(0, 10)})`
        : `${actorLabel} created an expiring report share link`;
    }

    case ActivityAction.SHARE_LINK_REVOKED:
      return `${actorLabel} revoked a report share link`;

    case ActivityAction.AUDIT_VIEWERS_UPDATED: {
      const viewerCount =
        meta !== null &&
        Object.hasOwn(meta, 'viewerCount') &&
        typeof meta.viewerCount === 'number' &&
        Number.isInteger(meta.viewerCount)
          ? meta.viewerCount
          : null;
      if (viewerCount !== null) {
        if (viewerCount === 0) {
          return `${actorLabel} removed all Viewer access from the published report`;
        }
        return viewerCount === 1
          ? `${actorLabel} shared the published report with 1 Viewer member`
          : `${actorLabel} shared the published report with ${viewerCount} Viewer members`;
      }
      return `${actorLabel} updated Viewer access on the published report`;
    }

    case ActivityAction.FOLLOW_UP_UPDATED: {
      const kind = readMetaString(meta, 'kind');
      const dueDate = readMetaString(meta, 'dueDate');
      const kindLabel =
        kind === 'RETEST'
          ? 're-test follow-up'
          : kind === 'PERIODIC'
            ? 'periodic re-audit'
            : 'follow-up';
      return dueDate
        ? `${actorLabel} updated ${kindLabel} due date to ${dueDate.slice(0, 10)}`
        : `${actorLabel} updated ${kindLabel} due date`;
    }

    case ActivityAction.FRAMEWORK_IMPORTED: {
      const key = readMetaString(meta, 'key');
      return key
        ? `${actorLabel} imported compliance framework ${key}`
        : `${actorLabel} imported a compliance framework`;
    }

    case ActivityAction.CONTROL_STATUS_OVERRIDDEN: {
      const controlRef = readMetaString(meta, 'controlRef');
      const overrideStatus = readMetaString(meta, 'overrideStatus');
      const derivedStatus = readMetaString(meta, 'derivedStatus');
      const overrideCleared =
        meta !== null && Object.hasOwn(meta, 'overrideCleared') && meta.overrideCleared === true;
      if (overrideCleared) {
        if (controlRef && derivedStatus) {
          return `${actorLabel} cleared manual override on control ${controlRef} (reverted to ${derivedStatus})`;
        }
        return controlRef
          ? `${actorLabel} cleared manual override on control ${controlRef}`
          : `${actorLabel} cleared a control status override`;
      }
      if (controlRef && overrideStatus) {
        return `${actorLabel} overrode control ${controlRef} status to ${overrideStatus}`;
      }
      return controlRef
        ? `${actorLabel} overrode control ${controlRef} status`
        : `${actorLabel} overrode a control status`;
    }

    case ActivityAction.AUDIT_RESPONDER_INVITED:
      return `${actorLabel} invited an auditee responder to this audit`;

    case ActivityAction.AUDIT_RESPONDER_ADDED: {
      const responderName = readMetaString(meta, 'responderName');
      return responderName
        ? `${actorLabel} added auditee responder ${responderName} to this audit`
        : `${actorLabel} added an auditee responder to this audit`;
    }

    case ActivityAction.AUDIT_RESPONDER_REMOVED:
      return `${actorLabel} removed an auditee responder from this audit`;

    case ActivityAction.EVIDENCE_REQUEST_CREATED: {
      const title = readMetaString(meta, 'title');
      return title
        ? `${actorLabel} created evidence request "${title}"`
        : `${actorLabel} created an evidence request`;
    }

    case ActivityAction.EVIDENCE_REQUEST_UPDATED: {
      const title = readMetaString(meta, 'title');
      const status = readMetaString(meta, 'status');
      if (title && status) {
        return `${actorLabel} updated evidence request "${title}" (${status})`;
      }
      return title
        ? `${actorLabel} updated evidence request "${title}"`
        : `${actorLabel} updated an evidence request`;
    }

    case ActivityAction.EVIDENCE_REQUEST_RESPONDED: {
      const title = readMetaString(meta, 'title');
      return title
        ? `${actorLabel} submitted requested evidence for "${title}"`
        : `${actorLabel} submitted requested evidence`;
    }

    case ActivityAction.CAP_SUBMITTED: {
      const findingCode = readMetaString(meta, 'findingCode');
      return findingCode
        ? `${actorLabel} submitted a corrective action plan for ${findingCode}`
        : `${actorLabel} submitted a corrective action plan`;
    }

    case ActivityAction.CAP_DECIDED: {
      const findingCode = readMetaString(meta, 'findingCode');
      const decision = readMetaString(meta, 'decision');
      const verb =
        decision === 'ACCEPTED' ? 'accepted' : decision === 'REJECTED' ? 'rejected' : 'decided on';
      return findingCode
        ? `${actorLabel} ${verb} corrective action plan for ${findingCode}`
        : `${actorLabel} ${verb} a corrective action plan`;
    }

    case ActivityAction.ATTACK_STEP_CREATED: {
      const order =
        meta !== null &&
        Object.hasOwn(meta, 'order') &&
        typeof meta.order === 'number' &&
        Number.isInteger(meta.order)
          ? meta.order
          : null;
      return order !== null
        ? `${actorLabel} added attack narrative step #${order}`
        : `${actorLabel} added an attack narrative step`;
    }

    case ActivityAction.ATTACK_STEP_UPDATED: {
      const order =
        meta !== null &&
        Object.hasOwn(meta, 'order') &&
        typeof meta.order === 'number' &&
        Number.isInteger(meta.order)
          ? meta.order
          : null;
      const reordered =
        meta !== null && Object.hasOwn(meta, 'reordered') && meta.reordered === true;
      if (reordered && order !== null) {
        return `${actorLabel} moved attack narrative step to #${order}`;
      }
      return order !== null
        ? `${actorLabel} updated attack narrative step #${order}`
        : `${actorLabel} updated an attack narrative step`;
    }

    case ActivityAction.ATTACK_STEP_DELETED: {
      const order =
        meta !== null &&
        Object.hasOwn(meta, 'order') &&
        typeof meta.order === 'number' &&
        Number.isInteger(meta.order)
          ? meta.order
          : null;
      return order !== null
        ? `${actorLabel} removed attack narrative step #${order}`
        : `${actorLabel} removed an attack narrative step`;
    }

    case ActivityAction.SE_CAMPAIGN_CREATED: {
      const campaignType = readMetaString(meta, 'type');
      return campaignType
        ? `${actorLabel} created ${campaignType} social engineering campaign`
        : `${actorLabel} created a social engineering campaign`;
    }

    case ActivityAction.SE_CAMPAIGN_UPDATED: {
      const campaignType = readMetaString(meta, 'type');
      const recordedMetrics =
        meta !== null && Object.hasOwn(meta, 'recordedMetrics') && meta.recordedMetrics === true;
      const recordedApproval =
        meta !== null && Object.hasOwn(meta, 'recordedApproval') && meta.recordedApproval === true;
      if (recordedMetrics) {
        return campaignType
          ? `${actorLabel} recorded aggregate metrics for ${campaignType} campaign`
          : `${actorLabel} recorded aggregate social engineering metrics`;
      }
      if (recordedApproval) {
        return campaignType
          ? `${actorLabel} recorded written approval for ${campaignType} campaign`
          : `${actorLabel} recorded social engineering campaign approval`;
      }
      return campaignType
        ? `${actorLabel} updated ${campaignType} social engineering campaign`
        : `${actorLabel} updated a social engineering campaign`;
    }

    case ActivityAction.SE_CAMPAIGN_DELETED: {
      const campaignType = readMetaString(meta, 'type');
      return campaignType
        ? `${actorLabel} deleted ${campaignType} social engineering campaign`
        : `${actorLabel} deleted a social engineering campaign`;
    }

    case ActivityAction.ASSET_CREATED: {
      const name = readMetaString(meta, 'name');
      return name ? `${actorLabel} added asset "${name}"` : `${actorLabel} added an asset`;
    }

    case ActivityAction.ASSET_UPDATED: {
      const name = readMetaString(meta, 'name');
      return name ? `${actorLabel} updated asset "${name}"` : `${actorLabel} updated an asset`;
    }

    case ActivityAction.ASSET_DELETED: {
      const name = readMetaString(meta, 'name');
      return name ? `${actorLabel} removed asset "${name}"` : `${actorLabel} removed an asset`;
    }

    case ActivityAction.RISK_CREATED: {
      const code = readMetaString(meta, 'code');
      return code ? `${actorLabel} recorded risk ${code}` : `${actorLabel} recorded a risk entry`;
    }

    case ActivityAction.RISK_UPDATED: {
      const code = readMetaString(meta, 'code');
      const treatment = readMetaString(meta, 'treatment');
      if (code && treatment === 'ACCEPT') {
        return `${actorLabel} accepted risk ${code}`;
      }
      return code ? `${actorLabel} updated risk ${code}` : `${actorLabel} updated a risk entry`;
    }

    case ActivityAction.RISK_DELETED: {
      const code = readMetaString(meta, 'code');
      return code ? `${actorLabel} deleted risk ${code}` : `${actorLabel} deleted a risk entry`;
    }

    case ActivityAction.RISK_ACTIONS_CREATED: {
      const createdCount =
        meta !== null &&
        Object.hasOwn(meta, 'createdCount') &&
        typeof meta.createdCount === 'number' &&
        Number.isInteger(meta.createdCount)
          ? meta.createdCount
          : null;
      if (createdCount !== null) {
        return createdCount === 1
          ? `${actorLabel} created 1 remediation action from mitigated risks`
          : `${actorLabel} created ${createdCount} remediation actions from mitigated risks`;
      }
      return `${actorLabel} created remediation actions from mitigated risks`;
    }
    case ActivityAction.TIMELINE_ENTRY_CREATED: {
      const source = readMetaString(meta, 'source');
      return source
        ? `${actorLabel} added a timeline entry (${source})`
        : `${actorLabel} added a timeline entry`;
    }

    case ActivityAction.TIMELINE_ENTRY_UPDATED:
      return `${actorLabel} updated a timeline entry`;

    case ActivityAction.TIMELINE_ENTRY_DELETED:
      return `${actorLabel} deleted a timeline entry`;

    default:
      return `${actorLabel} recorded ${entry.action} on ${entry.entityType}`;
  }
}

// ---- Draft finding pre-fill from failed/partial checklist item (Task 5.1 / FR-34) ----

export interface FindingPrefillSourceItem {
  readonly id: string;
  readonly areaKey: string;
  readonly itemKey: string;
  readonly title: string;
  readonly notes?: string | null;
  readonly guidance: {
    readonly why: string;
    readonly defaultSeverity: RiskLevelType;
    readonly remediationHint: string;
    readonly references: readonly string[];
  };
}

export interface DraftFindingPrefill {
  readonly title: string;
  readonly description: string;
  readonly areaKey: string;
  readonly linkedItemIds: readonly string[];
  readonly likelihood: 2 | 3 | 4 | 5;
  readonly impact: 2 | 3 | 4 | 5;
  readonly riskScore: number;
  readonly riskLevel: RiskLevelType;
  readonly remediation: string;
  readonly references: readonly string[];
}

/**
 * Pre-fills a draft finding from a failed or partial checklist item using
 * `severityToLikelihoodImpact(defaultSeverity)` (SPEC FR-34, §8.2 & PLAN 5.1:
 * CRITICAL -> 5×5 = 25, HIGH -> 4×4 = 16, MEDIUM -> 3×3 = 9, LOW -> 2×2 = 4).
 */
export function buildDraftFindingFromItem(item: FindingPrefillSourceItem): DraftFindingPrefill {
  const coords = severityToLikelihoodImpact(item.guidance.defaultSeverity);
  const computedScore = riskScore(coords.likelihood, coords.impact);
  const computedLevel = riskLevel(computedScore);
  const cleanTitle = item.title.trim();
  const cleanNotes = typeof item.notes === 'string' ? item.notes.trim() : '';
  const cleanWhy = item.guidance.why.trim();
  const description =
    cleanNotes.length > 0
      ? cleanNotes
      : cleanWhy.length > 0
        ? cleanWhy
        : `Failed check ${item.itemKey.trim()}: ${cleanTitle}`;

  return Object.freeze({
    title: cleanTitle,
    description,
    areaKey: item.areaKey.trim(),
    linkedItemIds: Object.freeze([item.id]),
    likelihood: coords.likelihood,
    impact: coords.impact,
    riskScore: computedScore,
    riskLevel: computedLevel,
    remediation: item.guidance.remediationHint.trim(),
    references: Object.freeze(
      item.guidance.references.map((ref) => ref.trim()).filter((ref) => ref.length > 0),
    ),
  });
}

// ---- Manual verification helpers & claim-change invalidation (Task 5.2 / FR-43) ----

export interface FindingVerificationClaimSnapshot {
  readonly title: string;
  readonly description: string;
  readonly affectedAsset: string | null;
  readonly areaKey: string;
  readonly likelihood: number;
  readonly impact: number;
  readonly stepsToReproduce: string | null;
  readonly affectedLocations?: readonly FindingLocation[] | undefined;
  readonly proofRequest?: string | null | undefined;
  readonly proofResponse?: string | null | undefined;
}

function areFindingLocationsEqual(
  left: readonly FindingLocation[] | undefined,
  right: readonly FindingLocation[] | undefined,
): boolean {
  const a = left ?? [];
  const b = right ?? [];
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i += 1) {
    const locA = a[i]!;
    const locB = b[i]!;
    if (
      locA.url !== locB.url ||
      (locA.method ?? undefined) !== (locB.method ?? undefined) ||
      (locA.parameter ?? undefined) !== (locB.parameter ?? undefined)
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Returns `true` when an update modifies a verified finding's core technical claim, proof, or 5×5
 * risk rating (`title`, `description`, `affectedAsset`, `areaKey`, `likelihood`, `impact`,
 * `stepsToReproduce`, `affectedLocations`, `proofRequest`, or `proofResponse`), invalidating prior
 * manual verification so an altered or escalated finding cannot retain a stale verifier sign-off
 * (`FR-43`, `FR-112`). Workflow updates (`status`, `sharedWithAuditee`, `internalOnly`,
 * `classification`, `remediation`, `references`, `cvssVector`, `cweId`, `linkedItemIds`) preserve
 * manual verification.
 */
export function doesFindingEditInvalidateVerification(
  previous: FindingVerificationClaimSnapshot,
  next: FindingVerificationClaimSnapshot,
): boolean {
  return (
    previous.title !== next.title ||
    previous.description !== next.description ||
    previous.affectedAsset !== next.affectedAsset ||
    previous.areaKey !== next.areaKey ||
    previous.likelihood !== next.likelihood ||
    previous.impact !== next.impact ||
    previous.stepsToReproduce !== next.stepsToReproduce ||
    !areFindingLocationsEqual(previous.affectedLocations, next.affectedLocations) ||
    (previous.proofRequest ?? null) !== (next.proofRequest ?? null) ||
    (previous.proofResponse ?? null) !== (next.proofResponse ?? null)
  );
}

/**
 * Formats an auditor's manual verification note as an internal finding comment body (PLAN 5.2).
 */
export function formatManualVerificationCommentBody(note: string): string {
  return `[Manual verification] ${note.trim()}`;
}

// ---- External audit conformity classification summary (Task 5.4 / FR-95) ----

export interface ClassifiableFindingInput {
  readonly id?: string;
  readonly code?: string;
  readonly status: FindingStatusType;
  readonly classification: FindingClassification | null;
}

export interface FindingClassificationSummary {
  readonly reportableCount: number;
  readonly classifiedCount: number;
  readonly unclassifiedCount: number;
  readonly unclassifiedCodes: readonly string[];
  readonly countsByClassification: Readonly<Record<FindingClassification, number>>;
}

/**
 * Summarizes conformity classification readiness across an audit's findings (`FR-95`, `PLAN 5.4`),
 * ignoring `FALSE_POSITIVE` findings identically to `gates.all_findings_classified`.
 */
export function summarizeFindingClassifications(
  findings: readonly ClassifiableFindingInput[],
): FindingClassificationSummary {
  const counts: Record<FindingClassification, number> = {
    MAJOR_NONCONFORMITY: 0,
    MINOR_NONCONFORMITY: 0,
    OBSERVATION: 0,
    OPPORTUNITY_FOR_IMPROVEMENT: 0,
  };
  let reportableCount = 0;
  let classifiedCount = 0;
  const unclassifiedCodes: string[] = [];

  for (const [idx, finding] of findings.entries()) {
    if (finding.status === FindingStatus.FALSE_POSITIVE) {
      continue;
    }
    reportableCount += 1;
    if (
      finding.classification !== null &&
      (FindingClassificationValues as readonly string[]).includes(finding.classification)
    ) {
      counts[finding.classification] += 1;
      classifiedCount += 1;
    } else {
      const code =
        typeof finding.code === 'string' && finding.code.trim().length > 0
          ? finding.code.trim()
          : `#${idx + 1}`;
      unclassifiedCodes.push(code);
    }
  }

  return Object.freeze({
    reportableCount,
    classifiedCount,
    unclassifiedCount: reportableCount - classifiedCount,
    unclassifiedCodes: Object.freeze(unclassifiedCodes),
    countsByClassification: Object.freeze(counts),
  });
}
