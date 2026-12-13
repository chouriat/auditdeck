import { z } from 'zod';

import {
  AuditStatus,
  ItemResult,
  type AuditStatus as AuditStatusType,
  type DeadlineStatus,
  type ItemResult as ItemResultType,
} from './enums.js';
import { deadlineStatus } from './modules.js';
import { type ResolvedProfile, type ResolvedProfileField } from './profile.js';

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
