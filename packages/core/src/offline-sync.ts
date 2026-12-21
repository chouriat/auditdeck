/**
 * Offline queue rules for the mobile app (PLAN 9.3, FR-37, FR-83).
 *
 * The device records every change to a checklist item as one queued edit of one field, together
 * with the value the device last saw from the server for that field (`baseValue`). When it syncs:
 *
 * 1. edits are coalesced per item: the latest value of each field wins on the device;
 * 2. the device reads the item's current server value and compares, field by field
 *    ({@link planItemSync}). FR-37's rule is "last write wins per field": the queued value is the
 *    later write, so it is sent; when the server value moved since the device last saw it, the
 *    overwrite is reported as a conflict so the auditor can see it (the server's activity feed
 *    records both writes);
 * 3. a field whose queued value already equals the server value is not sent.
 *
 * Pure TypeScript: no React Native, SQLite or fetch here (NFR-3).
 */
import type { ItemResult } from './enums.js';

export type SyncedItemField = 'result' | 'notes';

export interface ItemFieldValues {
  readonly result: ItemResult;
  readonly notes: string | null;
}

export type ItemFieldValue<F extends SyncedItemField> = ItemFieldValues[F];

export interface QueuedItemEdit {
  /** Monotonic queue sequence number; later edits have larger numbers. */
  readonly seq: number;
  readonly auditId: string;
  readonly itemId: string;
  readonly field: SyncedItemField;
  readonly value: ItemResult | string | null;
  /** The server value of this field when the device made the edit. */
  readonly baseValue: ItemResult | string | null;
  /** ISO time the auditor made the edit on the device. */
  readonly editedAt: string;
}

export interface CoalescedItemEdit {
  readonly auditId: string;
  readonly itemId: string;
  /** Latest queued value per field. */
  readonly values: Partial<Record<SyncedItemField, ItemResult | string | null>>;
  /** Server value per field as the device first saw it, before any queued edit. */
  readonly baseValues: Partial<Record<SyncedItemField, ItemResult | string | null>>;
  readonly lastEditedAt: string;
  /** Every queue entry folded into this edit, so all can be removed once it is sent. */
  readonly seqs: readonly number[];
}

/**
 * Folds the queue into one pending change per item, keeping queue order between items.
 */
export function coalesceItemEdits(edits: readonly QueuedItemEdit[]): CoalescedItemEdit[] {
  const ordered = [...edits].sort((a, b) => a.seq - b.seq);
  const byItem = new Map<
    string,
    {
      auditId: string;
      itemId: string;
      values: Partial<Record<SyncedItemField, ItemResult | string | null>>;
      baseValues: Partial<Record<SyncedItemField, ItemResult | string | null>>;
      lastEditedAt: string;
      seqs: number[];
    }
  >();

  for (const edit of ordered) {
    const key = `${edit.auditId}\u0000${edit.itemId}`;
    let entry = byItem.get(key);
    if (!entry) {
      entry = {
        auditId: edit.auditId,
        itemId: edit.itemId,
        values: {},
        baseValues: {},
        lastEditedAt: edit.editedAt,
        seqs: [],
      };
      byItem.set(key, entry);
    }
    entry.values[edit.field] = edit.value;
    if (!(edit.field in entry.baseValues)) {
      entry.baseValues[edit.field] = edit.baseValue;
    }
    if (edit.editedAt > entry.lastEditedAt) {
      entry.lastEditedAt = edit.editedAt;
    }
    entry.seqs.push(edit.seq);
  }

  return [...byItem.values()];
}

export interface ItemSyncConflict {
  readonly field: SyncedItemField;
  /** What the device last saw before editing. */
  readonly baseValue: ItemResult | string | null;
  /** What someone else wrote on the server in the meantime (overwritten by this sync). */
  readonly serverValue: ItemResult | string | null;
  /** What the device writes. */
  readonly localValue: ItemResult | string | null;
}

export interface ItemSyncPlan {
  /** The PATCH body to send, or `null` when the server already holds every queued value. */
  readonly patch: { result?: ItemResult; notes?: string | null } | null;
  readonly conflicts: readonly ItemSyncConflict[];
}

function normalizeNotes(value: ItemResult | string | null | undefined): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  return value.trim().length === 0 ? null : value;
}

function sameValue(
  field: SyncedItemField,
  a: ItemResult | string | null | undefined,
  b: ItemResult | string | null | undefined,
): boolean {
  if (field === 'notes') {
    return normalizeNotes(a) === normalizeNotes(b);
  }
  return a === b;
}

/**
 * Decides what to send for one coalesced edit given the item's current server values.
 */
export function planItemSync(edit: CoalescedItemEdit, server: ItemFieldValues): ItemSyncPlan {
  const patch: { result?: ItemResult; notes?: string | null } = {};
  const conflicts: ItemSyncConflict[] = [];

  for (const field of ['result', 'notes'] as const) {
    if (!(field in edit.values)) {
      continue;
    }
    const localValue = edit.values[field] ?? null;
    const baseValue = edit.baseValues[field] ?? null;
    const serverValue = server[field];

    if (sameValue(field, localValue, serverValue)) {
      continue;
    }
    if (field === 'result') {
      patch.result = localValue as ItemResult;
    } else {
      patch.notes = normalizeNotes(localValue);
    }
    if (!sameValue(field, baseValue, serverValue)) {
      conflicts.push({ field, baseValue, serverValue, localValue });
    }
  }

  return { patch: Object.keys(patch).length > 0 ? patch : null, conflicts };
}

export type SyncFailureKind =
  /** Network error, timeout, rate limit or server error: keep the entry and try again later. */
  | 'retry'
  /** The session expired or was revoked: keep the entry and ask the auditor to sign in again. */
  | 'reauthenticate'
  /** The server refused the change for good (gone, forbidden, invalid): park it for review. */
  | 'rejected';

/**
 * Classifies a failed sync attempt. `status` is `null` for a network failure.
 */
export function classifySyncFailure(status: number | null): SyncFailureKind {
  if (status === null || status === 408 || status === 425 || status === 429 || status >= 500) {
    return 'retry';
  }
  if (status === 401) {
    return 'reauthenticate';
  }
  return 'rejected';
}

export const SYNC_RETRY_BASE_MS = 5_000;
export const SYNC_RETRY_MAX_MS = 5 * 60_000;

/** Exponential back-off between retries: 5 s, 10 s, 20 s … capped at 5 minutes. */
export function nextSyncRetryDelayMs(attempts: number): number {
  const safeAttempts = Math.max(0, Math.floor(attempts));
  return Math.min(SYNC_RETRY_MAX_MS, SYNC_RETRY_BASE_MS * 2 ** Math.min(safeAttempts, 16));
}

export type SyncIndicatorState = 'saved' | 'saving' | 'offline' | 'needs_attention';

/**
 * The "Saved / Saving / Offline" indicator of FR-37, plus a state for parked changes.
 */
export function syncIndicatorState(input: {
  readonly online: boolean;
  readonly pendingCount: number;
  readonly syncing: boolean;
  readonly rejectedCount: number;
}): SyncIndicatorState {
  if (input.rejectedCount > 0) {
    return 'needs_attention';
  }
  if (input.pendingCount === 0) {
    return 'saved';
  }
  if (!input.online) {
    return 'offline';
  }
  return input.syncing ? 'saving' : 'offline';
}
