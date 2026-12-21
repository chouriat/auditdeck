/**
 * The device's SQLite store (PLAN 9.3): a read cache of audits and checklist items, the queue of
 * item edits and evidence uploads waiting to sync, and the conflicts the last syncs reported.
 *
 * It talks to a minimal {@link SqlDatabase} interface, which `expo-sqlite`'s `SQLiteDatabase`
 * satisfies on the device and `node:sqlite` satisfies in tests.
 */
import type {
  AuditDetailEnvelopeResponse,
  AuditItemResponse,
  AuditSummaryResponse,
} from '@auditdeck/api-client';
import type { ItemResult, QueuedItemEdit, SyncedItemField } from '@auditdeck/core';

export type SqlValue = string | number | null;

export interface SqlRunResult {
  readonly lastInsertRowId: number;
  readonly changes: number;
}

export interface SqlDatabase {
  execAsync(source: string): Promise<void>;
  runAsync(source: string, params: SqlValue[]): Promise<SqlRunResult>;
  getAllAsync<T>(source: string, params: SqlValue[]): Promise<T[]>;
  getFirstAsync<T>(source: string, params: SqlValue[]): Promise<T | null>;
}

const SCHEMA_VERSION = 1;

const MIGRATIONS: readonly string[] = [
  `
  CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS audits (
    id TEXT PRIMARY KEY NOT NULL,
    summary_json TEXT NOT NULL,
    detail_json TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    fetched_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS items (
    id TEXT PRIMARY KEY NOT NULL,
    audit_id TEXT NOT NULL,
    json TEXT NOT NULL,
    sort_order INTEGER NOT NULL,
    fetched_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS items_audit ON items (audit_id, sort_order);
  CREATE TABLE IF NOT EXISTS item_edits (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    field TEXT NOT NULL CHECK (field IN ('result', 'notes')),
    value TEXT,
    base_value TEXT,
    edited_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    rejected INTEGER NOT NULL DEFAULT 0
  );
  CREATE INDEX IF NOT EXISTS item_edits_item ON item_edits (audit_id, item_id);
  CREATE TABLE IF NOT EXISTS evidence_uploads (
    id TEXT PRIMARY KEY NOT NULL,
    audit_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    file_uri TEXT NOT NULL,
    file_name TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    internal_only INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    rejected INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS conflicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    item_key TEXT NOT NULL,
    item_title TEXT NOT NULL,
    field TEXT NOT NULL,
    base_value TEXT,
    server_value TEXT,
    local_value TEXT,
    synced_at TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
  );
  `,
];

export interface PendingEvidenceUpload {
  readonly id: string;
  readonly auditId: string;
  readonly itemId: string;
  readonly fileUri: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  /** Hidden from Viewers and auditee responders until a lead changes it on the web. */
  readonly internalOnly: boolean;
  readonly createdAt: string;
  readonly attempts: number;
  readonly lastError: string | null;
  readonly rejected: boolean;
}

export interface StoredConflict {
  readonly id: number;
  readonly auditId: string;
  readonly itemId: string;
  readonly itemKey: string;
  readonly itemTitle: string;
  readonly field: SyncedItemField;
  readonly baseValue: string | null;
  readonly serverValue: string | null;
  readonly localValue: string | null;
  readonly syncedAt: string;
}

export interface StoredItemEdit extends QueuedItemEdit {
  readonly attempts: number;
  readonly lastError: string | null;
  readonly rejected: boolean;
}

export interface QueueCounts {
  readonly pendingEdits: number;
  readonly pendingUploads: number;
  readonly rejected: number;
  readonly unacknowledgedConflicts: number;
}

interface ItemEditRow {
  seq: number;
  audit_id: string;
  item_id: string;
  field: SyncedItemField;
  value: string | null;
  base_value: string | null;
  edited_at: string;
  attempts: number;
  last_error: string | null;
  rejected: number;
}

interface EvidenceRow {
  id: string;
  audit_id: string;
  item_id: string;
  file_uri: string;
  file_name: string;
  content_type: string;
  size: number;
  sha256: string;
  internal_only: number;
  created_at: string;
  attempts: number;
  last_error: string | null;
  rejected: number;
}

function toEdit(row: ItemEditRow): StoredItemEdit {
  return {
    seq: row.seq,
    auditId: row.audit_id,
    itemId: row.item_id,
    field: row.field,
    value: row.value as ItemResult | string | null,
    baseValue: row.base_value as ItemResult | string | null,
    editedAt: row.edited_at,
    attempts: row.attempts,
    lastError: row.last_error,
    rejected: row.rejected === 1,
  };
}

function toUpload(row: EvidenceRow): PendingEvidenceUpload {
  return {
    id: row.id,
    auditId: row.audit_id,
    itemId: row.item_id,
    fileUri: row.file_uri,
    fileName: row.file_name,
    contentType: row.content_type,
    size: row.size,
    sha256: row.sha256,
    internalOnly: row.internal_only === 1,
    createdAt: row.created_at,
    attempts: row.attempts,
    lastError: row.last_error,
    rejected: row.rejected === 1,
  };
}

function placeholders(count: number): string {
  return Array.from({ length: count }, () => '?').join(', ');
}

export class LocalStore {
  public constructor(private readonly db: SqlDatabase) {}

  public async migrate(): Promise<void> {
    await this.db.execAsync('PRAGMA journal_mode = WAL;');
    await this.db.execAsync(
      'CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);',
    );
    const row = await this.db.getFirstAsync<{ value: string }>(
      "SELECT value FROM meta WHERE key = 'schema_version'",
      [],
    );
    const current = row ? Number(row.value) : 0;
    for (let version = current; version < SCHEMA_VERSION; version += 1) {
      const migration = MIGRATIONS[version];
      if (migration) {
        await this.db.execAsync(migration);
      }
    }
    await this.db.runAsync(
      "INSERT INTO meta (key, value) VALUES ('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      [String(SCHEMA_VERSION)],
    );
  }

  // ---- Owner of the cache ----

  /** The user whose data the cache holds; another user signing in on the device wipes it. */
  public async getOwnerUserId(): Promise<string | null> {
    const row = await this.db.getFirstAsync<{ value: string }>(
      "SELECT value FROM meta WHERE key = 'owner_user_id'",
      [],
    );
    return row?.value ?? null;
  }

  public async setOwnerUserId(userId: string): Promise<void> {
    await this.db.runAsync(
      "INSERT INTO meta (key, value) VALUES ('owner_user_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      [userId],
    );
  }

  public async getMeta(key: string): Promise<string | null> {
    const row = await this.db.getFirstAsync<{ value: string }>(
      'SELECT value FROM meta WHERE key = ?',
      [key],
    );
    return row?.value ?? null;
  }

  public async setMeta(key: string, value: string): Promise<void> {
    await this.db.runAsync(
      'INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      [key, value],
    );
  }

  // ---- Read cache ----

  public async cacheAuditList(audits: readonly AuditSummaryResponse[], now: string): Promise<void> {
    const keep = audits.map((a) => a.id);
    if (keep.length > 0) {
      await this.db.runAsync(
        `DELETE FROM audits WHERE id NOT IN (${placeholders(keep.length)})`,
        keep,
      );
    } else {
      await this.db.runAsync('DELETE FROM audits', []);
    }
    let order = 0;
    for (const audit of audits) {
      await this.db.runAsync(
        `INSERT INTO audits (id, summary_json, sort_order, fetched_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET summary_json = excluded.summary_json,
           sort_order = excluded.sort_order, fetched_at = excluded.fetched_at`,
        [audit.id, JSON.stringify(audit), order, now],
      );
      order += 1;
    }
  }

  public async listCachedAudits(): Promise<AuditSummaryResponse[]> {
    const rows = await this.db.getAllAsync<{ summary_json: string }>(
      'SELECT summary_json FROM audits ORDER BY sort_order ASC',
      [],
    );
    return rows.map((row) => JSON.parse(row.summary_json) as AuditSummaryResponse);
  }

  public async cacheAuditDetail(detail: AuditDetailEnvelopeResponse, now: string): Promise<void> {
    await this.db.runAsync(
      `INSERT INTO audits (id, summary_json, detail_json, fetched_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET detail_json = excluded.detail_json, fetched_at = excluded.fetched_at`,
      [detail.audit.id, JSON.stringify(detail.audit), JSON.stringify(detail), now],
    );
  }

  public async getCachedAuditDetail(auditId: string): Promise<AuditDetailEnvelopeResponse | null> {
    const row = await this.db.getFirstAsync<{ detail_json: string | null }>(
      'SELECT detail_json FROM audits WHERE id = ?',
      [auditId],
    );
    return row?.detail_json ? (JSON.parse(row.detail_json) as AuditDetailEnvelopeResponse) : null;
  }

  public async cacheItems(
    auditId: string,
    items: readonly AuditItemResponse[],
    now: string,
  ): Promise<void> {
    await this.db.runAsync('DELETE FROM items WHERE audit_id = ?', [auditId]);
    for (const item of items) {
      await this.db.runAsync(
        'INSERT INTO items (id, audit_id, json, sort_order, fetched_at) VALUES (?, ?, ?, ?, ?)',
        [item.id, auditId, JSON.stringify(item), item.sortOrder, now],
      );
    }
  }

  public async putCachedItem(item: AuditItemResponse, now: string): Promise<void> {
    await this.db.runAsync(
      `INSERT INTO items (id, audit_id, json, sort_order, fetched_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET json = excluded.json, fetched_at = excluded.fetched_at`,
      [item.id, item.auditId, JSON.stringify(item), item.sortOrder, now],
    );
  }

  public async getCachedItems(auditId: string): Promise<AuditItemResponse[]> {
    const rows = await this.db.getAllAsync<{ json: string }>(
      'SELECT json FROM items WHERE audit_id = ? ORDER BY sort_order ASC',
      [auditId],
    );
    return rows.map((row) => JSON.parse(row.json) as AuditItemResponse);
  }

  public async getCachedItem(itemId: string): Promise<AuditItemResponse | null> {
    const row = await this.db.getFirstAsync<{ json: string }>(
      'SELECT json FROM items WHERE id = ?',
      [itemId],
    );
    return row ? (JSON.parse(row.json) as AuditItemResponse) : null;
  }

  // ---- Item edit queue ----

  public async enqueueItemEdit(edit: Omit<QueuedItemEdit, 'seq'>): Promise<number> {
    const result = await this.db.runAsync(
      `INSERT INTO item_edits (audit_id, item_id, field, value, base_value, edited_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [edit.auditId, edit.itemId, edit.field, edit.value, edit.baseValue, edit.editedAt],
    );
    return result.lastInsertRowId;
  }

  /** Every queued edit, including parked ones, oldest first. */
  public async listItemEdits(auditId?: string): Promise<StoredItemEdit[]> {
    const rows = auditId
      ? await this.db.getAllAsync<ItemEditRow>(
          'SELECT * FROM item_edits WHERE audit_id = ? ORDER BY seq ASC',
          [auditId],
        )
      : await this.db.getAllAsync<ItemEditRow>('SELECT * FROM item_edits ORDER BY seq ASC', []);
    return rows.map(toEdit);
  }

  /** Edits whose item has no parked edit and whose back-off has passed. */
  public async listDueItemEdits(nowMs: number): Promise<StoredItemEdit[]> {
    const rows = await this.db.getAllAsync<ItemEditRow>(
      `SELECT e.* FROM item_edits e
       WHERE NOT EXISTS (
         SELECT 1 FROM item_edits r
         WHERE r.audit_id = e.audit_id AND r.item_id = e.item_id
           AND (r.rejected = 1 OR r.next_attempt_at > ?)
       )
       ORDER BY e.seq ASC`,
      [nowMs],
    );
    return rows.map(toEdit);
  }

  public async deleteItemEdits(seqs: readonly number[]): Promise<void> {
    if (seqs.length === 0) {
      return;
    }
    await this.db.runAsync(`DELETE FROM item_edits WHERE seq IN (${placeholders(seqs.length)})`, [
      ...seqs,
    ]);
  }

  public async markItemEditsFailed(
    seqs: readonly number[],
    failure: { readonly rejected: boolean; readonly error: string; readonly nextAttemptAt: number },
  ): Promise<void> {
    if (seqs.length === 0) {
      return;
    }
    await this.db.runAsync(
      `UPDATE item_edits SET attempts = attempts + 1, last_error = ?, next_attempt_at = ?, rejected = ?
       WHERE seq IN (${placeholders(seqs.length)})`,
      [failure.error, failure.nextAttemptAt, failure.rejected ? 1 : 0, ...seqs],
    );
  }

  /** Discards parked edits for an item, after the auditor has seen why they were refused. */
  public async discardRejectedEdits(auditId: string, itemId: string): Promise<void> {
    await this.db.runAsync('DELETE FROM item_edits WHERE audit_id = ? AND item_id = ?', [
      auditId,
      itemId,
    ]);
  }

  // ---- Evidence upload queue ----

  public async enqueueEvidence(
    upload: Omit<PendingEvidenceUpload, 'attempts' | 'lastError' | 'rejected'>,
  ): Promise<void> {
    await this.db.runAsync(
      `INSERT INTO evidence_uploads (id, audit_id, item_id, file_uri, file_name, content_type, size, sha256, internal_only, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        upload.id,
        upload.auditId,
        upload.itemId,
        upload.fileUri,
        upload.fileName,
        upload.contentType,
        upload.size,
        upload.sha256,
        upload.internalOnly ? 1 : 0,
        upload.createdAt,
      ],
    );
  }

  public async listEvidenceUploads(filter?: {
    readonly itemId?: string;
  }): Promise<PendingEvidenceUpload[]> {
    const rows = filter?.itemId
      ? await this.db.getAllAsync<EvidenceRow>(
          'SELECT * FROM evidence_uploads WHERE item_id = ? ORDER BY created_at ASC',
          [filter.itemId],
        )
      : await this.db.getAllAsync<EvidenceRow>(
          'SELECT * FROM evidence_uploads ORDER BY created_at ASC',
          [],
        );
    return rows.map(toUpload);
  }

  public async listDueEvidenceUploads(nowMs: number): Promise<PendingEvidenceUpload[]> {
    const rows = await this.db.getAllAsync<EvidenceRow>(
      `SELECT * FROM evidence_uploads WHERE rejected = 0 AND next_attempt_at <= ?
       ORDER BY created_at ASC`,
      [nowMs],
    );
    return rows.map(toUpload);
  }

  public async deleteEvidenceUpload(id: string): Promise<void> {
    await this.db.runAsync('DELETE FROM evidence_uploads WHERE id = ?', [id]);
  }

  public async markEvidenceFailed(
    id: string,
    failure: { readonly rejected: boolean; readonly error: string; readonly nextAttemptAt: number },
  ): Promise<void> {
    await this.db.runAsync(
      `UPDATE evidence_uploads SET attempts = attempts + 1, last_error = ?, next_attempt_at = ?, rejected = ?
       WHERE id = ?`,
      [failure.error, failure.nextAttemptAt, failure.rejected ? 1 : 0, id],
    );
  }

  // ---- Conflicts ----

  public async recordConflict(conflict: Omit<StoredConflict, 'id'>): Promise<void> {
    await this.db.runAsync(
      `INSERT INTO conflicts (audit_id, item_id, item_key, item_title, field, base_value, server_value, local_value, synced_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        conflict.auditId,
        conflict.itemId,
        conflict.itemKey,
        conflict.itemTitle,
        conflict.field,
        conflict.baseValue,
        conflict.serverValue,
        conflict.localValue,
        conflict.syncedAt,
      ],
    );
  }

  public async listUnacknowledgedConflicts(): Promise<StoredConflict[]> {
    const rows = await this.db.getAllAsync<{
      id: number;
      audit_id: string;
      item_id: string;
      item_key: string;
      item_title: string;
      field: SyncedItemField;
      base_value: string | null;
      server_value: string | null;
      local_value: string | null;
      synced_at: string;
    }>('SELECT * FROM conflicts WHERE acknowledged = 0 ORDER BY id DESC', []);
    return rows.map((row) => ({
      id: row.id,
      auditId: row.audit_id,
      itemId: row.item_id,
      itemKey: row.item_key,
      itemTitle: row.item_title,
      field: row.field,
      baseValue: row.base_value,
      serverValue: row.server_value,
      localValue: row.local_value,
      syncedAt: row.synced_at,
    }));
  }

  public async acknowledgeConflicts(): Promise<void> {
    await this.db.runAsync('UPDATE conflicts SET acknowledged = 1 WHERE acknowledged = 0', []);
  }

  // ---- Status ----

  public async counts(): Promise<QueueCounts> {
    const row = await this.db.getFirstAsync<{
      pending_edits: number;
      pending_uploads: number;
      rejected: number;
      conflicts: number;
    }>(
      `SELECT
         (SELECT COUNT(*) FROM item_edits WHERE rejected = 0) AS pending_edits,
         (SELECT COUNT(*) FROM evidence_uploads WHERE rejected = 0) AS pending_uploads,
         (SELECT COUNT(*) FROM item_edits WHERE rejected = 1)
           + (SELECT COUNT(*) FROM evidence_uploads WHERE rejected = 1) AS rejected,
         (SELECT COUNT(*) FROM conflicts WHERE acknowledged = 0) AS conflicts`,
      [],
    );
    return {
      pendingEdits: Number(row?.pending_edits ?? 0),
      pendingUploads: Number(row?.pending_uploads ?? 0),
      rejected: Number(row?.rejected ?? 0),
      unacknowledgedConflicts: Number(row?.conflicts ?? 0),
    };
  }

  /** Removes every cached audit, queued change and conflict (sign-out, or a different user). */
  public async wipe(): Promise<void> {
    await this.db.execAsync(
      `DELETE FROM audits; DELETE FROM items; DELETE FROM item_edits;
       DELETE FROM evidence_uploads; DELETE FROM conflicts;
       DELETE FROM meta WHERE key NOT IN ('schema_version', 'install_marker');`,
    );
  }
}

/**
 * The checklist as the auditor sees it on the device: the cached server item with any queued
 * value laid on top.
 */
export function applyQueuedEdits(
  items: readonly AuditItemResponse[],
  edits: readonly QueuedItemEdit[],
): AuditItemResponse[] {
  if (edits.length === 0) {
    return [...items];
  }
  const latest = new Map<string, { result?: ItemResult; notes?: string | null }>();
  for (const edit of [...edits].sort((a, b) => a.seq - b.seq)) {
    const entry = latest.get(edit.itemId) ?? {};
    if (edit.field === 'result') {
      entry.result = edit.value as ItemResult;
    } else {
      entry.notes = edit.value;
    }
    latest.set(edit.itemId, entry);
  }
  return items.map((item) => {
    const overlay = latest.get(item.id);
    return overlay ? { ...item, ...overlay } : item;
  });
}
