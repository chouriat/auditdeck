/**
 * Sends the offline queue to the server (PLAN 9.3). Item edits go first, coalesced per item and
 * planned with the FR-37 rule from `@auditdeck/core`; then evidence photos go through the same
 * presign → PUT → confirm path as the web (SPEC §7.3), so the server checks size and magic bytes.
 */
import {
  classifySyncFailure,
  coalesceItemEdits,
  nextSyncRetryDelayMs,
  planItemSync,
  type PresignEvidenceRequestInput,
  type UpdateAuditItemInput,
} from '@auditdeck/core';

import type { LocalStore, PendingEvidenceUpload } from './local-store';
import type { AuditItemResponse, PresignEvidenceResponse } from '@auditdeck/api-client';

export interface SyncApi {
  listItems(auditId: string): Promise<{ readonly items: readonly AuditItemResponse[] }>;
  updateItem(
    auditId: string,
    itemId: string,
    input: UpdateAuditItemInput,
  ): Promise<{ readonly item: AuditItemResponse }>;
  presignEvidence(input: PresignEvidenceRequestInput): Promise<PresignEvidenceResponse>;
  confirmEvidence(input: {
    readonly uploadToken: string;
    readonly internalOnly?: boolean;
  }): Promise<unknown>;
}

export interface EvidenceFiles {
  exists(uri: string): Promise<boolean>;
  remove(uri: string): Promise<void>;
}

/**
 * PUTs the file at `fileUri` to the presigned URL; resolves with the HTTP status, rejects on a
 * network failure. On the device this is `expo-file-system`'s native upload, so the photo is
 * streamed from disk rather than loaded into JavaScript memory.
 */
export type PresignedUploader = (
  url: string,
  headers: Readonly<Record<string, string>>,
  fileUri: string,
) => Promise<number>;

export interface SyncEngineDeps {
  readonly store: LocalStore;
  readonly api: SyncApi;
  readonly files: EvidenceFiles;
  readonly upload: PresignedUploader;
  readonly now?: () => Date;
}

export interface SyncReport {
  readonly sentEdits: number;
  readonly uploadedEvidence: number;
  readonly conflicts: number;
  readonly retryLater: number;
  readonly rejected: number;
  /** The server answered 401: the session is gone and the auditor must sign in again. */
  readonly needsSignIn: boolean;
}

export function errorStatus(err: unknown): number | null {
  if (typeof err === 'object' && err !== null && 'status' in err) {
    const status = (err as { status: unknown }).status;
    return typeof status === 'number' ? status : null;
  }
  return null;
}

function errorMessage(err: unknown): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message.slice(0, 500);
  }
  return 'Unknown error';
}

class NeedsSignIn extends Error {}

export function createSyncEngine(deps: SyncEngineDeps) {
  const now = deps.now ?? (() => new Date());
  let running: Promise<SyncReport> | null = null;

  async function syncItemEdits(report: MutableReport): Promise<void> {
    const due = await deps.store.listDueItemEdits(now().getTime());
    if (due.length === 0) {
      return;
    }
    const attemptsBySeq = new Map(due.map((e) => [e.seq, e.attempts]));
    const coalesced = coalesceItemEdits(due);
    const auditIds = [...new Set(coalesced.map((c) => c.auditId))];

    for (const auditId of auditIds) {
      const forAudit = coalesced.filter((c) => c.auditId === auditId);
      const seqsForAudit = forAudit.flatMap((c) => [...c.seqs]);

      let serverItems: readonly AuditItemResponse[];
      try {
        serverItems = (await deps.api.listItems(auditId)).items;
      } catch (err) {
        await fail(seqsForAudit, err, attemptsBySeq, report);
        continue;
      }
      await deps.store.cacheItems(auditId, serverItems, now().toISOString());
      const byId = new Map(serverItems.map((item) => [item.id, item]));

      for (const edit of forAudit) {
        const server = byId.get(edit.itemId);
        if (!server) {
          await deps.store.markItemEditsFailed(edit.seqs, {
            rejected: true,
            error: 'This check no longer exists on the server.',
            nextAttemptAt: 0,
          });
          report.rejected += edit.seqs.length;
          continue;
        }
        const plan = planItemSync(edit, { result: server.result, notes: server.notes });
        if (plan.patch === null) {
          await deps.store.deleteItemEdits(edit.seqs);
          continue;
        }
        try {
          const { item } = await deps.api.updateItem(auditId, edit.itemId, plan.patch);
          await deps.store.putCachedItem(item, now().toISOString());
          for (const conflict of plan.conflicts) {
            await deps.store.recordConflict({
              auditId,
              itemId: edit.itemId,
              itemKey: server.itemKey,
              itemTitle: server.title,
              field: conflict.field,
              baseValue: conflict.baseValue,
              serverValue: conflict.serverValue,
              localValue: conflict.localValue,
              syncedAt: now().toISOString(),
            });
            report.conflicts += 1;
          }
          await deps.store.deleteItemEdits(edit.seqs);
          report.sentEdits += edit.seqs.length;
        } catch (err) {
          await fail([...edit.seqs], err, attemptsBySeq, report);
        }
      }
    }
  }

  async function fail(
    seqs: readonly number[],
    err: unknown,
    attemptsBySeq: ReadonlyMap<number, number>,
    report: MutableReport,
  ): Promise<void> {
    const kind = classifySyncFailure(errorStatus(err));
    const attempts = Math.max(0, ...seqs.map((s) => attemptsBySeq.get(s) ?? 0));
    if (kind === 'reauthenticate') {
      throw new NeedsSignIn();
    }
    await deps.store.markItemEditsFailed(seqs, {
      rejected: kind === 'rejected',
      error: errorMessage(err),
      nextAttemptAt: kind === 'retry' ? now().getTime() + nextSyncRetryDelayMs(attempts) : 0,
    });
    if (kind === 'rejected') {
      report.rejected += seqs.length;
    } else {
      report.retryLater += seqs.length;
    }
  }

  async function uploadOne(upload: PendingEvidenceUpload, report: MutableReport): Promise<void> {
    const failUpload = async (kind: 'retry' | 'rejected', message: string) => {
      await deps.store.markEvidenceFailed(upload.id, {
        rejected: kind === 'rejected',
        error: message,
        nextAttemptAt:
          kind === 'retry' ? now().getTime() + nextSyncRetryDelayMs(upload.attempts) : 0,
      });
      if (kind === 'rejected') {
        report.rejected += 1;
      } else {
        report.retryLater += 1;
      }
    };

    const present = await deps.files.exists(upload.fileUri).catch(() => false);
    if (!present) {
      await failUpload('rejected', 'The photo is no longer on this device.');
      return;
    }

    let presigned: PresignEvidenceResponse;
    try {
      presigned = await deps.api.presignEvidence({
        auditId: upload.auditId,
        auditItemId: upload.itemId,
        fileName: upload.fileName,
        contentType: upload.contentType,
        size: upload.size,
        sha256: upload.sha256,
        internalOnly: upload.internalOnly,
      });
    } catch (err) {
      const kind = classifySyncFailure(errorStatus(err));
      if (kind === 'reauthenticate') {
        throw new NeedsSignIn();
      }
      await failUpload(kind, errorMessage(err));
      return;
    }

    try {
      const status = await deps.upload(
        presigned.uploadUrl,
        presigned.uploadHeaders,
        upload.fileUri,
      );
      if (status < 200 || status >= 300) {
        // An expired or refused presigned URL: ask for a fresh one next time.
        await failUpload('retry', `Upload refused (${status}).`);
        return;
      }
    } catch (err) {
      await failUpload('retry', errorMessage(err));
      return;
    }

    try {
      await deps.api.confirmEvidence({
        uploadToken: presigned.uploadToken,
        internalOnly: upload.internalOnly,
      });
    } catch (err) {
      const kind = classifySyncFailure(errorStatus(err));
      if (kind === 'reauthenticate') {
        throw new NeedsSignIn();
      }
      await failUpload(kind, errorMessage(err));
      return;
    }

    await deps.store.deleteEvidenceUpload(upload.id);
    await deps.files.remove(upload.fileUri).catch(() => undefined);
    report.uploadedEvidence += 1;
  }

  async function runOnce(): Promise<SyncReport> {
    const report: MutableReport = {
      sentEdits: 0,
      uploadedEvidence: 0,
      conflicts: 0,
      retryLater: 0,
      rejected: 0,
      needsSignIn: false,
    };
    try {
      await syncItemEdits(report);
      for (const upload of await deps.store.listDueEvidenceUploads(now().getTime())) {
        await uploadOne(upload, report);
      }
    } catch (err) {
      if (err instanceof NeedsSignIn) {
        report.needsSignIn = true;
      } else {
        throw err;
      }
    }
    return report;
  }

  return {
    /** Runs one pass over the queue; concurrent calls share the pass in progress. */
    sync(): Promise<SyncReport> {
      if (!running) {
        running = runOnce().finally(() => {
          running = null;
        });
      }
      return running;
    },
    isSyncing(): boolean {
      return running !== null;
    },
  };
}

type MutableReport = { -readonly [K in keyof SyncReport]: SyncReport[K] };

export type SyncEngine = ReturnType<typeof createSyncEngine>;
