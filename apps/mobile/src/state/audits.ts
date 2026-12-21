import { useCallback, useEffect, useState } from 'react';

import {
  applyQueuedEdits,
  type PendingEvidenceUpload,
  type StoredItemEdit,
} from '../lib/local-store';
import { errorStatus } from '../lib/sync-engine';
import { useServices, useSession } from './session';
import { useSync } from './sync';

import type {
  AuditDetailEnvelopeResponse,
  AuditItemResponse,
  AuditSummaryResponse,
} from '@auditdeck/api-client';

export interface Loadable {
  readonly loading: boolean;
  /** Set when the last refresh from the server failed and the screen shows cached data. */
  readonly error: string | null;
  refresh(): Promise<void>;
}

function describeError(err: unknown): string {
  const status = errorStatus(err);
  if (status === null) {
    return 'You are offline. Showing what is saved on this device.';
  }
  if (status === 404) {
    return 'This audit is not available to you any more.';
  }
  return 'The server could not be reached. Showing what is saved on this device.';
}

export function useAuditList(): Loadable & { readonly audits: readonly AuditSummaryResponse[] } {
  const services = useServices();
  const { sessionExpired } = useSession();
  const { online, revision } = useSync();
  const [audits, setAudits] = useState<readonly AuditSummaryResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const { audits: fresh } = await services.api.audits.list();
      await services.store.cacheAuditList(fresh, new Date().toISOString());
      setAudits(fresh);
      setError(null);
    } catch (err) {
      if (errorStatus(err) === 401) {
        await sessionExpired();
        return;
      }
      setError(describeError(err));
    } finally {
      setLoading(false);
    }
  }, [services, sessionExpired]);

  useEffect(() => {
    void services.store.listCachedAudits().then(setAudits);
  }, [services, revision]);

  useEffect(() => {
    if (online) {
      void refresh();
    } else {
      setLoading(false);
      setError(describeError(null));
    }
  }, [online, refresh]);

  return { audits, loading, error, refresh };
}

export interface WorkspaceData extends Loadable {
  readonly detail: AuditDetailEnvelopeResponse | null;
  /** Items as the auditor sees them: server values with queued edits on top. */
  readonly items: readonly AuditItemResponse[];
  readonly queuedEdits: readonly StoredItemEdit[];
  readonly uploads: readonly PendingEvidenceUpload[];
}

export function useAuditWorkspace(auditId: string): WorkspaceData {
  const services = useServices();
  const { sessionExpired } = useSession();
  const { online, revision } = useSync();
  const [detail, setDetail] = useState<AuditDetailEnvelopeResponse | null>(null);
  const [serverItems, setServerItems] = useState<readonly AuditItemResponse[]>([]);
  const [queuedEdits, setQueuedEdits] = useState<readonly StoredItemEdit[]>([]);
  const [uploads, setUploads] = useState<readonly PendingEvidenceUpload[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const readLocal = useCallback(async () => {
    const [cachedDetail, cachedItems, edits, pendingUploads] = await Promise.all([
      services.store.getCachedAuditDetail(auditId),
      services.store.getCachedItems(auditId),
      services.store.listItemEdits(auditId),
      services.store.listEvidenceUploads(),
    ]);
    setDetail(cachedDetail);
    setServerItems(cachedItems);
    setQueuedEdits(edits);
    setUploads(pendingUploads.filter((u) => u.auditId === auditId));
  }, [services, auditId]);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const [fresh, { items }] = await Promise.all([
        services.api.audits.get(auditId),
        services.api.audits.listItems(auditId),
      ]);
      const now = new Date().toISOString();
      await services.store.cacheAuditDetail(fresh, now);
      await services.store.cacheItems(auditId, items, now);
      setError(null);
      await readLocal();
    } catch (err) {
      if (errorStatus(err) === 401) {
        await sessionExpired();
        return;
      }
      setError(describeError(err));
    } finally {
      setLoading(false);
    }
  }, [services, auditId, readLocal, sessionExpired]);

  useEffect(() => {
    void readLocal();
  }, [readLocal, revision]);

  useEffect(() => {
    if (online) {
      void refresh();
    } else {
      setLoading(false);
      setError(describeError(null));
    }
  }, [online, refresh]);

  return {
    detail,
    items: applyQueuedEdits(serverItems, queuedEdits),
    queuedEdits,
    uploads,
    loading,
    error,
    refresh,
  };
}
