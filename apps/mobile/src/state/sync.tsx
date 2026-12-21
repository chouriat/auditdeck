import { useNetworkState } from 'expo-network';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { AppState } from 'react-native';

import { syncIndicatorState, type ItemResult, type SyncIndicatorState } from '@auditdeck/core';

import { useSession } from './session';

import type { QueueCounts } from '../lib/local-store';
import type { SyncReport } from '../lib/sync-engine';
import type { StoredPhoto } from '../platform/evidence-files';
import type { AuditItemResponse } from '@auditdeck/api-client';

const IDLE_RETRY_MS = 30_000;

interface SyncValue {
  readonly online: boolean;
  readonly syncing: boolean;
  readonly counts: QueueCounts;
  readonly indicator: SyncIndicatorState;
  readonly lastReport: SyncReport | null;
  readonly lastSyncedAt: Date | null;
  /** Bumps whenever local data changes, so screens re-read the store. */
  readonly revision: number;
  requestSync(): Promise<void>;
  recordResult(item: AuditItemResponse, result: ItemResult): Promise<void>;
  recordNotes(item: AuditItemResponse, notes: string | null): Promise<void>;
  addPhoto(item: AuditItemResponse, photo: StoredPhoto, fileName: string): Promise<void>;
  touch(): void;
}

const EMPTY_COUNTS: QueueCounts = {
  pendingEdits: 0,
  pendingUploads: 0,
  rejected: 0,
  unacknowledgedConflicts: 0,
};

const SyncContext = createContext<SyncValue | null>(null);

export function SyncProvider({ children }: { readonly children: ReactNode }) {
  const { services, status, sessionExpired } = useSession();
  const network = useNetworkState();
  const online = network.isInternetReachable ?? network.isConnected ?? true;
  const [syncing, setSyncing] = useState(false);
  const [counts, setCounts] = useState<QueueCounts>(EMPTY_COUNTS);
  const [lastReport, setLastReport] = useState<SyncReport | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<Date | null>(null);
  const [revision, setRevision] = useState(0);
  const signedIn = status === 'signed_in';
  const onlineRef = useRef(online);
  onlineRef.current = online;

  const refreshCounts = useCallback(async () => {
    if (services) {
      setCounts(await services.store.counts());
    }
  }, [services]);

  const touch = useCallback(() => {
    setRevision((r) => r + 1);
    void refreshCounts();
  }, [refreshCounts]);

  const requestSync = useCallback(async () => {
    if (!services || !signedIn || !onlineRef.current) {
      await refreshCounts();
      return;
    }
    setSyncing(true);
    try {
      const report = await services.sync.sync();
      setLastReport(report);
      setLastSyncedAt(new Date());
      if (report.needsSignIn) {
        await sessionExpired();
      }
    } catch {
      // A local database error; the queue is untouched and the next pass retries.
    } finally {
      setSyncing(false);
      setRevision((r) => r + 1);
      await refreshCounts();
    }
  }, [services, signedIn, refreshCounts, sessionExpired]);

  const enqueue = useCallback(
    async (item: AuditItemResponse, field: 'result' | 'notes', value: string | null) => {
      if (!services) {
        return;
      }
      // The base value is what the server last told this device, not a queued value.
      const server = (await services.store.getCachedItem(item.id)) ?? item;
      await services.store.enqueueItemEdit({
        auditId: item.auditId,
        itemId: item.id,
        field,
        value,
        baseValue: field === 'result' ? server.result : server.notes,
        editedAt: new Date().toISOString(),
      });
      touch();
      void requestSync();
    },
    [services, touch, requestSync],
  );

  const recordResult = useCallback(
    (item: AuditItemResponse, result: ItemResult) => enqueue(item, 'result', result),
    [enqueue],
  );
  const recordNotes = useCallback(
    (item: AuditItemResponse, notes: string | null) => enqueue(item, 'notes', notes),
    [enqueue],
  );

  const addPhoto = useCallback(
    async (item: AuditItemResponse, photo: StoredPhoto, fileName: string) => {
      if (!services) {
        return;
      }
      await services.store.enqueueEvidence({
        id: photo.id,
        auditId: item.auditId,
        itemId: item.id,
        fileUri: photo.uri,
        fileName,
        contentType: photo.contentType,
        size: photo.size,
        sha256: photo.sha256,
        internalOnly: true,
        createdAt: new Date().toISOString(),
      });
      touch();
      void requestSync();
    },
    [services, touch, requestSync],
  );

  // Sync on sign-in, when the connection comes back and when the app returns to the foreground.
  useEffect(() => {
    if (signedIn && online) {
      void requestSync();
    } else {
      void refreshCounts();
    }
  }, [signedIn, online, requestSync, refreshCounts]);

  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'active') {
        void requestSync();
      }
    });
    return () => sub.remove();
  }, [requestSync]);

  const pendingCount = counts.pendingEdits + counts.pendingUploads;
  useEffect(() => {
    if (!signedIn || pendingCount === 0) {
      return;
    }
    const timer = setInterval(() => void requestSync(), IDLE_RETRY_MS);
    return () => clearInterval(timer);
  }, [signedIn, pendingCount, requestSync]);

  const indicator = syncIndicatorState({
    online,
    pendingCount,
    syncing,
    rejectedCount: counts.rejected,
  });

  const value = useMemo<SyncValue>(
    () => ({
      online,
      syncing,
      counts,
      indicator,
      lastReport,
      lastSyncedAt,
      revision,
      requestSync,
      recordResult,
      recordNotes,
      addPhoto,
      touch,
    }),
    [
      online,
      syncing,
      counts,
      indicator,
      lastReport,
      lastSyncedAt,
      revision,
      requestSync,
      recordResult,
      recordNotes,
      addPhoto,
      touch,
    ],
  );

  return <SyncContext.Provider value={value}>{children}</SyncContext.Provider>;
}

export function useSync(): SyncValue {
  const value = useContext(SyncContext);
  if (!value) {
    throw new Error('useSync must be used inside SyncProvider');
  }
  return value;
}
