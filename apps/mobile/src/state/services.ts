import Constants from 'expo-constants';

import { createApiClient, type ApiClient } from '@auditdeck/api-client';

import { createAuthClient, type AuthClient } from '../lib/auth';
import { LocalStore } from '../lib/local-store';
import { resolveServerUrl } from '../lib/server-url';
import { createSyncEngine, type SyncEngine } from '../lib/sync-engine';
import { openLocalDatabase } from '../platform/database';
import { evidenceFiles, uploadToPresignedUrl } from '../platform/evidence-files';

export interface AppServices {
  readonly serverUrl: string;
  readonly store: LocalStore;
  readonly api: ApiClient;
  readonly auth: AuthClient;
  readonly sync: SyncEngine;
  setToken(token: string | null): void;
}

let pending: Promise<AppServices> | null = null;

/** Opens the database and wires the API, auth and sync clients once per app launch. */
export function loadServices(): Promise<AppServices> {
  if (!pending) {
    pending = (async () => {
      const extra = (Constants.expoConfig?.extra ?? {}) as { apiUrl?: string };
      const serverUrl = resolveServerUrl(
        process.env.EXPO_PUBLIC_API_URL ?? extra.apiUrl,
        typeof __DEV__ !== 'undefined' && __DEV__,
      );
      const store = new LocalStore(await openLocalDatabase());
      await store.migrate();

      let token: string | null = null;
      const api = createApiClient({
        baseUrl: `${serverUrl}/api/v1`,
        credentials: 'omit',
        getAuthToken: () => token,
      });
      const sync = createSyncEngine({
        store,
        api: {
          listItems: (auditId) => api.audits.listItems(auditId),
          updateItem: (auditId, itemId, input) => api.audits.updateItem(auditId, itemId, input),
          presignEvidence: (input) => api.evidence.presign(input),
          confirmEvidence: (input) => api.evidence.confirm(input),
        },
        files: evidenceFiles,
        upload: uploadToPresignedUrl,
      });
      return {
        serverUrl,
        store,
        api,
        auth: createAuthClient({ serverUrl }),
        sync,
        setToken(next) {
          token = next;
        },
      };
    })();
    pending.catch(() => {
      pending = null;
    });
  }
  return pending;
}
