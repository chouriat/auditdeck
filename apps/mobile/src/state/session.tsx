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

import { errorStatus } from '../lib/sync-engine';
import { deleteAllPendingPhotos } from '../platform/evidence-files';
import { tokenVault } from '../platform/secure-store';
import { loadServices, type AppServices } from './services';

import type { MeResponse } from '@auditdeck/api-client';

const ME_META_KEY = 'me';
const INSTALL_MARKER_KEY = 'install_marker';

export type SessionStatus = 'loading' | 'signed_out' | 'signed_in' | 'error';

interface SessionValue {
  readonly status: SessionStatus;
  readonly services: AppServices | null;
  readonly me: MeResponse | null;
  /** Shown on the sign-in screen after the server ended the session. */
  readonly notice: string | null;
  readonly bootError: string | null;
  completeSignIn(token: string): Promise<void>;
  signOut(): Promise<void>;
  sessionExpired(): Promise<void>;
}

const SessionContext = createContext<SessionValue | null>(null);

export class MfaSetupRequiredError extends Error {
  public constructor() {
    super(
      'Your role needs two-factor authentication. Set it up in AuditDeck on the web, then sign in here.',
    );
  }
}

export function SessionProvider({ children }: { readonly children: ReactNode }) {
  const [status, setStatus] = useState<SessionStatus>('loading');
  const [services, setServices] = useState<AppServices | null>(null);
  const [me, setMe] = useState<MeResponse | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const tokenRef = useRef<string | null>(null);

  const applyToken = useCallback((svc: AppServices, token: string | null) => {
    tokenRef.current = token;
    svc.setToken(token);
  }, []);

  const sessionExpired = useCallback(async () => {
    if (!services) {
      return;
    }
    // Keep the cache and the queue: the same auditor signing in again sends them.
    applyToken(services, null);
    await tokenVault.clear().catch(() => undefined);
    setNotice('Your session ended. Sign in again to keep syncing.');
    setStatus('signed_out');
  }, [services, applyToken]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const svc = await loadServices();
        // iOS keeps Keychain items after the app is deleted. A fresh database means a fresh
        // install, so a token left over from an earlier install is discarded.
        if ((await svc.store.getMeta(INSTALL_MARKER_KEY)) === null) {
          await tokenVault.clear().catch(() => undefined);
          await svc.store.setMeta(INSTALL_MARKER_KEY, new Date().toISOString());
        }
        const token = await tokenVault.read();
        const cachedMe = await svc.store.getMeta(ME_META_KEY);
        if (cancelled) {
          return;
        }
        setServices(svc);
        if (!token) {
          setStatus('signed_out');
          return;
        }
        applyToken(svc, token);
        if (cachedMe) {
          setMe(JSON.parse(cachedMe) as MeResponse);
        }
        setStatus('signed_in');
        try {
          const fresh = await svc.api.me.get();
          if (!cancelled) {
            setMe(fresh);
            await svc.store.setMeta(ME_META_KEY, JSON.stringify(fresh));
          }
        } catch (err) {
          if (errorStatus(err) === 401 && !cancelled) {
            applyToken(svc, null);
            await tokenVault.clear().catch(() => undefined);
            setNotice('Your session ended. Sign in again to keep syncing.');
            setStatus('signed_out');
          }
          // Offline: carry on with the cached profile.
        }
      } catch (err) {
        if (!cancelled) {
          setBootError(err instanceof Error ? err.message : 'The app could not start.');
          setStatus('error');
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [applyToken]);

  const completeSignIn = useCallback(
    async (token: string) => {
      if (!services) {
        throw new Error('The app is still starting.');
      }
      applyToken(services, token);
      let profile: MeResponse;
      try {
        profile = await services.api.me.get();
      } catch (err) {
        applyToken(services, null);
        await services.auth.signOut(token);
        if (errorStatus(err) === 403) {
          throw new MfaSetupRequiredError();
        }
        throw err;
      }
      const owner = await services.store.getOwnerUserId();
      if (owner !== null && owner !== profile.user.id) {
        // Another auditor's cache and queue never mix with this one.
        await services.store.wipe();
        deleteAllPendingPhotos();
      }
      await services.store.setOwnerUserId(profile.user.id);
      await services.store.setMeta(ME_META_KEY, JSON.stringify(profile));
      await tokenVault.write(token);
      setMe(profile);
      setNotice(null);
      setStatus('signed_in');
    },
    [services, applyToken],
  );

  const signOut = useCallback(async () => {
    if (!services) {
      return;
    }
    const token = tokenRef.current;
    applyToken(services, null);
    if (token) {
      await services.auth.signOut(token);
    }
    await tokenVault.clear().catch(() => undefined);
    await services.store.wipe();
    deleteAllPendingPhotos();
    setMe(null);
    setNotice(null);
    setStatus('signed_out');
  }, [services, applyToken]);

  const value = useMemo<SessionValue>(
    () => ({ status, services, me, notice, bootError, completeSignIn, signOut, sessionExpired }),
    [status, services, me, notice, bootError, completeSignIn, signOut, sessionExpired],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const value = useContext(SessionContext);
  if (!value) {
    throw new Error('useSession must be used inside SessionProvider');
  }
  return value;
}

/** Services once the app has started; screens under the signed-in layout can rely on them. */
export function useServices(): AppServices {
  const { services } = useSession();
  if (!services) {
    throw new Error('Services are not ready');
  }
  return services;
}
