/**
 * Where the session token lives (PLAN 9.4, EH-06): the iOS Keychain or Android Keystore through
 * `expo-secure-store`, readable only while the device is unlocked and never migrated to another
 * device. Nothing else on the device holds it: not SQLite, not AsyncStorage, not the cookie jar.
 */
export const SESSION_TOKEN_KEY = 'auditdeck.session.v1';

export interface SecureKeyValueStore {
  getItemAsync(key: string, options?: object): Promise<string | null>;
  setItemAsync(key: string, value: string, options?: object): Promise<void>;
  deleteItemAsync(key: string, options?: object): Promise<void>;
}

export interface TokenVault {
  read(): Promise<string | null>;
  write(token: string): Promise<void>;
  clear(): Promise<void>;
}

/**
 * @param keychainAccessible `SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY` on the device.
 */
export function createTokenVault(
  store: SecureKeyValueStore,
  keychainAccessible: unknown,
): TokenVault {
  const options = { keychainAccessible };
  return {
    async read() {
      try {
        const value = await store.getItemAsync(SESSION_TOKEN_KEY, options);
        return value && value.length > 0 ? value : null;
      } catch {
        // A Keystore key invalidated by a lock-screen change cannot be read: sign in again.
        await store.deleteItemAsync(SESSION_TOKEN_KEY, options).catch(() => undefined);
        return null;
      }
    },
    async write(token) {
      await store.setItemAsync(SESSION_TOKEN_KEY, token, options);
    },
    async clear() {
      await store.deleteItemAsync(SESSION_TOKEN_KEY, options);
    },
  };
}
