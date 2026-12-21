/**
 * EH-06: the SQLite cache holds audit notes, so it is encrypted with SQLCipher. The 256-bit key
 * is generated on the device and kept in the Keychain/Keystore next to the session token, with
 * the same device-only accessibility. An iCloud/device backup therefore holds only ciphertext,
 * and a backup restored to another device cannot be opened: the app starts a fresh cache.
 */
import type { SecureKeyValueStore } from './token-vault';

export const DATABASE_KEY_NAME = 'auditdeck.db-key.v1';

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Returns the stored key, creating one when none exists. `created` tells the caller it is new. */
export async function loadOrCreateDatabaseKey(
  store: SecureKeyValueStore,
  keychainAccessible: unknown,
  randomBytes: (count: number) => Uint8Array,
): Promise<{ readonly hexKey: string; readonly created: boolean }> {
  const options = { keychainAccessible };
  const existing = await store.getItemAsync(DATABASE_KEY_NAME, options).catch(() => null);
  if (existing && /^[0-9a-f]{64}$/.test(existing)) {
    return { hexKey: existing, created: false };
  }
  const hexKey = bytesToHex(randomBytes(32));
  await store.setItemAsync(DATABASE_KEY_NAME, hexKey, options);
  return { hexKey, created: true };
}

/** SQLCipher raw-key pragma; the key is hex only, so it cannot break out of the literal. */
export function keyPragma(hexKey: string): string {
  if (!/^[0-9a-f]{64}$/.test(hexKey)) {
    throw new Error('Invalid database key');
  }
  return `PRAGMA key = "x'${hexKey}'";`;
}
