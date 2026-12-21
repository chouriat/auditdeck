import { getRandomBytes } from 'expo-crypto';
import * as SecureStore from 'expo-secure-store';
import { deleteDatabaseAsync, openDatabaseAsync, type SQLiteDatabase } from 'expo-sqlite';

import { keyPragma, loadOrCreateDatabaseKey } from '../lib/database-key';

import type { SqlDatabase } from '../lib/local-store';

const DATABASE_NAME = 'auditdeck.db';

async function openWithKey(hexKey: string): Promise<SQLiteDatabase> {
  const db = await openDatabaseAsync(DATABASE_NAME);
  await db.execAsync(keyPragma(hexKey));
  // Fails with "file is not a database" when the file was written with another key.
  await db.getFirstAsync('SELECT count(*) AS n FROM sqlite_master');
  return db;
}

/**
 * Opens the SQLCipher-encrypted cache (expo-sqlite with `useSQLCipher`). A database the key
 * cannot open (restored from a backup, or the Keystore was reset) is deleted and recreated:
 * it can only hold data the server already has, or edits this device can no longer prove.
 */
export async function openLocalDatabase(): Promise<SqlDatabase> {
  const { hexKey, created } = await loadOrCreateDatabaseKey(
    SecureStore,
    SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    getRandomBytes,
  );
  if (created) {
    await deleteDatabaseAsync(DATABASE_NAME).catch(() => undefined);
  }
  try {
    return await openWithKey(hexKey);
  } catch {
    await deleteDatabaseAsync(DATABASE_NAME).catch(() => undefined);
    return openWithKey(hexKey);
  }
}
