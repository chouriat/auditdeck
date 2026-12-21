import { openDatabaseAsync } from 'expo-sqlite';

import type { SqlDatabase } from '../lib/local-store';

/** Web preview only: an unencrypted in-browser database (the product targets iOS and Android). */
export async function openLocalDatabase(): Promise<SqlDatabase> {
  return openDatabaseAsync(':memory:');
}
