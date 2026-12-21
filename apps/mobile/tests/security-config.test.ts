/**
 * PLAN 9.4: the app must pass areas SC-07 and EH-06 of AuditDeck's own checklist
 * (content/templates/web-app-security-audit.yaml). These are the checks that can be proven from
 * the source and the app config; the device-level steps are in docs/MOBILE.md.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import appConfig from '../app.config';
import { DATABASE_KEY_NAME, keyPragma, loadOrCreateDatabaseKey } from '../src/lib/database-key';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = appConfig({ config: {} } as Parameters<typeof appConfig>[0]);

type PluginEntry = string | [string, Record<string, unknown>];
function pluginOptions(name: string): Record<string, unknown> | null {
  for (const entry of (config.plugins ?? []) as PluginEntry[]) {
    if (entry === name) return {};
    if (Array.isArray(entry) && entry[0] === name) return entry[1];
  }
  return null;
}

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) return sourceFiles(full);
    return /\.(ts|tsx)$/.test(name) ? [full] : [];
  });
}

const sources = sourceFiles(path.join(root, 'src')).map((file) => ({
  file: path.relative(root, file),
  text: readFileSync(file, 'utf8'),
}));
const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as {
  dependencies: Record<string, string>;
};

describe('SC-07 Mobile network security', () => {
  it('turns Android cleartext traffic off', () => {
    const props = pluginOptions('expo-build-properties') as {
      android?: { usesCleartextTraffic?: boolean };
    } | null;
    expect(props?.android?.usesCleartextTraffic).toBe(false);
  });

  it('declares no iOS App Transport Security exceptions', () => {
    expect(config.ios?.infoPlist ?? {}).not.toHaveProperty('NSAppTransportSecurity');
  });

  it('defaults to an https server and validates the URL at start-up', () => {
    expect(String((config.extra as { apiUrl: string }).apiUrl)).toMatch(/^https:\/\//);
    const services = sources.find((s) => s.file.endsWith('state/services.ts'))!.text;
    expect(services).toContain('resolveServerUrl(');
  });

  it('never sends or stores cookies', () => {
    const services = sources.find((s) => s.file.endsWith('state/services.ts'))!.text;
    expect(services).toContain("credentials: 'omit'");
    const auth = sources.find((s) => s.file.endsWith('lib/auth.ts'))!.text;
    expect(auth).toContain("credentials: 'omit'");
  });
});

describe('EH-06 Mobile local data storage', () => {
  it('turns Android backups off', () => {
    expect(config.android?.allowBackup).toBe(false);
  });

  it('keeps the session token and database key in the Keychain/Keystore, this device only', () => {
    const vault = sources.find(
      (s) => s.file === path.join('src', 'platform', 'secure-store.ts'),
    )!.text;
    expect(vault).toContain('WHEN_UNLOCKED_THIS_DEVICE_ONLY');
    const db = sources.find((s) => s.file === path.join('src', 'platform', 'database.ts'))!.text;
    expect(db).toContain('WHEN_UNLOCKED_THIS_DEVICE_ONLY');
    expect(db).toContain('keyPragma(');
  });

  it('encrypts the SQLite cache with SQLCipher', () => {
    expect(pluginOptions('expo-sqlite')).toEqual({ useSQLCipher: true });
  });

  it('uses no plain key-value storage and no cookie jar', () => {
    for (const banned of [
      '@react-native-async-storage/async-storage',
      'react-native-mmkv',
      '@react-native-cookies/cookies',
    ]) {
      expect(pkg.dependencies).not.toHaveProperty(banned);
    }
    for (const { file, text } of sources) {
      expect(text, file).not.toMatch(
        /async-storage['"]|AsyncStorage\.|localStorage\.|sessionStorage\./,
      );
    }
  });

  it('writes nothing to the device log', () => {
    for (const { file, text } of sources) {
      expect(text, file).not.toMatch(/console\.(log|info|warn|error|debug)\(/);
    }
  });

  it('keeps photos out of the shared library and out of backed-up folders', () => {
    const files = sources.find(
      (s) => s.file === path.join('src', 'platform', 'evidence-files.ts'),
    )!.text;
    expect(files).toContain('Paths.cache');
    expect(files).not.toContain('Paths.document');
    expect(files).not.toMatch(/MediaLibrary|saveToLibrary/);
    expect(pluginOptions('expo-image-picker')).toMatchObject({
      photosPermission: false,
      microphonePermission: false,
    });
    expect(config.android?.blockedPermissions).toEqual(
      expect.arrayContaining([
        'android.permission.RECORD_AUDIO',
        'android.permission.READ_EXTERNAL_STORAGE',
      ]),
    );
  });

  it('wipes cached audits, queued changes and waiting photos on sign-out', () => {
    const session = sources.find((s) => s.file.endsWith('state/session.tsx'))!.text;
    const signOut = session.slice(session.indexOf('const signOut = useCallback'));
    expect(signOut).toContain('tokenVault.clear()');
    expect(signOut).toContain('store.wipe()');
    expect(signOut).toContain('deleteAllPendingPhotos()');
  });
});

describe('database key', () => {
  function memoryStore() {
    const data = new Map<string, string>();
    return {
      data,
      async getItemAsync(key: string) {
        return data.get(key) ?? null;
      },
      async setItemAsync(key: string, value: string) {
        data.set(key, value);
      },
      async deleteItemAsync(key: string) {
        data.delete(key);
      },
    };
  }

  it('creates a 256-bit key once and reuses it', async () => {
    const store = memoryStore();
    const random = (n: number) => new Uint8Array(n).fill(0xab);
    const first = await loadOrCreateDatabaseKey(store, 'X', random);
    expect(first).toEqual({ hexKey: 'ab'.repeat(32), created: true });
    expect(store.data.get(DATABASE_KEY_NAME)).toBe('ab'.repeat(32));
    const second = await loadOrCreateDatabaseKey(store, 'X', () => new Uint8Array(32));
    expect(second).toEqual({ hexKey: 'ab'.repeat(32), created: false });
  });

  it('builds the SQLCipher pragma from hex only', () => {
    expect(keyPragma('0f'.repeat(32))).toBe(`PRAGMA key = "x'${'0f'.repeat(32)}'";`);
    expect(() => keyPragma(`${'a'.repeat(62)}'"`)).toThrow();
  });
});
