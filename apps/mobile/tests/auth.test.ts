import { describe, expect, it } from 'vitest';

import { AuthError, createAuthClient } from '../src/lib/auth';
import { createTokenVault, SESSION_TOKEN_KEY } from '../src/lib/token-vault';

type Call = { url: string; init: RequestInit };

function fakeFetch(responses: Array<{ status: number; body: unknown }>) {
  const calls: Call[] = [];
  const impl = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const next = responses.shift();
    if (!next) throw new TypeError('Network request failed');
    return new Response(JSON.stringify(next.body), { status: next.status });
  }) as unknown as typeof fetch;
  return { calls, impl };
}

describe('mobile auth client (PLAN 9.1)', () => {
  it('signs in with password then TOTP, sending the challenge in a header and no cookies', async () => {
    const f = fakeFetch([
      { status: 200, body: { twoFactorRedirect: true, challengeToken: 'challenge.sig' } },
      { status: 200, body: { token: 'session-token' } },
    ]);
    const auth = createAuthClient({ serverUrl: 'https://auditdeck.org/', fetchImpl: f.impl });
    const first = await auth.signIn(' lead@example.test ', 'pw');
    expect(first).toEqual({ kind: 'two_factor', challengeToken: 'challenge.sig' });
    const token = await auth.verifyTotp('challenge.sig', '123 456');
    expect(token).toBe('session-token');

    expect(f.calls[0]?.url).toBe('https://auditdeck.org/api/auth/sign-in/email');
    expect(f.calls[1]?.url).toBe('https://auditdeck.org/api/auth/two-factor/verify-totp');
    for (const call of f.calls) {
      expect(call.init.credentials).toBe('omit');
      const headers = call.init.headers as Record<string, string>;
      expect(headers['X-AuditDeck-Client']).toBe('mobile');
      expect(headers).not.toHaveProperty('Cookie');
    }
    expect(
      (f.calls[1]?.init.headers as Record<string, string>)['X-AuditDeck-Two-Factor-Token'],
    ).toBe('challenge.sig');
    expect(JSON.parse(String(f.calls[0]?.init.body))).toEqual({
      email: 'lead@example.test',
      password: 'pw',
    });
    expect(JSON.parse(String(f.calls[1]?.init.body))).toEqual({ code: '123456' });
  });

  it('returns the token directly when the account has no MFA', async () => {
    const f = fakeFetch([{ status: 200, body: { token: 't1', user: {} } }]);
    const auth = createAuthClient({ serverUrl: 'https://auditdeck.org', fetchImpl: f.impl });
    expect(await auth.signIn('a@b.test', 'pw')).toEqual({ kind: 'signed_in', token: 't1' });
  });

  it('turns failures into readable errors', async () => {
    const f = fakeFetch([
      { status: 401, body: { error: { message: 'Invalid email or password' } } },
      { status: 429, body: {} },
    ]);
    const auth = createAuthClient({ serverUrl: 'https://auditdeck.org', fetchImpl: f.impl });
    await expect(auth.signIn('a@b.test', 'x')).rejects.toMatchObject({
      status: 401,
      message: 'Invalid email or password',
    });
    await expect(auth.signIn('a@b.test', 'x')).rejects.toMatchObject({ status: 429 });
    await expect(auth.signIn('a@b.test', 'x')).rejects.toBeInstanceOf(AuthError);
  });

  it('signs out with the bearer token and never throws', async () => {
    const f = fakeFetch([]);
    const auth = createAuthClient({ serverUrl: 'https://auditdeck.org', fetchImpl: f.impl });
    await expect(auth.signOut('tok')).resolves.toBeUndefined();
    expect((f.calls[0]?.init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
  });
});

describe('token vault (PLAN 9.4, EH-06)', () => {
  function memoryStore() {
    const data = new Map<string, string>();
    const options: unknown[] = [];
    return {
      data,
      options,
      async getItemAsync(key: string, opts?: object) {
        options.push(opts);
        return data.get(key) ?? null;
      },
      async setItemAsync(key: string, value: string, opts?: object) {
        options.push(opts);
        data.set(key, value);
      },
      async deleteItemAsync(key: string, opts?: object) {
        options.push(opts);
        data.delete(key);
      },
    };
  }

  it('stores the token under one key with the device-only accessibility class', async () => {
    const store = memoryStore();
    const vault = createTokenVault(store, 'WHEN_UNLOCKED_THIS_DEVICE_ONLY');
    await vault.write('tok');
    expect(store.data.get(SESSION_TOKEN_KEY)).toBe('tok');
    expect(await vault.read()).toBe('tok');
    await vault.clear();
    expect(await vault.read()).toBeNull();
    expect(
      store.options.every(
        (o) =>
          (o as { keychainAccessible: string }).keychainAccessible ===
          'WHEN_UNLOCKED_THIS_DEVICE_ONLY',
      ),
    ).toBe(true);
  });

  it('drops an unreadable entry instead of crashing', async () => {
    const store = memoryStore();
    store.data.set(SESSION_TOKEN_KEY, 'tok');
    store.getItemAsync = async () => {
      throw new Error('KeyPermanentlyInvalidatedException');
    };
    const vault = createTokenVault(store, 'X');
    expect(await vault.read()).toBeNull();
    expect(store.data.has(SESSION_TOKEN_KEY)).toBe(false);
  });
});
