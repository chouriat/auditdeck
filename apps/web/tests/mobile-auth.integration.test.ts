/**
 * PLAN 9.1 / 9.4: the mobile app signs in without cookies and calls /api/v1 with a bearer token.
 */
import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { extractTotpSecret } from '../src/lib/auth-client';
import {
  BASE_ORIGIN,
  buildRequest,
  canRunIntegration,
  createHarness,
  nextTestIp,
  TestCookieJar,
} from './helpers/integration-harness';

const harness = createHarness();

function mobileRequest(
  path: string,
  options?: {
    readonly method?: string;
    readonly body?: unknown;
    readonly bearer?: string;
    readonly challengeToken?: string;
    readonly cookie?: string;
  },
): Request {
  // No Origin header: a native app sends none.
  const headers = new Headers({
    'X-AuditDeck-Client': 'mobile',
    'X-Forwarded-For': nextTestIp(),
  });
  if (options?.bearer) {
    headers.set('Authorization', `Bearer ${options.bearer}`);
  }
  if (options?.challengeToken) {
    headers.set('X-AuditDeck-Two-Factor-Token', options.challengeToken);
  }
  if (options?.cookie) {
    headers.set('Cookie', options.cookie);
  }
  if (options?.body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }
  return new Request(`${BASE_ORIGIN}${path}`, {
    method: options?.method ?? 'GET',
    headers,
    ...(options?.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

function bearerRequest(path: string, token: string): Request {
  return new Request(`${BASE_ORIGIN}${path}`, {
    headers: { Authorization: `Bearer ${token}`, 'X-Forwarded-For': nextTestIp() },
  });
}

interface Account {
  readonly email: string;
  readonly password: string;
  readonly totpSecret: string | null;
}

async function signUp(withMfa: boolean): Promise<Account> {
  const suffix = randomUUID().slice(0, 8);
  const email = `mobile-${suffix}@example.test`;
  const password = `StrongPass!${suffix}#2026`;
  const jar = new TestCookieJar();
  const res = await authPost(
    buildRequest('/api/auth/sign-up/email', {
      method: 'POST',
      jar,
      body: { name: `Mobile ${suffix}`, email, password, organizationName: `Org ${suffix}` },
    }),
  );
  expect(res.status).toBe(200);
  jar.ingest(res);
  if (!withMfa) {
    return { email, password, totpSecret: null };
  }
  const enableRes = await authPost(
    buildRequest('/api/auth/two-factor/enable', { method: 'POST', jar, body: { password } }),
  );
  expect(enableRes.status).toBe(200);
  jar.ingest(enableRes);
  const { totpURI } = (await enableRes.json()) as { totpURI: string };
  const totpSecret = extractTotpSecret(totpURI)!;
  const verifyRes = await authPost(
    buildRequest('/api/auth/two-factor/verify-totp', {
      method: 'POST',
      jar,
      body: { code: await generateTotp({ secret: totpSecret }) },
    }),
  );
  expect(verifyRes.status).toBe(200);
  return { email, password, totpSecret };
}

describe.skipIf(!canRunIntegration)('mobile bearer sign-in (PLAN 9.1, 9.4)', () => {
  let owner: Account;

  beforeAll(async () => {
    await harness.setUp();
    owner = await signUp(true);
  });

  afterAll(async () => {
    await harness.tearDown();
  });

  it('signs in with password + TOTP without cookies and calls /api/v1 with the bearer token', async () => {
    const signIn = await authPost(
      mobileRequest('/api/auth/sign-in/email', {
        method: 'POST',
        body: { email: owner.email, password: owner.password },
      }),
    );
    expect(signIn.status).toBe(200);
    expect(signIn.headers.getSetCookie()).toEqual([]);
    const challenge = (await signIn.json()) as {
      twoFactorRedirect?: boolean;
      challengeToken?: string | null;
      token?: string;
    };
    expect(challenge.twoFactorRedirect).toBe(true);
    expect(challenge.token).toBeUndefined();
    expect(typeof challenge.challengeToken).toBe('string');

    const verify = await authPost(
      mobileRequest('/api/auth/two-factor/verify-totp', {
        method: 'POST',
        challengeToken: challenge.challengeToken!,
        body: { code: await generateTotp({ secret: owner.totpSecret! }) },
      }),
    );
    expect(verify.status).toBe(200);
    expect(verify.headers.getSetCookie()).toEqual([]);
    const { token } = (await verify.json()) as { token: string };
    expect(token.length).toBeGreaterThan(10);

    const me = await getMe(bearerRequest('/api/v1/me', token));
    expect(me.status).toBe(200);
    const meBody = (await me.json()) as { user: { email: string } };
    expect(meBody.user.email).toBe(owner.email);

    // The challenge is single use.
    const replay = await authPost(
      mobileRequest('/api/auth/two-factor/verify-totp', {
        method: 'POST',
        challengeToken: challenge.challengeToken!,
        body: { code: await generateTotp({ secret: owner.totpSecret! }) },
      }),
    );
    expect(replay.status).toBe(401);

    // Sign-out with the bearer token revokes it.
    const signOut = await authPost(
      mobileRequest('/api/auth/sign-out', { method: 'POST', bearer: token, body: {} }),
    );
    expect(signOut.status).toBe(200);
    const afterSignOut = await getMe(bearerRequest('/api/v1/me', token));
    expect(afterSignOut.status).toBe(401);
  });

  it('rejects a wrong TOTP code and a forged challenge token', async () => {
    const signIn = await authPost(
      mobileRequest('/api/auth/sign-in/email', {
        method: 'POST',
        body: { email: owner.email, password: owner.password },
      }),
    );
    const { challengeToken } = (await signIn.json()) as { challengeToken: string };

    const wrongCode = await authPost(
      mobileRequest('/api/auth/two-factor/verify-totp', {
        method: 'POST',
        challengeToken,
        body: { code: '000000' },
      }),
    );
    expect(wrongCode.status).toBe(401);

    const forged = await authPost(
      mobileRequest('/api/auth/two-factor/verify-totp', {
        method: 'POST',
        challengeToken: `${'a'.repeat(32)}.${'b'.repeat(43)}`,
        body: { code: await generateTotp({ secret: owner.totpSecret! }) },
      }),
    );
    expect(forged.status).toBe(401);

    const malformed = await authPost(
      mobileRequest('/api/auth/two-factor/verify-totp', {
        method: 'POST',
        challengeToken: 'bad token; other=1',
        body: { code: '123456' },
      }),
    );
    expect(malformed.status).toBe(400);
  });

  it('returns the bearer token in the body for an account without MFA', async () => {
    const plain = await signUp(false);
    const signIn = await authPost(
      mobileRequest('/api/auth/sign-in/email', {
        method: 'POST',
        body: { email: plain.email, password: plain.password },
      }),
    );
    expect(signIn.status).toBe(200);
    expect(signIn.headers.getSetCookie()).toEqual([]);
    const body = (await signIn.json()) as { token?: string };
    expect(typeof body.token).toBe('string');
    // Owners must enrol MFA first: the API answers MFA_REQUIRED, which the app explains.
    const me = await getMe(bearerRequest('/api/v1/me', body.token!));
    expect([200, 403]).toContain(me.status);
  });

  it('refuses mobile requests that carry cookies, and a challenge token outside verification', async () => {
    const withCookie = await authPost(
      mobileRequest('/api/auth/sign-in/email', {
        method: 'POST',
        cookie: 'better-auth.session_token=abc',
        body: { email: owner.email, password: owner.password },
      }),
    );
    expect(withCookie.status).toBe(400);

    const misplaced = await authPost(
      mobileRequest('/api/auth/sign-in/email', {
        method: 'POST',
        challengeToken: `${'a'.repeat(32)}.${'b'.repeat(43)}`,
        body: { email: owner.email, password: owner.password },
      }),
    );
    expect(misplaced.status).toBe(400);
  });
});
