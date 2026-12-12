import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ActivityAction } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as getMe, PATCH as patchMe } from '../src/app/api/v1/me/route';
import { extractTotpSecret } from '../src/lib/auth-client';
import {
  recordOrgActivity,
  setSecurityLoggerForTesting,
  type SecurityLogger,
} from '../src/server/activity-log';
import { resetAuthForTesting } from '../src/server/auth';
import {
  setEmailSenderForTesting,
  type EmailSender,
  type TransactionalEmail,
} from '../src/server/email';
import { handler } from '../src/server/handler';
import { resetAuthRateLimitersForTesting } from '../src/server/rate-limit';
import { PERMISSIONS_POLICY_VALUE, REFERRER_POLICY_VALUE } from '../src/server/security-headers';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const canRun = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

class TestCookieJar {
  private readonly cookies = new Map<string, string>();

  public ingest(response: Response): void {
    for (const rawSetCookie of response.headers.getSetCookie()) {
      const segments = rawSetCookie.split(';').map((part) => part.trim());
      const nameValue = segments[0];
      if (!nameValue) {
        continue;
      }
      const eqIndex = nameValue.indexOf('=');
      if (eqIndex <= 0) {
        continue;
      }
      const name = nameValue.slice(0, eqIndex);
      const value = nameValue.slice(eqIndex + 1);
      const isExpired =
        value.length === 0 ||
        segments.some(
          (seg) => seg.toLowerCase() === 'max-age=0' || seg.toLowerCase().startsWith('max-age=-'),
        );
      if (isExpired) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, value);
      }
    }
  }

  public toHeader(): string {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
}

function buildRequest(
  path: string,
  options?: {
    readonly method?: string;
    readonly body?: unknown;
    readonly jar?: TestCookieJar;
    readonly bearerToken?: string;
    readonly origin?: string | null;
    readonly secFetchSite?: string;
    readonly ip?: string;
  },
): Request {
  const headers = new Headers();
  if (options?.origin === undefined) {
    headers.set('Origin', BASE_ORIGIN);
  } else if (options.origin !== null) {
    headers.set('Origin', options.origin);
  }
  if (options?.secFetchSite !== undefined) {
    headers.set('Sec-Fetch-Site', options.secFetchSite);
  }
  if (options?.body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }
  if (options?.jar) {
    const cookieHeader = options.jar.toHeader();
    if (cookieHeader.length > 0) {
      headers.set('Cookie', cookieHeader);
    }
  }
  if (options?.bearerToken) {
    headers.set('Authorization', `Bearer ${options.bearerToken}`);
  }
  if (options?.ip) {
    headers.set('X-Forwarded-For', options.ip);
  }

  return new Request(`${BASE_ORIGIN}${path}`, {
    method: options?.method ?? 'GET',
    headers,
    ...(options?.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

describe.skipIf(!canRun)(
  'Task 2.4 Security middleware, CSRF origin check, and ActivityLog integration tests (PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const warnLogs: Array<{ event: string; meta: Readonly<Record<string, unknown>> }> = [];
    const errorLogs: Array<{ event: string; meta: Readonly<Record<string, unknown>> }> = [];

    const recordingEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    const recordingLogger: SecurityLogger = {
      warn(event, meta) {
        warnLogs.push({ event, meta });
      },
      error(event, meta) {
        errorLogs.push({ event, meta });
      },
    };

    beforeAll(() => {
      Reflect.set(process.env, 'NODE_ENV', 'test');
      process.env.APP_NAME ??= 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
      process.env.S3_REGION ??= 'us-east-1';
      process.env.S3_BUCKET ??= 'evidence';
      process.env.S3_ACCESS_KEY_ID ??= 'k'.repeat(16);
      process.env.S3_SECRET_ACCESS_KEY ??= 'p'.repeat(24);
      process.env.S3_FORCE_PATH_STYLE ??= 'true';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';

      resetAuthForTesting();
      setEmailSenderForTesting(recordingEmailSender);
      setSecurityLoggerForTesting(recordingLogger);
    });

    beforeEach(async () => {
      sentEmails.length = 0;
      warnLogs.length = 0;
      errorLogs.length = 0;
      await resetAuthRateLimitersForTesting();
    });

    afterAll(async () => {
      setSecurityLoggerForTesting(null);
      setEmailSenderForTesting(null);
      resetAuthForTesting();
      await disconnectDatabase();
    });

    async function createOwnerWithMfa(label: string, clientIp = '198.51.100.20') {
      const uid = randomUUID().slice(0, 8);
      const email = `${label}-${uid}@example.test`;
      const password = `StrongPass!${uid}#2026`;
      const jar = new TestCookieJar();

      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: clientIp,
          body: {
            name: `${label} Owner`,
            email,
            password,
            organizationName: `${label.toUpperCase()} Org ${uid}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      const allowWithoutMfaInfo = handler(
        { auth: 'required', allowWithoutMfa: true },
        ({ actor }) => ({
          userId: actor.user.id,
          orgId: actor.organization.id,
        }),
      );
      const infoJson = (await (
        await allowWithoutMfaInfo(buildRequest('/api/v1/info', { jar }))
      ).json()) as { userId: string; orgId: string };

      const enableRes = await authPost(
        buildRequest('/api/auth/two-factor/enable', {
          method: 'POST',
          jar,
          ip: clientIp,
          body: { password },
        }),
      );
      expect(enableRes.status).toBe(200);
      jar.ingest(enableRes);
      const enableJson = (await enableRes.json()) as { totpURI: string; backupCodes: string[] };
      const secret = extractTotpSecret(enableJson.totpURI)!;

      const code = await generateTotp({ secret });
      const verifyRes = await authPost(
        buildRequest('/api/auth/two-factor/verify-totp', {
          method: 'POST',
          jar,
          ip: clientIp,
          body: { code },
        }),
      );
      expect(verifyRes.status).toBe(200);
      jar.ingest(verifyRes);
      const bearerToken =
        verifyRes.headers.get('set-auth-token') ??
        ((await verifyRes.json()) as { token: string }).token;

      return {
        email,
        password,
        secret,
        jar,
        bearerToken,
        userId: infoJson.userId,
        orgId: infoJson.orgId,
      };
    }

    it('attaches security headers on /api/v1/me and rejects cookie-authenticated mutations with foreign or missing Origin (403)', async () => {
      const owner = await createOwnerWithMfa('csrf-owner');

      const getRes = await getMe(buildRequest('/api/v1/me', { jar: owner.jar }));
      expect(getRes.status).toBe(200);
      expect(getRes.headers.get('cache-control')).toBe('no-store');
      expect(getRes.headers.get('x-content-type-options')).toBe('nosniff');
      expect(getRes.headers.get('referrer-policy')).toBe(REFERRER_POLICY_VALUE);
      expect(getRes.headers.get('permissions-policy')).toBe(PERMISSIONS_POLICY_VALUE);
      expect(getRes.headers.get('x-xss-protection')).toBeNull();
      const csp = getRes.headers.get('content-security-policy') ?? '';
      expect(csp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/]+=*' 'strict-dynamic'/);
      expect(csp).toContain("frame-ancestors 'none'");

      // Foreign Origin on /api/v1/me -> 403 FORBIDDEN
      const foreignPatch = await patchMe(
        buildRequest('/api/v1/me', {
          method: 'PATCH',
          jar: owner.jar,
          origin: 'https://attacker.example',
          body: { name: 'Attacker' },
        }),
      );
      expect(foreignPatch.status).toBe(403);
      await expect(foreignPatch.json()).resolves.toMatchObject({
        error: { code: 'FORBIDDEN' },
      });

      // Session cookie + Bearer header TOGETHER with foreign Origin -> still rejected with 403
      const dualCookieBearerForeign = await patchMe(
        buildRequest('/api/v1/me', {
          method: 'PATCH',
          jar: owner.jar,
          bearerToken: owner.bearerToken,
          origin: 'https://attacker.example',
          body: { name: 'Dual Auth Bypass Attempt' },
        }),
      );
      expect(dualCookieBearerForeign.status).toBe(403);

      // Missing Origin + Sec-Fetch-Site: cross-site -> 403 FORBIDDEN
      const crossSiteNoOrigin = await patchMe(
        buildRequest('/api/v1/me', {
          method: 'PATCH',
          jar: owner.jar,
          origin: null,
          secFetchSite: 'cross-site',
          body: { name: 'Cross Site' },
        }),
      );
      expect(crossSiteNoOrigin.status).toBe(403);

      // Missing Origin + Sec-Fetch-Site: same-origin -> allowed (200)
      const sameOriginFallback = await patchMe(
        buildRequest('/api/v1/me', {
          method: 'PATCH',
          jar: owner.jar,
          origin: null,
          secFetchSite: 'same-origin',
          body: { name: 'Nadia Verified' },
        }),
      );
      expect(sameOriginFallback.status).toBe(200);

      // Pure Bearer token (no session cookie) without Origin -> allowed (200) for mobile clients
      const pureBearerPatch = await patchMe(
        buildRequest('/api/v1/me', {
          method: 'PATCH',
          bearerToken: owner.bearerToken,
          origin: null,
          body: { name: 'Nadia Mobile' },
        }),
      );
      expect(pureBearerPatch.status).toBe(200);

      // Foreign Origin on /api/auth/sign-out -> 403 FORBIDDEN (defense in depth)
      const foreignAuthMutation = await authPost(
        buildRequest('/api/auth/sign-out', {
          method: 'POST',
          jar: owner.jar,
          origin: 'https://attacker.example',
        }),
      );
      expect(foreignAuthMutation.status).toBe(403);
    });

    it('pre-consumes sign-up rate-limit tokens so concurrent parallel sign-ups cannot bypass the limit', async () => {
      const sharedIp = '203.0.113.210';
      const responses = await Promise.all(
        Array.from({ length: 8 }, (_, idx) => {
          const uid = `${randomUUID().slice(0, 8)}-${idx}`;
          return authPost(
            buildRequest('/api/auth/sign-up/email', {
              method: 'POST',
              ip: sharedIp,
              body: {
                name: `Parallel User ${idx}`,
                email: `parallel-${uid}@example.test`,
                password: `ParallelPass!${uid}#2026`,
                organizationName: `Parallel Org ${uid}`,
              },
            }),
          );
        }),
      );

      const allowedCount = responses.filter((r) => r.status === 200).length;
      const rateLimitedCount = responses.filter((r) => r.status === 429).length;
      expect(allowedCount).toBe(5);
      expect(rateLimitedCount).toBe(3);
      expect(warnLogs.some((entry) => entry.event === ActivityAction.AUTH_RATE_LIMITED)).toBe(true);
    });

    it('fans out auth ActivityLog events across every organization a user belongs to, hashes unknown emails, redacts secrets/raw IPs, and swallows log write errors safely', async () => {
      const repos = getRepositories();
      const clientIp = '198.51.100.88';

      // User A creates Org 1 (logs auth.sign_up + auth.mfa.enabled in Org 1)
      const userA = await createOwnerWithMfa('fanout-a', clientIp);
      // User B creates Org 2, and adds User A as an AUDITOR in Org 2
      const userB = await createOwnerWithMfa('fanout-b', '198.51.100.89');
      await repos.members.addMember(userB.orgId, {
        userId: userA.userId,
        role: 'AUDITOR',
      });

      // Regenerate backup codes -> fanned out to BOTH Org 1 and Org 2 without leaking codes
      const regenRes = await authPost(
        buildRequest('/api/auth/two-factor/generate-backup-codes', {
          method: 'POST',
          jar: userA.jar,
          ip: clientIp,
          body: { password: userA.password },
        }),
      );
      expect(regenRes.status).toBe(200);
      const regenJson = (await regenRes.json()) as { backupCodes: string[] };
      expect(regenJson.backupCodes).toHaveLength(10);

      // Sign out -> fanned out to BOTH Org 1 and Org 2
      const signOutRes = await authPost(
        buildRequest('/api/auth/sign-out', {
          method: 'POST',
          jar: userA.jar,
          ip: clientIp,
        }),
      );
      expect(signOutRes.status).toBe(200);

      // Trigger 5 failed logins + 1 rate-limited login (6th) for User A's known email
      const throttleIp = '203.0.113.55';
      for (let i = 0; i < 5; i += 1) {
        const failRes = await authPost(
          buildRequest('/api/auth/sign-in/email', {
            method: 'POST',
            ip: throttleIp,
            body: { email: userA.email, password: 'WrongPassword!999999' },
          }),
        );
        expect(failRes.status).toBe(401);
      }
      const rateLimitedLogin = await authPost(
        buildRequest('/api/auth/sign-in/email', {
          method: 'POST',
          ip: throttleIp,
          body: { email: userA.email, password: 'WrongPassword!999999' },
        }),
      );
      expect(rateLimitedLogin.status).toBe(429);

      // Sign back in with TOTP from a fresh IP -> logs auth.login.succeeded (mfaVerified: true) in BOTH orgs
      await resetAuthRateLimitersForTesting();
      const freshJar = new TestCookieJar();
      const signInStep1 = await authPost(
        buildRequest('/api/auth/sign-in/email', {
          method: 'POST',
          jar: freshJar,
          ip: clientIp,
          body: { email: userA.email, password: userA.password },
        }),
      );
      expect(signInStep1.status).toBe(200);
      freshJar.ingest(signInStep1);

      // Bad TOTP attempt first -> logs auth.mfa.challenge_failed in BOTH orgs
      const badTotpRes = await authPost(
        buildRequest('/api/auth/two-factor/verify-totp', {
          method: 'POST',
          jar: freshJar,
          ip: clientIp,
          body: { code: '000000' },
        }),
      );
      expect(badTotpRes.status).toBe(401);

      const validCode = await generateTotp({ secret: userA.secret });
      const goodTotpRes = await authPost(
        buildRequest('/api/auth/two-factor/verify-totp', {
          method: 'POST',
          jar: freshJar,
          ip: clientIp,
          body: { code: validCode },
        }),
      );
      expect(goodTotpRes.status).toBe(200);

      // Request + complete password reset -> logs password_reset.requested & password_reset.completed in BOTH orgs
      const reqResetRes = await authPost(
        buildRequest('/api/auth/request-password-reset', {
          method: 'POST',
          ip: clientIp,
          body: { email: userA.email, redirectTo: '/reset-password' },
        }),
      );
      expect(reqResetRes.status).toBe(200);
      const tokenMatch = /[?&]token=([^&\s"]+)/.exec(sentEmails[0]!.text);
      const resetToken = decodeURIComponent(tokenMatch![1]!);

      const nextPassword = `RotatedPass!${randomUUID().slice(0, 8)}#2026`;
      const completeResetRes = await authPost(
        buildRequest('/api/auth/reset-password', {
          method: 'POST',
          ip: clientIp,
          body: { token: resetToken, newPassword: nextPassword },
        }),
      );
      expect(completeResetRes.status).toBe(200);

      // Inspect ActivityLog rows in BOTH Org 1 and Org 2 for User A
      const org1Logs = await repos.activity.list(userA.orgId, {
        entityType: 'User',
        entityId: userA.userId,
        limit: 100,
      });
      const org2Logs = await repos.activity.list(userB.orgId, {
        entityType: 'User',
        entityId: userA.userId,
        limit: 100,
      });

      // The password step of an MFA user is only a challenge: exactly one login.succeeded,
      // and it is the MFA-verified one (never a password-only `mfaVerified: false` entry).
      const org1LoginSucceeded = org1Logs.filter(
        (row) => row.action === ActivityAction.AUTH_LOGIN_SUCCEEDED,
      );
      expect(org1LoginSucceeded).toHaveLength(1);
      expect(org1LoginSucceeded[0]?.meta).toMatchObject({ mfaVerified: true, method: 'totp' });

      const org2LoginSucceeded = org2Logs.filter(
        (row) => row.action === ActivityAction.AUTH_LOGIN_SUCCEEDED,
      );
      expect(org2LoginSucceeded).toHaveLength(1);
      expect(org2LoginSucceeded[0]?.meta).toMatchObject({ mfaVerified: true, method: 'totp' });

      const org1Actions = org1Logs.map((row) => row.action);
      const org2Actions = org2Logs.map((row) => row.action);

      // Initial sign-up & MFA enable happened while User A belonged only to Org 1
      expect(org1Actions).toContain(ActivityAction.AUTH_SIGN_UP);
      expect(org1Actions).toContain(ActivityAction.AUTH_MFA_ENABLED);

      // Every subsequent user-level auth event fanned out to BOTH Org 1 AND Org 2
      for (const expectedAction of [
        ActivityAction.AUTH_MFA_BACKUP_CODES_REGENERATED,
        ActivityAction.AUTH_LOGOUT,
        ActivityAction.AUTH_LOGIN_FAILED,
        ActivityAction.AUTH_RATE_LIMITED,
        ActivityAction.AUTH_MFA_CHALLENGE_FAILED,
        ActivityAction.AUTH_LOGIN_SUCCEEDED,
        ActivityAction.AUTH_PASSWORD_RESET_REQUESTED,
        ActivityAction.AUTH_PASSWORD_RESET_COMPLETED,
      ]) {
        expect(org1Actions, `Org 1 missing ${expectedAction}`).toContain(expectedAction);
        expect(org2Actions, `Org 2 missing ${expectedAction}`).toContain(expectedAction);
      }

      // Verify zero secrets, tokens, backup codes, passwords, or raw IPs appear in ActivityLog.meta
      const serializedLogs = JSON.stringify([...org1Logs, ...org2Logs]);
      expect(serializedLogs).not.toContain(userA.password);
      expect(serializedLogs).not.toContain(nextPassword);
      expect(serializedLogs).not.toContain(userA.secret);
      expect(serializedLogs).not.toContain(resetToken);
      expect(serializedLogs).not.toContain(clientIp);
      expect(serializedLogs).not.toContain(throttleIp);
      for (const code of regenJson.backupCodes) {
        expect(serializedLogs).not.toContain(code);
      }

      // Unknown-email failed login logs hashed email + hashed IP to SecurityLogger (never raw PII)
      warnLogs.length = 0;
      const unknownEmail = `ghost-${randomUUID()}@example.test`;
      const unknownIp = '203.0.113.99';
      const unknownFail = await authPost(
        buildRequest('/api/auth/sign-in/email', {
          method: 'POST',
          ip: unknownIp,
          body: { email: unknownEmail, password: 'WrongPassword!123456' },
        }),
      );
      expect(unknownFail.status).toBe(401);
      expect(warnLogs).toHaveLength(1);
      expect(warnLogs[0]?.event).toBe(ActivityAction.AUTH_LOGIN_FAILED);
      expect(warnLogs[0]?.meta['emailHash']).toMatch(/^[0-9a-f]{16}$/);
      expect(warnLogs[0]?.meta['ipHash']).toMatch(/^[0-9a-f]{16}$/);
      expect(JSON.stringify(warnLogs)).not.toContain(unknownEmail);
      expect(JSON.stringify(warnLogs)).not.toContain(unknownIp);

      // Failed ActivityLog write (e.g. non-existent orgId) does NOT throw — logs to SecurityLogger.error
      errorLogs.length = 0;
      await expect(
        recordOrgActivity({
          orgId: 'non_existent_org_id',
          actorId: userA.userId,
          action: ActivityAction.AUTH_LOGIN_SUCCEEDED,
          entityType: 'User',
          entityId: userA.userId,
        }),
      ).resolves.toBeUndefined();
      expect(errorLogs).toHaveLength(1);
      expect(errorLogs[0]?.event).toBe('activity_log.write_failed');
    });
  },
);
