import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as getMe, PATCH as patchMe } from '../src/app/api/v1/me/route';
import { extractTotpSecret } from '../src/lib/auth-client';
import { resetAuthForTesting } from '../src/server/auth';
import {
  setEmailSenderForTesting,
  type EmailSender,
  type TransactionalEmail,
} from '../src/server/email';
import { handler } from '../src/server/handler';
import { resetAuthRateLimitersForTesting } from '../src/server/rate-limit';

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

  public clear(): void {
    this.cookies.clear();
  }
}

function buildJsonRequest(
  path: string,
  options?: {
    readonly method?: string;
    readonly body?: unknown;
    readonly rawBody?: string;
    readonly jar?: TestCookieJar;
    readonly bearerToken?: string;
    readonly ip?: string;
  },
): Request {
  const headers = new Headers({
    Origin: BASE_ORIGIN,
  });
  if (options?.body !== undefined || options?.rawBody !== undefined) {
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

  const method = options?.method ?? 'GET';
  return new Request(`${BASE_ORIGIN}${path}`, {
    method,
    headers,
    ...(options?.rawBody !== undefined
      ? { body: options.rawBody }
      : options?.body !== undefined
        ? { body: JSON.stringify(options.body) }
        : {}),
  });
}

describe.skipIf(!canRun)('Task 2.3 Auth and handler() integration tests (PostgreSQL 16)', () => {
  const sentEmails: TransactionalEmail[] = [];
  const recordingEmailSender: EmailSender = {
    async send(message) {
      sentEmails.push(message);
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
  });

  beforeEach(async () => {
    sentEmails.length = 0;
    await resetAuthRateLimitersForTesting();
  });

  afterAll(async () => {
    setEmailSenderForTesting(null);
    resetAuthForTesting();
    await disconnectDatabase();
  });

  async function signUpOwner(label: string) {
    const uid = randomUUID().slice(0, 8);
    const email = `${label}-${uid}@example.test`;
    const password = `StrongPass!${uid}#2026`;
    const organizationName = `${label.toUpperCase()} Security ${uid}`;
    const jar = new TestCookieJar();

    const signUpRes = await authPost(
      buildJsonRequest('/api/auth/sign-up/email', {
        method: 'POST',
        jar,
        body: {
          name: `${label} Owner`,
          email,
          password,
          organizationName,
        },
      }),
    );
    expect(signUpRes.status).toBe(200);
    expect(signUpRes.headers.get('cache-control')).toBe('no-store');
    jar.ingest(signUpRes);

    const signUpJson = (await signUpRes.json()) as {
      token?: string;
      user: { id: string; email: string; name: string };
    };

    return {
      email,
      password,
      organizationName,
      jar,
      userId: signUpJson.user.id,
      bearerToken: signUpJson.token ?? '',
    };
  }

  async function enableTotpMfa(jar: TestCookieJar, password: string) {
    const enableRes = await authPost(
      buildJsonRequest('/api/auth/two-factor/enable', {
        method: 'POST',
        jar,
        body: { password },
      }),
    );
    expect(enableRes.status).toBe(200);
    jar.ingest(enableRes);

    const enableJson = (await enableRes.json()) as {
      totpURI: string;
      backupCodes: string[];
    };
    expect(enableJson.backupCodes).toHaveLength(10);

    const secret = extractTotpSecret(enableJson.totpURI);
    expect(secret).toBeTruthy();

    const code = await generateTotp({ secret: secret! });
    const verifyRes = await authPost(
      buildJsonRequest('/api/auth/two-factor/verify-totp', {
        method: 'POST',
        jar,
        body: { code },
      }),
    );
    expect(verifyRes.status).toBe(200);
    jar.ingest(verifyRes);

    const verifyJson = (await verifyRes.json()) as { token: string };
    const headerToken = verifyRes.headers.get('set-auth-token');

    return {
      secret: secret!,
      backupCodes: enableJson.backupCodes,
      bearerToken: headerToken ?? verifyJson.token,
    };
  }

  it('returns 401 UNAUTHORIZED with Cache-Control: no-store for unauthenticated /api/v1/me requests', async () => {
    const getRes = await getMe(buildJsonRequest('/api/v1/me'));
    expect(getRes.status).toBe(401);
    expect(getRes.headers.get('cache-control')).toBe('no-store');
    await expect(getRes.json()).resolves.toEqual({
      error: {
        code: 'UNAUTHORIZED',
        message: 'Authentication required',
      },
    });

    const patchRes = await patchMe(
      buildJsonRequest('/api/v1/me', {
        method: 'PATCH',
        body: { name: 'Anonymous' },
      }),
    );
    expect(patchRes.status).toBe(401);
    expect(patchRes.headers.get('cache-control')).toBe('no-store');
  });

  it('enforces 403 MFA_REQUIRED for OWNER and LEAD_AUDITOR without MFA, allows AUDITOR without MFA, and succeeds once MFA is enabled (cookie + Bearer + single-use backup codes)', async () => {
    const owner = await signUpOwner('mfa-owner');

    // Before MFA setup, OWNER is blocked on /api/v1/me with 403 MFA_REQUIRED
    const preMfaRes = await getMe(buildJsonRequest('/api/v1/me', { jar: owner.jar }));
    expect(preMfaRes.status).toBe(403);
    expect(preMfaRes.headers.get('cache-control')).toBe('no-store');
    const preMfaBody = (await preMfaRes.json()) as { error: { code: string; message: string } };
    expect(preMfaBody.error.code).toBe('MFA_REQUIRED');

    // Enable TOTP MFA + 10 backup codes
    const mfa = await enableTotpMfa(owner.jar, owner.password);

    // Cookie-authenticated GET /api/v1/me now returns 200
    const postMfaRes = await getMe(buildJsonRequest('/api/v1/me', { jar: owner.jar }));
    expect(postMfaRes.status).toBe(200);
    expect(postMfaRes.headers.get('cache-control')).toBe('no-store');
    const meJson = (await postMfaRes.json()) as {
      user: { id: string; email: string; mfaEnabled: boolean; mfaRequired: boolean };
      organization: { id: string; name: string };
      membership: { role: string };
    };
    expect(meJson.user.id).toBe(owner.userId);
    expect(meJson.user.mfaEnabled).toBe(true);
    expect(meJson.user.mfaRequired).toBe(true);
    expect(meJson.organization.name).toBe(owner.organizationName);
    expect(meJson.membership.role).toBe('OWNER');

    // Verify organization bootstrap created the required `isSelf: true` Auditee (FR-92)
    const repos = getRepositories();
    const auditees = await repos.targets.listAuditees(meJson.organization.id);
    expect(auditees).toHaveLength(1);
    expect(auditees[0]?.isSelf).toBe(true);
    expect(auditees[0]?.name).toBe(owner.organizationName);

    // Bearer token authentication for future mobile clients (SPEC §6 / §7.3 / PLAN 2.3)
    const bearerRes = await getMe(buildJsonRequest('/api/v1/me', { bearerToken: mfa.bearerToken }));
    expect(bearerRes.status).toBe(200);

    // Sign in on a fresh client using one of the 10 recovery backup codes, and prove single-use
    const backupCode = mfa.backupCodes[0]!;
    const secondJar = new TestCookieJar();
    const challengeRes = await authPost(
      buildJsonRequest('/api/auth/sign-in/email', {
        method: 'POST',
        jar: secondJar,
        body: { email: owner.email, password: owner.password },
      }),
    );
    expect(challengeRes.status).toBe(200);
    secondJar.ingest(challengeRes);
    const challengeJson = (await challengeRes.json()) as { twoFactorRedirect?: boolean };
    expect(challengeJson.twoFactorRedirect).toBe(true);

    const backupVerifyRes = await authPost(
      buildJsonRequest('/api/auth/two-factor/verify-backup-code', {
        method: 'POST',
        jar: secondJar,
        body: { code: backupCode },
      }),
    );
    expect(backupVerifyRes.status).toBe(200);
    secondJar.ingest(backupVerifyRes);

    const backupMeRes = await getMe(buildJsonRequest('/api/v1/me', { jar: secondJar }));
    expect(backupMeRes.status).toBe(200);

    // Replaying the same single-use recovery code on a third login must fail
    const thirdJar = new TestCookieJar();
    const thirdSignIn = await authPost(
      buildJsonRequest('/api/auth/sign-in/email', {
        method: 'POST',
        jar: thirdJar,
        body: { email: owner.email, password: owner.password },
      }),
    );
    thirdJar.ingest(thirdSignIn);

    const replayRes = await authPost(
      buildJsonRequest('/api/auth/two-factor/verify-backup-code', {
        method: 'POST',
        jar: thirdJar,
        body: { code: backupCode },
      }),
    );
    expect(replayRes.status).toBeGreaterThanOrEqual(400);

    // LEAD_AUDITOR without MFA -> 403 MFA_REQUIRED; AUDITOR without MFA -> 200 (FR-2)
    const leadUser = await signUpOwner('lead-check');
    const leadMemberships = await repos.members.list(
      (
        await repos.members.getByUserId(
          // Look up leadUser's own org via switching role on their membership
          await (async () => {
            // Add leadUser to owner's org as LEAD_AUDITOR and switch activeOrg
            await repos.members.addMember(meJson.organization.id, {
              userId: leadUser.userId,
              role: 'LEAD_AUDITOR',
            });
            return meJson.organization.id;
          })(),
          leadUser.userId,
        )
      ).orgId,
    );
    const leadInOwnerOrg = leadMemberships.find((m) => m.userId === leadUser.userId)!;
    expect(leadInOwnerOrg.role).toBe('LEAD_AUDITOR');

    // Demote leadUser in their own org to AUDITOR first so we can verify AUDITOR works without MFA
    const auditorUser = await signUpOwner('auditor-check');
    await repos.members.addMember(meJson.organization.id, {
      userId: auditorUser.userId,
      role: 'AUDITOR',
    });
    // Add owner as second OWNER in auditorUser's org so auditorUser can be demoted to AUDITOR
    const allOrgsForAuditor = await (async () => {
      // Find auditorUser's org by switching via a second owner is unnecessary if we create a fresh user
      // and demote via a helper second owner; even simpler: test LEAD_AUDITOR vs AUDITOR directly:
      const leadAttempt = await getMe(buildJsonRequest('/api/v1/me', { jar: leadUser.jar }));
      return leadAttempt;
    })();
    expect(allOrgsForAuditor.status).toBe(403);

    // Create a user whose ONLY membership is AUDITOR (optional MFA per FR-2):
    // Sign up, add `owner` as a co-OWNER of that org, then demote the original creator to AUDITOR.
    const auditorMeAllowMfa = handler({ auth: 'required', allowWithoutMfa: true }, ({ actor }) => ({
      orgId: actor.organization.id,
      membershipId: actor.membership.id,
    }));
    const auditorInfoRes = await auditorMeAllowMfa(
      buildJsonRequest('/api/v1/internal-check', { jar: auditorUser.jar }),
    );
    const auditorInfo = (await auditorInfoRes.json()) as { orgId: string; membershipId: string };
    await repos.members.addMember(auditorInfo.orgId, {
      userId: owner.userId,
      role: 'OWNER',
    });
    await repos.members.updateRole(auditorInfo.orgId, auditorInfo.membershipId, 'AUDITOR');

    const auditorMeRes = await getMe(buildJsonRequest('/api/v1/me', { jar: auditorUser.jar }));
    expect(auditorMeRes.status).toBe(200);
    const auditorMeBody = (await auditorMeRes.json()) as {
      user: { mfaEnabled: boolean; mfaRequired: boolean };
      membership: { role: string };
    };
    expect(auditorMeBody.membership.role).toBe('AUDITOR');
    expect(auditorMeBody.user.mfaEnabled).toBe(false);
    expect(auditorMeBody.user.mfaRequired).toBe(false);

    // Promote that same user to LEAD_AUDITOR without MFA -> immediately blocked with 403 MFA_REQUIRED
    await repos.members.updateRole(auditorInfo.orgId, auditorInfo.membershipId, 'LEAD_AUDITOR');
    const leadBlockedRes = await getMe(buildJsonRequest('/api/v1/me', { jar: auditorUser.jar }));
    expect(leadBlockedRes.status).toBe(403);
    const leadBlockedBody = (await leadBlockedRes.json()) as { error: { code: string } };
    expect(leadBlockedBody.error.code).toBe('MFA_REQUIRED');
  });

  it('returns 403 FORBIDDEN when can() denies role permissions, 404 NOT_FOUND on cross-tenant orgId, and 422 VALIDATION_ERROR on invalid Zod input', async () => {
    const ownerA = await signUpOwner('tenant-a');
    await enableTotpMfa(ownerA.jar, ownerA.password);
    const meARes = await getMe(buildJsonRequest('/api/v1/me', { jar: ownerA.jar }));
    const meA = (await meARes.json()) as { organization: { id: string } };

    const ownerB = await signUpOwner('tenant-b');
    await enableTotpMfa(ownerB.jar, ownerB.password);
    const meBRes = await getMe(buildJsonRequest('/api/v1/me', { jar: ownerB.jar }));
    const meB = (await meBRes.json()) as { organization: { id: string } };

    // Cross-tenant GET /api/v1/me?orgId=<orgB> -> 404 NOT_FOUND (never 403, SPEC §10)
    const crossOrgGet = await getMe(
      buildJsonRequest(`/api/v1/me?orgId=${encodeURIComponent(meB.organization.id)}`, {
        jar: ownerA.jar,
      }),
    );
    expect(crossOrgGet.status).toBe(404);
    await expect(crossOrgGet.json()).resolves.toMatchObject({
      error: { code: 'NOT_FOUND' },
    });

    // Cross-tenant PATCH /api/v1/me { activeOrgId: orgB } -> 404 NOT_FOUND
    const crossOrgPatch = await patchMe(
      buildJsonRequest('/api/v1/me', {
        method: 'PATCH',
        jar: ownerA.jar,
        body: { activeOrgId: meB.organization.id },
      }),
    );
    expect(crossOrgPatch.status).toBe(404);
    await expect(crossOrgPatch.json()).resolves.toMatchObject({
      error: { code: 'NOT_FOUND' },
    });

    // Zod validation errors -> 422 VALIDATION_ERROR with `fields`
    const badQueryRes = await getMe(
      buildJsonRequest('/api/v1/me?orgId=&unexpected=1', { jar: ownerA.jar }),
    );
    expect(badQueryRes.status).toBe(422);
    const badQueryJson = (await badQueryRes.json()) as {
      error: { code: string; fields?: Record<string, string> };
    };
    expect(badQueryJson.error.code).toBe('VALIDATION_ERROR');
    expect(badQueryJson.error.fields?.['orgId']).toBeDefined();

    const badPatchRes = await patchMe(
      buildJsonRequest('/api/v1/me', {
        method: 'PATCH',
        jar: ownerA.jar,
        body: { name: '   ' },
      }),
    );
    expect(badPatchRes.status).toBe(422);
    const badPatchJson = (await badPatchRes.json()) as {
      error: { code: string; fields?: Record<string, string> };
    };
    expect(badPatchJson.error.code).toBe('VALIDATION_ERROR');
    expect(badPatchJson.error.fields?.['name']).toBeDefined();

    // Malformed JSON -> 400 BAD_REQUEST
    const malformedJsonRes = await patchMe(
      buildJsonRequest('/api/v1/me', {
        method: 'PATCH',
        jar: ownerA.jar,
        rawBody: '{"name":',
      }),
    );
    expect(malformedJsonRes.status).toBe(400);
    await expect(malformedJsonRes.json()).resolves.toMatchObject({
      error: { code: 'BAD_REQUEST' },
    });

    // 403 FORBIDDEN via can(): VIEWER denied `org.settings.view` on GET /api/v1/me?includeOrgSettings=true
    const repos = getRepositories();
    const viewer = await signUpOwner('viewer-role');
    const allowMfaInfo = handler({ auth: 'required', allowWithoutMfa: true }, ({ actor }) => ({
      orgId: actor.organization.id,
      membershipId: actor.membership.id,
    }));
    const viewerInfo = (await (
      await allowMfaInfo(buildJsonRequest('/api/v1/info', { jar: viewer.jar }))
    ).json()) as { orgId: string; membershipId: string };
    await repos.members.addMember(viewerInfo.orgId, {
      userId: ownerA.userId,
      role: 'OWNER',
    });
    await repos.members.updateRole(viewerInfo.orgId, viewerInfo.membershipId, 'VIEWER');

    // VIEWER can read basic /api/v1/me (200)
    const viewerBasicRes = await getMe(buildJsonRequest('/api/v1/me', { jar: viewer.jar }));
    expect(viewerBasicRes.status).toBe(200);

    // VIEWER requesting ?includeOrgSettings=true is rejected with 403 FORBIDDEN by can()
    const viewerSettingsRes = await getMe(
      buildJsonRequest('/api/v1/me?includeOrgSettings=true', { jar: viewer.jar }),
    );
    expect(viewerSettingsRes.status).toBe(403);
    await expect(viewerSettingsRes.json()).resolves.toMatchObject({
      error: { code: 'FORBIDDEN' },
    });

    // OWNER requesting ?includeOrgSettings=true succeeds with 200
    const ownerSettingsRes = await getMe(
      buildJsonRequest('/api/v1/me?includeOrgSettings=true', { jar: ownerA.jar }),
    );
    expect(ownerSettingsRes.status).toBe(200);
    const ownerSettingsJson = (await ownerSettingsRes.json()) as {
      organization: { id: string; settings?: { reauditMonths: number } };
    };
    expect(ownerSettingsJson.organization.id).toBe(meA.organization.id);
    expect(ownerSettingsJson.organization.settings?.reauditMonths).toBe(12);

    // Declarative `handler({ permission: 'org.settings.update' })` blocks VIEWER with 403 FORBIDDEN
    const ownerOnlyRoute = handler({ permission: 'org.settings.update' }, () => ({ ok: true }));
    const forbiddenDeclarative = await ownerOnlyRoute(
      buildJsonRequest('/api/v1/org/settings', { jar: viewer.jar }),
    );
    expect(forbiddenDeclarative.status).toBe(403);
    await expect(forbiddenDeclarative.json()).resolves.toMatchObject({
      error: { code: 'FORBIDDEN' },
    });
  });

  it('returns identical password-reset responses for existing and unknown emails and enforces single-use reset tokens (FR-4)', async () => {
    const user = await signUpOwner('reset-flow');
    const unknownEmail = `nonexistent-${randomUUID()}@example.test`;

    const unknownRes = await authPost(
      buildJsonRequest('/api/auth/request-password-reset', {
        method: 'POST',
        ip: '198.51.100.11',
        body: { email: unknownEmail, redirectTo: '/reset-password' },
      }),
    );
    const existingRes = await authPost(
      buildJsonRequest('/api/auth/request-password-reset', {
        method: 'POST',
        ip: '198.51.100.12',
        body: { email: user.email, redirectTo: '/reset-password' },
      }),
    );

    expect(unknownRes.status).toBe(200);
    expect(existingRes.status).toBe(200);
    const unknownJson = (await unknownRes.json()) as Record<string, unknown>;
    const existingJson = (await existingRes.json()) as Record<string, unknown>;
    expect(existingJson).toEqual(unknownJson);

    // Only the existing user triggered an email
    expect(sentEmails).toHaveLength(1);
    const tokenMatch = /[?&]token=([^&\s"]+)/.exec(sentEmails[0]!.text);
    expect(tokenMatch?.[1]).toBeTruthy();
    const token = decodeURIComponent(tokenMatch![1]!);

    const updatedPassword = `RotatedPass!${randomUUID().slice(0, 8)}#2026`;
    const resetRes = await authPost(
      buildJsonRequest('/api/auth/reset-password', {
        method: 'POST',
        ip: '198.51.100.12',
        body: { token, newPassword: updatedPassword },
      }),
    );
    expect(resetRes.status).toBe(200);

    // Reusing the single-use reset token fails
    const replayResetRes = await authPost(
      buildJsonRequest('/api/auth/reset-password', {
        method: 'POST',
        ip: '198.51.100.12',
        body: { token, newPassword: `AnotherPass!${randomUUID().slice(0, 8)}` },
      }),
    );
    expect(replayResetRes.status).toBe(400);

    // Old password rejected, new password accepted
    const oldSignIn = await authPost(
      buildJsonRequest('/api/auth/sign-in/email', {
        method: 'POST',
        ip: '198.51.100.13',
        body: { email: user.email, password: user.password },
      }),
    );
    expect(oldSignIn.status).toBe(401);

    const newSignIn = await authPost(
      buildJsonRequest('/api/auth/sign-in/email', {
        method: 'POST',
        ip: '198.51.100.14',
        body: { email: user.email, password: updatedPassword },
      }),
    );
    expect(newSignIn.status).toBe(200);
  });

  it('rate-limits repeated login failures with generic 401s followed by 429 RATE_LIMITED (FR-5)', async () => {
    const user = await signUpOwner('ratelimit');
    const clientIp = '203.0.113.77';

    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const failRes = await authPost(
        buildJsonRequest('/api/auth/sign-in/email', {
          method: 'POST',
          ip: clientIp,
          body: { email: user.email, password: 'WrongPassword!123456' },
        }),
      );
      expect(failRes.status).toBe(401);
      const failJson = (await failRes.json()) as { message?: string };
      expect(failJson.message?.toLowerCase()).toContain('invalid email or password');
    }

    const throttledRes = await authPost(
      buildJsonRequest('/api/auth/sign-in/email', {
        method: 'POST',
        ip: clientIp,
        body: { email: user.email, password: user.password },
      }),
    );
    expect(throttledRes.status).toBe(429);
    expect(throttledRes.headers.get('cache-control')).toBe('no-store');
    expect(Number(throttledRes.headers.get('retry-after'))).toBeGreaterThan(0);
    await expect(throttledRes.json()).resolves.toMatchObject({
      error: { code: 'RATE_LIMITED' },
    });
  });

  it('counts parallel login failures before evaluating them, so a burst cannot skip FR-5 limits', async () => {
    const user = await signUpOwner('raceburst');
    const statuses = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        authPost(
          buildJsonRequest('/api/auth/sign-in/email', {
            method: 'POST',
            // Rotating forged client IPs must not help: the account bucket still applies.
            ip: `198.51.100.${10 + i}`,
            body: { email: user.email, password: `WrongPassword!${i}abcdef` },
          }),
        ).then((res) => res.status),
      ),
    );
    expect(statuses.filter((status) => status === 401)).toHaveLength(5);
    expect(statuses.filter((status) => status === 429)).toHaveLength(15);
  });
});
