import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ActivityAction } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { GET as authGet, POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { DELETE as cancelInvitationRoute } from '../src/app/api/v1/org/invitations/[id]/route';
import { POST as acceptInvitationRoute } from '../src/app/api/v1/org/invitations/accept/route';
import {
  DELETE as deleteMemberRoute,
  PATCH as patchMemberRoleRoute,
} from '../src/app/api/v1/org/members/[id]/route';
import {
  GET as listMembersRoute,
  POST as inviteMemberRoute,
} from '../src/app/api/v1/org/members/route';
import {
  GET as getOrgSettingsRoute,
  PATCH as patchOrgSettingsRoute,
} from '../src/app/api/v1/org/settings/route';
import { extractTotpSecret } from '../src/lib/auth-client';
import { resetAuthForTesting } from '../src/server/auth';
import {
  setEmailSenderForTesting,
  type EmailSender,
  type TransactionalEmail,
} from '../src/server/email';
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
}

function buildRequest(
  path: string,
  options?: {
    readonly method?: string;
    readonly body?: unknown;
    readonly jar?: TestCookieJar;
    readonly ip?: string;
  },
): Request {
  const method = options?.method ?? 'GET';
  const headers = new Headers({
    Origin: BASE_ORIGIN,
    'X-Forwarded-For': options?.ip ?? '198.51.100.88',
  });

  if (options?.jar) {
    const cookieStr = options.jar.toHeader();
    if (cookieStr.length > 0) {
      headers.set('Cookie', cookieStr);
    }
  }

  if (options?.body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }

  return new Request(`${BASE_ORIGIN}${path}`, {
    method,
    headers,
    ...(options?.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

function extractInviteTokenFromEmail(emailText: string): string {
  const match = /[?&]token=([^&\s"]+)/.exec(emailText);
  if (!match?.[1]) {
    throw new Error(`No invitation token found in email text:\n${emailText}`);
  }
  return decodeURIComponent(match[1]);
}

describe.skipIf(!canRun)(
  'Task 2.5 Organization settings, members, and email invitations integration tests (PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    beforeAll(() => {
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
      setEmailSenderForTesting(memoryEmailSender);
    });

    beforeEach(() => {
      sentEmails.length = 0;
      resetAuthRateLimitersForTesting();
    });

    afterAll(async () => {
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();
      await disconnectDatabase();
    });

    async function createOwnerWithMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-${tag}-${suffix}@example.test`;
      const password = `StrongPass!${suffix}#2026`;
      const jar = new TestCookieJar();

      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          body: {
            name: `Owner ${tag}`,
            email,
            password,
            organizationName: `Org ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      const enableRes = await authPost(
        buildRequest('/api/auth/two-factor/enable', {
          method: 'POST',
          jar,
          body: { password },
        }),
      );
      expect(enableRes.status).toBe(200);
      jar.ingest(enableRes);
      const enableJson = (await enableRes.json()) as { totpURI: string };
      const secret = extractTotpSecret(enableJson.totpURI)!;

      const code = await generateTotp({ secret });
      const verifyRes = await authPost(
        buildRequest('/api/auth/two-factor/verify-totp', {
          method: 'POST',
          jar,
          body: { code },
        }),
      );
      expect(verifyRes.status).toBe(200);
      jar.ingest(verifyRes);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; email: string };
        organization: { id: string; name: string };
        membership: { id: string; role: string };
      };

      return {
        jar,
        email,
        password,
        secret,
        userId: meJson.user.id,
        orgId: meJson.organization.id,
        orgName: meJson.organization.name,
        membershipId: meJson.membership.id,
      };
    }

    it('enforces 401/403/422 on /api/v1/org/settings, persists SLA/re-audit/retention/MFA policies, and enforces requireMfaForAllMembers', async () => {
      const owner = await createOwnerWithMfa('settings');
      const repos = getRepositories();

      // 401 when unauthenticated
      const unauthGet = await getOrgSettingsRoute(buildRequest('/api/v1/org/settings'));
      expect(unauthGet.status).toBe(401);
      const unauthPatch = await patchOrgSettingsRoute(
        buildRequest('/api/v1/org/settings', {
          method: 'PATCH',
          body: { reauditMonths: 6 },
        }),
      );
      expect(unauthPatch.status).toBe(401);

      // Invite and join an AUDITOR + a VIEWER to test role authorization
      const auditorJar = new TestCookieJar();
      const auditorEmail = `auditor-settings-${randomUUID().slice(0, 8)}@example.test`;
      const inviteAuditorRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: owner.jar,
          body: { email: auditorEmail, role: 'AUDITOR' },
        }),
      );
      expect(inviteAuditorRes.status).toBe(201);
      const auditorToken = extractInviteTokenFromEmail(sentEmails[0]!.text);

      const auditorSignUp = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: auditorJar,
          body: {
            name: 'Auditor Settings',
            email: auditorEmail,
            password: 'AuditorPassword!2026',
            inviteToken: auditorToken,
          },
        }),
      );
      expect(auditorSignUp.status).toBe(200);
      auditorJar.ingest(auditorSignUp);

      sentEmails.length = 0;
      const viewerJar = new TestCookieJar();
      const viewerEmail = `viewer-settings-${randomUUID().slice(0, 8)}@example.test`;
      const inviteViewerRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: owner.jar,
          body: { email: viewerEmail, role: 'VIEWER' },
        }),
      );
      expect(inviteViewerRes.status).toBe(201);
      const viewerToken = extractInviteTokenFromEmail(sentEmails[0]!.text);
      const viewerSignUp = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: viewerJar,
          body: {
            name: 'Viewer Settings',
            email: viewerEmail,
            password: 'ViewerPassword!2026',
            inviteToken: viewerToken,
          },
        }),
      );
      expect(viewerSignUp.status).toBe(200);
      viewerJar.ingest(viewerSignUp);

      // AUDITOR can GET /org/settings (200) but cannot PATCH /org/settings (403)
      const auditorGet = await getOrgSettingsRoute(
        buildRequest('/api/v1/org/settings', { jar: auditorJar }),
      );
      expect(auditorGet.status).toBe(200);

      const auditorPatch = await patchOrgSettingsRoute(
        buildRequest('/api/v1/org/settings', {
          method: 'PATCH',
          jar: auditorJar,
          body: { reauditMonths: 6 },
        }),
      );
      expect(auditorPatch.status).toBe(403);

      // VIEWER cannot GET /org/settings (403)
      const viewerGet = await getOrgSettingsRoute(
        buildRequest('/api/v1/org/settings', { jar: viewerJar }),
      );
      expect(viewerGet.status).toBe(403);

      // 422 on invalid input (empty object, out-of-range SLA or reauditMonths)
      for (const badBody of [{}, { slaDays: { CRITICAL: 0 } }, { reauditMonths: 0 }]) {
        const invalidRes = await patchOrgSettingsRoute(
          buildRequest('/api/v1/org/settings', {
            method: 'PATCH',
            jar: owner.jar,
            body: badBody,
          }),
        );
        expect(invalidRes.status).toBe(422);
      }

      // Owner updates SLA days, re-audit interval, retention, and turns ON requireMfaForAllMembers
      const patchRes = await patchOrgSettingsRoute(
        buildRequest('/api/v1/org/settings', {
          method: 'PATCH',
          jar: owner.jar,
          body: {
            slaDays: { CRITICAL: 5, HIGH: 21, MEDIUM: 60, LOW: 120 },
            reauditMonths: 3,
            evidenceRetentionDays: 365,
            requireMfaForAllMembers: true,
          },
        }),
      );
      expect(patchRes.status).toBe(200);
      const patchJson = (await patchRes.json()) as {
        settings: {
          slaDays: { CRITICAL: number; HIGH: number; MEDIUM: number; LOW: number };
          reauditMonths: number;
          evidenceRetentionDays: number | null;
          requireMfaForAllMembers: boolean;
        };
      };
      expect(patchJson.settings).toMatchObject({
        slaDays: { CRITICAL: 5, HIGH: 21, MEDIUM: 60, LOW: 120 },
        reauditMonths: 3,
        evidenceRetentionDays: 365,
        requireMfaForAllMembers: true,
      });

      // With requireMfaForAllMembers = true, AUDITOR without MFA now receives 403 MFA_REQUIRED!
      const auditorBlockedByPolicy = await getMe(buildRequest('/api/v1/me', { jar: auditorJar }));
      expect(auditorBlockedByPolicy.status).toBe(403);
      const blockedJson = (await auditorBlockedByPolicy.json()) as { error: { code: string } };
      expect(blockedJson.error.code).toBe('MFA_REQUIRED');

      // Turning requireMfaForAllMembers back off + setting retention to null ("keep") restores AUDITOR access
      const relaxRes = await patchOrgSettingsRoute(
        buildRequest('/api/v1/org/settings', {
          method: 'PATCH',
          jar: owner.jar,
          body: {
            evidenceRetentionDays: null,
            requireMfaForAllMembers: false,
          },
        }),
      );
      expect(relaxRes.status).toBe(200);
      const relaxJson = (await relaxRes.json()) as {
        settings: { evidenceRetentionDays: number | null; requireMfaForAllMembers: boolean };
      };
      expect(relaxJson.settings.evidenceRetentionDays).toBeNull();
      expect(relaxJson.settings.requireMfaForAllMembers).toBe(false);

      const auditorRestored = await getMe(buildRequest('/api/v1/me', { jar: auditorJar }));
      expect(auditorRestored.status).toBe(200);

      const activityRows = await repos.activity.list(owner.orgId, {
        entityType: 'Organization',
        entityId: owner.orgId,
      });
      expect(activityRows.some((r) => r.action === ActivityAction.ORG_SETTINGS_UPDATED)).toBe(true);
    });

    it('manages invitations (7-day expiry, email binding, supersede, cancel), role changes, member removal, last-Owner 409 guard, and cross-org 404 isolation', async () => {
      const ownerA = await createOwnerWithMfa('orgA');
      const ownerB = await createOwnerWithMfa('orgB');
      const repos = getRepositories();

      // 401 when unauthenticated on /org/members
      expect((await listMembersRoute(buildRequest('/api/v1/org/members'))).status).toBe(401);
      expect(
        (
          await inviteMemberRoute(
            buildRequest('/api/v1/org/members', {
              method: 'POST',
              body: { email: 'x@example.test', role: 'AUDITOR' },
            }),
          )
        ).status,
      ).toBe(401);

      // 422 on invalid invite payload (bad email, or audit-scoped AUDITEE_RESPONDER role)
      expect(
        (
          await inviteMemberRoute(
            buildRequest('/api/v1/org/members', {
              method: 'POST',
              jar: ownerA.jar,
              body: { email: 'not-an-email', role: 'AUDITOR' },
            }),
          )
        ).status,
      ).toBe(422);
      expect(
        (
          await inviteMemberRoute(
            buildRequest('/api/v1/org/members', {
              method: 'POST',
              jar: ownerA.jar,
              body: { email: 'resp@example.test', role: 'AUDITEE_RESPONDER' },
            }),
          )
        ).status,
      ).toBe(422);

      // Inviting an already-joined member (Owner A's own email) -> 409 CONFLICT
      const dupSelfRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerA.jar,
          body: { email: ownerA.email, role: 'AUDITOR' },
        }),
      );
      expect(dupSelfRes.status).toBe(409);

      // Owner A invites Bob as AUDITOR -> 201, 7-day expiry (FR-3), no token leaked in response JSON
      sentEmails.length = 0;
      const bobEmail = `bob-${randomUUID().slice(0, 8)}@example.test`;
      const beforeInviteMs = Date.now();
      const firstInviteRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerA.jar,
          body: { email: bobEmail, role: 'AUDITOR' },
        }),
      );
      expect(firstInviteRes.status).toBe(201);
      const firstInviteText = await firstInviteRes.text();
      const firstInviteJson = JSON.parse(firstInviteText) as {
        invitation: { id: string; email: string; role: string; expiresAt: string };
      };
      expect(firstInviteJson.invitation.email).toBe(bobEmail);
      expect(firstInviteJson.invitation.role).toBe('AUDITOR');

      // 7-day expiry check (FR-3: 7 days +/- 1 minute tolerance)
      const expiresDeltaDays =
        (new Date(firstInviteJson.invitation.expiresAt).getTime() - beforeInviteMs) /
        (1000 * 60 * 60 * 24);
      expect(expiresDeltaDays).toBeGreaterThan(6.99);
      expect(expiresDeltaDays).toBeLessThan(7.01);

      expect(sentEmails).toHaveLength(1);
      const firstToken = extractInviteTokenFromEmail(sentEmails[0]!.text);
      // Secret signed token must NEVER appear in API JSON responses
      expect(firstInviteText).not.toContain(firstToken);

      // Re-inviting Bob supersedes the first invitation token
      sentEmails.length = 0;
      const secondInviteRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerA.jar,
          body: { email: bobEmail, role: 'AUDITOR' },
        }),
      );
      expect(secondInviteRes.status).toBe(201);
      const secondInviteJson = (await secondInviteRes.json()) as {
        invitation: { id: string };
      };
      const secondToken = extractInviteTokenFromEmail(sentEmails[0]!.text);
      expect(secondToken).not.toBe(firstToken);

      // Cross-org isolation (SPEC §10): Owner B gets 404 (not 403) on Org A's member & invitation IDs
      const crossOrgPatch = await patchMemberRoleRoute(
        buildRequest(`/api/v1/org/members/${ownerA.membershipId}`, {
          method: 'PATCH',
          jar: ownerB.jar,
          body: { role: 'AUDITOR' },
        }),
        { params: Promise.resolve({ id: ownerA.membershipId }) },
      );
      expect(crossOrgPatch.status).toBe(404);

      const crossOrgDelete = await deleteMemberRoute(
        buildRequest(`/api/v1/org/members/${ownerA.membershipId}`, {
          method: 'DELETE',
          jar: ownerB.jar,
        }),
        { params: Promise.resolve({ id: ownerA.membershipId }) },
      );
      expect(crossOrgDelete.status).toBe(404);

      const crossOrgCancelInvite = await cancelInvitationRoute(
        buildRequest(`/api/v1/org/invitations/${secondInviteJson.invitation.id}`, {
          method: 'DELETE',
          jar: ownerB.jar,
        }),
        { params: Promise.resolve({ id: secondInviteJson.invitation.id }) },
      );
      expect(crossOrgCancelInvite.status).toBe(404);

      // Wrong-email authenticated user (Owner B) cannot accept Bob's invitation -> 403 FORBIDDEN
      const wrongEmailAccept = await acceptInvitationRoute(
        buildRequest('/api/v1/org/invitations/accept', {
          method: 'POST',
          jar: ownerB.jar,
          body: { token: secondToken },
        }),
      );
      expect(wrongEmailAccept.status).toBe(403);

      // Old superseded token is rejected (404) when Bob tries to sign up with it
      const bobStaleAttempt = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          body: {
            name: 'Bob Auditor',
            email: bobEmail,
            password: 'BobAuditorPass!2026',
            inviteToken: firstToken,
          },
        }),
      );
      expect(bobStaleAttempt.status).toBe(404);

      // Bob signs up & accepts using the active secondToken -> joins Org A directly as AUDITOR (no bogus personal org!)
      const bobJar = new TestCookieJar();
      const bobSignUp = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: bobJar,
          body: {
            name: 'Bob Auditor',
            email: bobEmail,
            password: 'BobAuditorPass!2026',
            inviteToken: secondToken,
          },
        }),
      );
      expect(bobSignUp.status).toBe(200);
      bobJar.ingest(bobSignUp);

      const bobMeRes = await getMe(buildRequest('/api/v1/me', { jar: bobJar }));
      expect(bobMeRes.status).toBe(200);
      const bobMe = (await bobMeRes.json()) as {
        user: { id: string };
        organization: { id: string };
        membership: { id: string; role: string };
      };
      expect(bobMe.organization.id).toBe(ownerA.orgId);
      expect(bobMe.membership.role).toBe('AUDITOR');

      // Replaying the already-accepted token returns 409 CONFLICT
      const replayRes = await acceptInvitationRoute(
        buildRequest('/api/v1/org/invitations/accept', {
          method: 'POST',
          jar: bobJar,
          body: { token: secondToken },
        }),
      );
      expect(replayRes.status).toBe(409);

      // AUDITOR Bob can list members (200) — and listing does not leak tokens — but gets 403 on mutations
      const bobListRes = await listMembersRoute(
        buildRequest('/api/v1/org/members', { jar: bobJar }),
      );
      expect(bobListRes.status).toBe(200);
      const bobListJson = (await bobListRes.json()) as {
        members: Array<{ id: string; role: string }>;
        invitations: unknown[];
      };
      expect(bobListJson.members).toHaveLength(2);
      expect(bobListJson.invitations).toHaveLength(0);

      expect(
        (
          await inviteMemberRoute(
            buildRequest('/api/v1/org/members', {
              method: 'POST',
              jar: bobJar,
              body: { email: 'carol@example.test', role: 'AUDITOR' },
            }),
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await patchMemberRoleRoute(
            buildRequest(`/api/v1/org/members/${ownerA.membershipId}`, {
              method: 'PATCH',
              jar: bobJar,
              body: { role: 'AUDITOR' },
            }),
            { params: Promise.resolve({ id: ownerA.membershipId }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await deleteMemberRoute(
            buildRequest(`/api/v1/org/members/${ownerA.membershipId}`, {
              method: 'DELETE',
              jar: bobJar,
            }),
            { params: Promise.resolve({ id: ownerA.membershipId }) },
          )
        ).status,
      ).toBe(403);

      // Also test existing-account invitation acceptance + cancelation + expiry
      sentEmails.length = 0;
      const inviteOwnerBToOrgA = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerA.jar,
          body: { email: ownerB.email, role: 'VIEWER' },
        }),
      );
      expect(inviteOwnerBToOrgA.status).toBe(201);
      const inviteOwnerBJson = (await inviteOwnerBToOrgA.json()) as {
        invitation: { id: string };
      };
      const ownerBInviteToken = extractInviteTokenFromEmail(sentEmails[0]!.text);

      // Cancel invitation -> token returns 404
      const cancelRes = await cancelInvitationRoute(
        buildRequest(`/api/v1/org/invitations/${inviteOwnerBJson.invitation.id}`, {
          method: 'DELETE',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: inviteOwnerBJson.invitation.id }) },
      );
      expect(cancelRes.status).toBe(200);

      const canceledAccept = await acceptInvitationRoute(
        buildRequest('/api/v1/org/invitations/accept', {
          method: 'POST',
          jar: ownerB.jar,
          body: { token: ownerBInviteToken },
        }),
      );
      expect(canceledAccept.status).toBe(404);

      // Re-invite existing user Owner B and accept via POST /api/v1/org/invitations/accept
      sentEmails.length = 0;
      const reInviteOwnerB = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerA.jar,
          body: { email: ownerB.email, role: 'VIEWER' },
        }),
      );
      expect(reInviteOwnerB.status).toBe(201);
      const freshOwnerBToken = extractInviteTokenFromEmail(sentEmails[0]!.text);

      const ownerBAcceptRes = await acceptInvitationRoute(
        buildRequest('/api/v1/org/invitations/accept', {
          method: 'POST',
          jar: ownerB.jar,
          body: { token: freshOwnerBToken },
        }),
      );
      expect(ownerBAcceptRes.status).toBe(200);
      const ownerBAcceptJson = (await ownerBAcceptRes.json()) as {
        member: { id: string; role: string };
        organization: { id: string };
      };
      expect(ownerBAcceptJson.organization.id).toBe(ownerA.orgId);
      expect(ownerBAcceptJson.member.role).toBe('VIEWER');

      // Last-Owner guard: Owner A cannot remove or demote themselves while they are the sole OWNER (409)
      const selfDemoteSoleOwner = await patchMemberRoleRoute(
        buildRequest(`/api/v1/org/members/${ownerA.membershipId}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { role: 'LEAD_AUDITOR' },
        }),
        { params: Promise.resolve({ id: ownerA.membershipId }) },
      );
      expect(selfDemoteSoleOwner.status).toBe(409);

      const selfRemoveSoleOwner = await deleteMemberRoute(
        buildRequest(`/api/v1/org/members/${ownerA.membershipId}`, {
          method: 'DELETE',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: ownerA.membershipId }) },
      );
      expect(selfRemoveSoleOwner.status).toBe(409);

      // Promote Bob to OWNER -> now there are 2 Owners, so Bob can be demoted back to AUDITOR and removed!
      const promoteBob = await patchMemberRoleRoute(
        buildRequest(`/api/v1/org/members/${bobMe.membership.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { role: 'OWNER' },
        }),
        { params: Promise.resolve({ id: bobMe.membership.id }) },
      );
      expect(promoteBob.status).toBe(200);

      const demoteBob = await patchMemberRoleRoute(
        buildRequest(`/api/v1/org/members/${bobMe.membership.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { role: 'AUDITOR' },
        }),
        { params: Promise.resolve({ id: bobMe.membership.id }) },
      );
      expect(demoteBob.status).toBe(200);

      const removeBob = await deleteMemberRoute(
        buildRequest(`/api/v1/org/members/${bobMe.membership.id}`, {
          method: 'DELETE',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: bobMe.membership.id }) },
      );
      expect(removeBob.status).toBe(200);

      // Verify ActivityLog recorded member.invited, member.joined, member.role_changed, member.removed
      // without leaking invite tokens or raw email addresses in meta
      const orgALogs = await repos.activity.list(ownerA.orgId, { limit: 100 });
      const loggedActions = orgALogs.map((row) => row.action);
      expect(loggedActions).toContain(ActivityAction.MEMBER_INVITED);
      expect(loggedActions).toContain(ActivityAction.MEMBER_INVITE_CANCELED);
      expect(loggedActions).toContain(ActivityAction.MEMBER_JOINED);
      expect(loggedActions).toContain(ActivityAction.MEMBER_ROLE_CHANGED);
      expect(loggedActions).toContain(ActivityAction.MEMBER_REMOVED);

      const serializedLogs = JSON.stringify(orgALogs);
      expect(serializedLogs).not.toContain(firstToken);
      expect(serializedLogs).not.toContain(secondToken);
      expect(serializedLogs).not.toContain(bobEmail);
    });

    it('blocks all Better Auth /api/auth/organization/* HTTP endpoints with 404 so bare invitation IDs cannot bypass signed tokens, MFA, or ActivityLog', async () => {
      const owner = await createOwnerWithMfa('baBlock');
      const repos = getRepositories();

      // 1. Owner invites `newboss@...` as OWNER via POST /api/v1/org/members
      const invitedEmail = `newboss-${randomUUID().slice(0, 8)}@example.test`;
      const inviteRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: owner.jar,
          body: { email: invitedEmail, role: 'OWNER' },
        }),
      );
      expect(inviteRes.status).toBe(201);
      const inviteJson = (await inviteRes.json()) as {
        invitation: { id: string; status: string };
      };
      const bareInvitationId = inviteJson.invitation.id;

      // 2. Someone without the emailed signed token registers `newboss@...` via normal sign-up
      const attackerJar = new TestCookieJar();
      const attackerSignUp = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: attackerJar,
          body: {
            name: 'Unverified Claimant',
            email: invitedEmail,
            password: 'AttackerPassword!2026',
            organizationName: 'Attacker Own Org',
          },
        }),
      );
      expect(attackerSignUp.status).toBe(200);
      attackerJar.ingest(attackerSignUp);

      // 3. Attempting to use Better Auth's raw `/api/auth/organization/*` endpoints returns 404
      const acceptBypass = await authPost(
        buildRequest('/api/auth/organization/accept-invitation', {
          method: 'POST',
          jar: attackerJar,
          body: { invitationId: bareInvitationId },
        }),
      );
      expect(acceptBypass.status).toBe(404);

      const encodedBypass = await authPost(
        buildRequest('/api/auth//%6frganization/accept-invitation', {
          method: 'POST',
          jar: attackerJar,
          body: { invitationId: bareInvitationId },
        }),
      );
      expect(encodedBypass.status).toBe(404);

      const getInviteBypass = await authGet(
        buildRequest(
          `/api/auth/organization/get-invitation?id=${encodeURIComponent(bareInvitationId)}`,
          { jar: attackerJar },
        ),
      );
      expect(getInviteBypass.status).toBe(404);

      const inviteBypass = await authPost(
        buildRequest('/api/auth/organization/invite-member', {
          method: 'POST',
          jar: owner.jar,
          body: {
            email: `other-${randomUUID().slice(0, 8)}@example.test`,
            role: 'OWNER',
            organizationId: owner.orgId,
          },
        }),
      );
      expect(inviteBypass.status).toBe(404);

      const updateRoleBypass = await authPost(
        buildRequest('/api/auth/organization/update-member-role', {
          method: 'POST',
          jar: owner.jar,
          body: {
            memberId: owner.membershipId,
            role: 'AUDITOR',
            organizationId: owner.orgId,
          },
        }),
      );
      expect(updateRoleBypass.status).toBe(404);

      const removeMemberBypass = await authPost(
        buildRequest('/api/auth/organization/remove-member', {
          method: 'POST',
          jar: owner.jar,
          body: {
            memberIdOrEmail: owner.membershipId,
            organizationId: owner.orgId,
          },
        }),
      );
      expect(removeMemberBypass.status).toBe(404);

      // 4. Org still has only the original Owner, and the invitation remains pending
      const members = await repos.members.list(owner.orgId);
      expect(members).toHaveLength(1);
      expect(members[0]?.userId).toBe(owner.userId);
      expect(members[0]?.role).toBe('OWNER');

      const pendingInvites = await repos.members.listPendingInvitations(owner.orgId);
      expect(pendingInvites.map((inv) => inv.id)).toEqual([bareInvitationId]);
    });
  },
);
