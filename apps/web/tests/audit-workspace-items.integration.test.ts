import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  AuditStatus,
  ItemResult,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { POST as createTargetRoute } from '../src/app/api/v1/targets/route';
import { GET as listTemplatesRoute } from '../src/app/api/v1/templates/route';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.142',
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
  'Task 4.2 Workspace item results API integration tests (FR-32, FR-33, FR-37 / PostgreSQL 16)',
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

    async function enableMfaOnJar(jar: TestCookieJar, password: string): Promise<void> {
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
    }

    let nextIpOctet = 20;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 20 : nextIpOctet + 1;
      return `198.51.100.${octet}`;
    }

    async function createOwnerWithoutMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-nomfa-${tag}-${suffix}@example.test`;
      const password = `StrongPass!${suffix}#2026`;
      const jar = new TestCookieJar();

      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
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

      return { jar, email, password, suffix };
    }

    async function createOwnerWithMfa(tag: string) {
      const base = await createOwnerWithoutMfa(tag);
      await enableMfaOnJar(base.jar, base.password);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: base.jar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; name: string; email: string };
        organization: { id: string; name: string };
      };

      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return {
        jar: base.jar,
        email: base.email,
        password: base.password,
        userId: meJson.user.id,
        userName: meJson.user.name,
        orgId: meJson.organization.id,
        selfAuditeeId: selfAuditee.id,
      };
    }

    async function inviteAndJoinMember(
      ownerJar: TestCookieJar,
      role: 'LEAD_AUDITOR' | 'AUDITOR' | 'VIEWER',
      tag: string,
    ) {
      sentEmails.length = 0;
      const suffix = randomUUID().slice(0, 8);
      const email = `${role.toLowerCase()}-${tag}-${suffix}@example.test`;
      const password = `MemberPass!${suffix}#2026`;

      const inviteRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerJar,
          body: { email, role },
        }),
      );
      expect(inviteRes.status).toBe(201);
      const token = extractInviteTokenFromEmail(sentEmails[0]!.text);

      const memberJar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: memberJar,
          ip: nextTestIp(),
          body: {
            name: `${role} ${tag}`,
            email,
            password,
            inviteToken: token,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      memberJar.ingest(signUpRes);

      if (role === 'LEAD_AUDITOR') {
        await enableMfaOnJar(memberJar, password);
      }

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: memberJar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as { user: { id: string; name: string } };

      return {
        jar: memberJar,
        userId: meJson.user.id,
        userName: meJson.user.name,
      };
    }

    async function bootstrapInternalWebsiteAudit(owner: {
      readonly jar: TestCookieJar;
      readonly selfAuditeeId: string;
    }) {
      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: owner.selfAuditeeId,
            name: `Portal ${randomUUID().slice(0, 6)}`,
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://portal.example.test'] },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const target = ((await targetRes.json()) as { target: { id: string } }).target;

      const tplRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: owner.jar }),
      );
      expect(tplRes.status).toBe(200);
      const webTpl = (
        (await tplRes.json()) as {
          templates: Array<{ id: string; key: string; versions: Array<{ id: string }> }>;
        }
      ).templates.find((t) => t.key === 'web-app-security-audit')!;

      const createRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: owner.selfAuditeeId,
            targetIds: [target.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent security team.',
            },
            templateVersionIds: [webTpl.versions[0]!.id],
            scope: { inScope: ['https://portal.example.test'] },
          },
        }),
      );
      expect(createRes.status).toBe(201);
      const audit = ((await createRes.json()) as { audit: { id: string } }).audit;

      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${audit.id}/items`, { jar: owner.jar }),
        { params: Promise.resolve({ id: audit.id }) },
      );
      expect(itemsRes.status).toBe(200);
      const items = (
        (await itemsRes.json()) as {
          items: Array<{ id: string; itemKey: string; result: string }>;
        }
      ).items;

      return { auditId: audit.id, items };
    }

    it('enforces 401 unauthenticated, 403 MFA_REQUIRED, 403 RBAC (VIEWER & unassigned AUDITOR), 404 cross-org & wrong-audit itemId, and 422 invalid input', async () => {
      const ownerA = await createOwnerWithMfa('ws-a');
      const ownerNoMfa = await createOwnerWithoutMfa('ws-nomfa');
      const ownerB = await createOwnerWithMfa('ws-b');

      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'v1');
      const unassignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'unassigned');
      const assignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'assigned');

      const { auditId: auditA1, items: itemsA1 } = await bootstrapInternalWebsiteAudit(ownerA);
      const { auditId: auditA2, items: itemsA2 } = await bootstrapInternalWebsiteAudit(ownerA);

      await getRepositories().audits.setAssignees(ownerA.orgId, auditA1, [assignedAuditorA.userId]);

      const firstItemId = itemsA1[0]!.id;

      // 1. Unauthenticated -> 401
      const unauthRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items/${firstItemId}`, {
          method: 'PATCH',
          body: { result: ItemResult.PASS },
        }),
        { params: Promise.resolve({ id: auditA1, itemId: firstItemId }) },
      );
      expect(unauthRes.status).toBe(401);

      // 2. Owner without MFA -> 403 MFA_REQUIRED
      const noMfaRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items/${firstItemId}`, {
          method: 'PATCH',
          jar: ownerNoMfa.jar,
          body: { result: ItemResult.PASS },
        }),
        { params: Promise.resolve({ id: auditA1, itemId: firstItemId }) },
      );
      expect(noMfaRes.status).toBe(403);
      expect(((await noMfaRes.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. VIEWER -> 403 FORBIDDEN
      const viewerRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items/${firstItemId}`, {
          method: 'PATCH',
          jar: viewerA.jar,
          body: { result: ItemResult.PASS },
        }),
        { params: Promise.resolve({ id: auditA1, itemId: firstItemId }) },
      );
      expect(viewerRes.status).toBe(403);

      // 4. Unassigned AUDITOR in same org -> 403 FORBIDDEN (even if body would fail Zod 422!)
      const unassignedRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items/${firstItemId}`, {
          method: 'PATCH',
          jar: unassignedAuditorA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: auditA1, itemId: firstItemId }) },
      );
      expect(unassignedRes.status).toBe(403);

      // 5. Cross-org Owner B -> 404 NOT_FOUND (never 403!)
      const crossOrgRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items/${firstItemId}`, {
          method: 'PATCH',
          jar: ownerB.jar,
          body: { result: ItemResult.PASS },
        }),
        { params: Promise.resolve({ id: auditA1, itemId: firstItemId }) },
      );
      expect(crossOrgRes.status).toBe(404);

      // 6. Wrong-audit itemId in the SAME org -> 404 NOT_FOUND
      const wrongAuditRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items/${itemsA2[0]!.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { result: ItemResult.PASS },
        }),
        { params: Promise.resolve({ id: auditA1, itemId: itemsA2[0]!.id }) },
      );
      expect(wrongAuditRes.status).toBe(404);
      expect(auditA2).not.toBe(auditA1);

      // 7. Invalid Zod payload (empty object & unknown result) -> 422 VALIDATION_ERROR
      const emptyPatchRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items/${firstItemId}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: auditA1, itemId: firstItemId }) },
      );
      expect(emptyPatchRes.status).toBe(422);

      const badResultRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items/${firstItemId}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { result: 'INVALID_STATUS' },
        }),
        { params: Promise.resolve({ id: auditA1, itemId: firstItemId }) },
      );
      expect(badResultRes.status).toBe(422);
    });

    it('sets testedBy and testedAt automatically on result change, preserves per-field last-write-wins (FR-37), logs activity, and blocks edits on CLOSED audits (409)', async () => {
      const owner = await createOwnerWithMfa('ws-lww');
      const lead = await inviteAndJoinMember(owner.jar, 'LEAD_AUDITOR', 'lead1');
      const auditor = await inviteAndJoinMember(owner.jar, 'AUDITOR', 'aud1');

      const { auditId, items } = await bootstrapInternalWebsiteAudit(owner);
      await getRepositories().audits.setAssignees(owner.orgId, auditId, [auditor.userId]);

      const targetItem = items[0]!;

      // 1. Assigned AUDITOR sets result = FAIL -> automatically populates testedBy & testedAt
      const failRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${targetItem.id}`, {
          method: 'PATCH',
          jar: auditor.jar,
          body: { result: ItemResult.FAIL },
        }),
        { params: Promise.resolve({ id: auditId, itemId: targetItem.id }) },
      );
      expect(failRes.status).toBe(200);
      const afterFail = (
        (await failRes.json()) as {
          item: {
            result: string;
            notes: string | null;
            testedBy: { id: string; name: string } | null;
            testedAt: string | null;
            evidenceCount: number;
          };
        }
      ).item;
      expect(afterFail.result).toBe(ItemResult.FAIL);
      expect(afterFail.testedBy).toEqual({
        id: auditor.userId,
        name: auditor.userName,
      });
      expect(afterFail.testedAt).not.toBeNull();
      expect(afterFail.evidenceCount).toBe(0);

      // 2. Debounced notes-only PATCH by LEAD_AUDITOR updates `notes` WITHOUT clobbering `result` or `testedBy` (FR-37 per-field LWW!)
      const notesOnlyRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${targetItem.id}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: { notes: 'Confirmed missing HSTS header on https://portal.example.test.' },
        }),
        { params: Promise.resolve({ id: auditId, itemId: targetItem.id }) },
      );
      expect(notesOnlyRes.status).toBe(200);
      const afterNotes = (
        (await notesOnlyRes.json()) as {
          item: {
            result: string;
            notes: string | null;
            testedBy: { id: string; name: string } | null;
          };
        }
      ).item;
      expect(afterNotes.result).toBe(ItemResult.FAIL);
      expect(afterNotes.notes).toBe(
        'Confirmed missing HSTS header on https://portal.example.test.',
      );
      expect(afterNotes.testedBy?.id).toBe(auditor.userId);

      // 3. Subsequent result-only PATCH (`PARTIAL`) updates `result` & `testedBy` WITHOUT clobbering `notes`
      const partialRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${targetItem.id}`, {
          method: 'PATCH',
          jar: lead.jar,
          body: { result: ItemResult.PARTIAL },
        }),
        { params: Promise.resolve({ id: auditId, itemId: targetItem.id }) },
      );
      expect(partialRes.status).toBe(200);
      const afterPartial = (
        (await partialRes.json()) as {
          item: {
            result: string;
            notes: string | null;
            testedBy: { id: string; name: string } | null;
          };
        }
      ).item;
      expect(afterPartial.result).toBe(ItemResult.PARTIAL);
      expect(afterPartial.notes).toBe(
        'Confirmed missing HSTS header on https://portal.example.test.',
      );
      expect(afterPartial.testedBy?.id).toBe(lead.userId);

      // 4. ActivityLog recorded all three per-field writes (FR-37: "with the activity feed showing both")
      const logs = await getRepositories().activity.list(owner.orgId, {
        entityType: 'AuditItem',
        entityId: targetItem.id,
      });
      expect(logs.filter((l) => l.action === ActivityAction.ITEM_RESULT_UPDATED)).toHaveLength(3);

      // 5. Resetting result to NOT_STARTED clears `testedBy` and `testedAt`
      const resetRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${targetItem.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { result: ItemResult.NOT_STARTED },
        }),
        { params: Promise.resolve({ id: auditId, itemId: targetItem.id }) },
      );
      expect(resetRes.status).toBe(200);
      const afterReset = (
        (await resetRes.json()) as {
          item: { result: string; testedBy: unknown; testedAt: string | null };
        }
      ).item;
      expect(afterReset.result).toBe(ItemResult.NOT_STARTED);
      expect(afterReset.testedBy).toBeNull();
      expect(afterReset.testedAt).toBeNull();

      // 6. Once audit is PUBLISHED / CLOSED, checklist item mutations are rejected with 409 CONFLICT
      await getRepositories().audits.update(owner.orgId, auditId, {
        status: AuditStatus.CLOSED,
        closedAt: new Date(),
      });
      const closedPatchRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${targetItem.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: { result: ItemResult.PASS },
        }),
        { params: Promise.resolve({ id: auditId, itemId: targetItem.id }) },
      );
      expect(closedPatchRes.status).toBe(409);
    });
  },
);
