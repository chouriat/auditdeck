import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  AuditStatus,
  ItemResult,
  RiskLevel,
  TargetType,
  type TemplateContent,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import {
  GET as listAuditCommentsRoute,
  POST as createAuditCommentRoute,
} from '../src/app/api/v1/audits/[id]/comments/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import {
  GET as listAuditItemsRoute,
  POST as createCustomAuditItemRoute,
} from '../src/app/api/v1/audits/[id]/items/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { POST as createTargetRoute } from '../src/app/api/v1/targets/route';
import { GET as getTemplateRoute } from '../src/app/api/v1/templates/[id]/route';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.180',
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
  'Task 4.3 Custom audit items, item comments, and audit activity feed integration tests (FR-35, FR-36 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 20;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 20 : nextIpOctet + 1;
      return `203.0.113.${octet}`;
    }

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
          ip: nextTestIp(),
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
          ip: nextTestIp(),
          body: { code },
        }),
      );
      expect(verifyRes.status).toBe(200);
      jar.ingest(verifyRes);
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

    async function bootstrapAuditFromWebTemplate(owner: {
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
      const items = (
        (await itemsRes.json()) as {
          items: Array<{ id: string; itemKey: string; isCustom: boolean }>;
        }
      ).items;

      return { auditId: audit.id, templateId: webTpl.id, items };
    }

    it('enforces 401, 403 MFA_REQUIRED, 403 RBAC (VIEWER & unassigned AUDITOR), 404 cross-org & wrong-audit item, and 422 validation across custom items, comments, and activity routes', async () => {
      const ownerA = await createOwnerWithMfa('t43-a');
      const ownerNoMfa = await createOwnerWithoutMfa('t43-nomfa');
      const ownerB = await createOwnerWithMfa('t43-b');

      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'v1');
      const unassignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'unassigned');
      const assignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'assigned');

      const { auditId: auditA1, items: itemsA1 } = await bootstrapAuditFromWebTemplate(ownerA);
      const { items: itemsA2 } = await bootstrapAuditFromWebTemplate(ownerA);

      await getRepositories().audits.setAssignees(ownerA.orgId, auditA1, [assignedAuditorA.userId]);

      // 1. Unauthenticated -> 401 across all 4 endpoints
      expect(
        (
          await createCustomAuditItemRoute(
            buildRequest(`/api/v1/audits/${auditA1}/items`, {
              method: 'POST',
              body: { areaKey: 'IG', title: 'Unauth custom check' },
            }),
            { params: Promise.resolve({ id: auditA1 }) },
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await listAuditCommentsRoute(buildRequest(`/api/v1/audits/${auditA1}/comments`), {
            params: Promise.resolve({ id: auditA1 }),
          })
        ).status,
      ).toBe(401);
      expect(
        (
          await createAuditCommentRoute(
            buildRequest(`/api/v1/audits/${auditA1}/comments`, {
              method: 'POST',
              body: { body: 'Unauth comment' },
            }),
            { params: Promise.resolve({ id: auditA1 }) },
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await listAuditActivityRoute(buildRequest(`/api/v1/audits/${auditA1}/activity`), {
            params: Promise.resolve({ id: auditA1 }),
          })
        ).status,
      ).toBe(401);

      // 2. Owner without MFA -> 403 MFA_REQUIRED
      const noMfaCustomRes = await createCustomAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items`, {
          method: 'POST',
          jar: ownerNoMfa.jar,
          body: { areaKey: 'IG', title: 'No MFA check' },
        }),
        { params: Promise.resolve({ id: auditA1 }) },
      );
      expect(noMfaCustomRes.status).toBe(403);
      expect(((await noMfaCustomRes.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. VIEWER and unassigned AUDITOR -> 403 FORBIDDEN on custom item, comments (read/write), and activity
      for (const restrictedJar of [viewerA.jar, unassignedAuditorA.jar]) {
        expect(
          (
            await createCustomAuditItemRoute(
              buildRequest(`/api/v1/audits/${auditA1}/items`, {
                method: 'POST',
                jar: restrictedJar,
                body: { areaKey: 'IG', title: 'Blocked custom check' },
              }),
              { params: Promise.resolve({ id: auditA1 }) },
            )
          ).status,
        ).toBe(403);
        expect(
          (
            await listAuditCommentsRoute(
              buildRequest(`/api/v1/audits/${auditA1}/comments`, { jar: restrictedJar }),
              { params: Promise.resolve({ id: auditA1 }) },
            )
          ).status,
        ).toBe(403);
        expect(
          (
            await createAuditCommentRoute(
              buildRequest(`/api/v1/audits/${auditA1}/comments`, {
                method: 'POST',
                jar: restrictedJar,
                body: { auditItemId: itemsA1[0]!.id, body: 'Blocked comment' },
              }),
              { params: Promise.resolve({ id: auditA1 }) },
            )
          ).status,
        ).toBe(403);
        expect(
          (
            await listAuditActivityRoute(
              buildRequest(`/api/v1/audits/${auditA1}/activity`, { jar: restrictedJar }),
              { params: Promise.resolve({ id: auditA1 }) },
            )
          ).status,
        ).toBe(403);
      }

      // 4. Cross-org Owner B -> 404 NOT_FOUND across all 4 endpoints
      expect(
        (
          await createCustomAuditItemRoute(
            buildRequest(`/api/v1/audits/${auditA1}/items`, {
              method: 'POST',
              jar: ownerB.jar,
              body: { areaKey: 'IG', title: 'Cross-org custom item' },
            }),
            { params: Promise.resolve({ id: auditA1 }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await listAuditCommentsRoute(
            buildRequest(`/api/v1/audits/${auditA1}/comments`, { jar: ownerB.jar }),
            { params: Promise.resolve({ id: auditA1 }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await createAuditCommentRoute(
            buildRequest(`/api/v1/audits/${auditA1}/comments`, {
              method: 'POST',
              jar: ownerB.jar,
              body: { body: 'Cross-org comment' },
            }),
            { params: Promise.resolve({ id: auditA1 }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await listAuditActivityRoute(
            buildRequest(`/api/v1/audits/${auditA1}/activity`, { jar: ownerB.jar }),
            { params: Promise.resolve({ id: auditA1 }) },
          )
        ).status,
      ).toBe(404);

      // 5. Wrong-audit auditItemId in same org -> 404 NOT_FOUND on comment list & create
      expect(
        (
          await listAuditCommentsRoute(
            buildRequest(`/api/v1/audits/${auditA1}/comments?auditItemId=${itemsA2[0]!.id}`, {
              jar: ownerA.jar,
            }),
            { params: Promise.resolve({ id: auditA1 }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await createAuditCommentRoute(
            buildRequest(`/api/v1/audits/${auditA1}/comments`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { auditItemId: itemsA2[0]!.id, body: 'Wrong audit item comment' },
            }),
            { params: Promise.resolve({ id: auditA1 }) },
          )
        ).status,
      ).toBe(404);

      // 6. Invalid inputs -> 422 VALIDATION_ERROR (unknown areaKey, unknown controls ref, empty comment, both item+finding)
      const unknownAreaRes = await createCustomAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items`, {
          method: 'POST',
          jar: assignedAuditorA.jar,
          body: { areaKey: 'NON_EXISTENT_AREA', title: 'Bad area check' },
        }),
        { params: Promise.resolve({ id: auditA1 }) },
      );
      expect(unknownAreaRes.status).toBe(422);

      const unknownControlRes = await createCustomAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditA1}/items`, {
          method: 'POST',
          jar: assignedAuditorA.jar,
          body: {
            areaKey: 'IG',
            title: 'Bad control check',
            controls: ['ISO27001-2022/A.99.99'],
          },
        }),
        { params: Promise.resolve({ id: auditA1 }) },
      );
      expect(unknownControlRes.status).toBe(422);

      const emptyCommentRes = await createAuditCommentRoute(
        buildRequest(`/api/v1/audits/${auditA1}/comments`, {
          method: 'POST',
          jar: assignedAuditorA.jar,
          body: { body: '   ' },
        }),
        { params: Promise.resolve({ id: auditA1 }) },
      );
      expect(emptyCommentRes.status).toBe(422);

      const dualTargetCommentRes = await createAuditCommentRoute(
        buildRequest(`/api/v1/audits/${auditA1}/comments`, {
          method: 'POST',
          jar: assignedAuditorA.jar,
          body: {
            body: 'Cannot target both item and finding',
            auditItemId: itemsA1[0]!.id,
            findingId: 'some-finding-id',
          },
        }),
        { params: Promise.resolve({ id: auditA1 }) },
      );
      expect(dualTargetCommentRes.status).toBe(422);
    });

    it('isolates custom items to their audit (leaving other audits & templates untouched), serializes concurrent CUST-01… keys, shares comments with assignees, and lists result changes in activity feed (PLAN 4.3 Verify)', async () => {
      const owner = await createOwnerWithMfa('t43-verify');
      const assignedAuditor = await inviteAndJoinMember(owner.jar, 'AUDITOR', 'team-aud');

      const {
        auditId: audit1Id,
        templateId: webTemplateId,
        items: initialAudit1Items,
      } = await bootstrapAuditFromWebTemplate(owner);
      const { auditId: audit2Id, items: initialAudit2Items } =
        await bootstrapAuditFromWebTemplate(owner);

      await getRepositories().audits.setAssignees(owner.orgId, audit1Id, [assignedAuditor.userId]);

      // Snapshot underlying system template before adding custom items
      const tplBeforeRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${webTemplateId}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: webTemplateId }) },
      );
      const tplBeforeContent = (
        (await tplBeforeRes.json()) as { activeVersion: { content: TemplateContent } }
      ).activeVersion.content;

      // 1. Assigned AUDITOR creates CUST-01 in Audit 1, followed by 2 concurrent custom items (CUST-02, CUST-03)
      const cust1Res = await createCustomAuditItemRoute(
        buildRequest(`/api/v1/audits/${audit1Id}/items`, {
          method: 'POST',
          jar: assignedAuditor.jar,
          body: {
            areaKey: 'IG',
            title: 'Verify GraphQL introspection disabled in production',
            defaultSeverity: RiskLevel.HIGH,
            controls: ['ISO27001-2022/A.8.9'],
          },
        }),
        { params: Promise.resolve({ id: audit1Id }) },
      );
      expect(cust1Res.status).toBe(201);
      const cust1 = (
        (await cust1Res.json()) as {
          item: {
            id: string;
            itemKey: string;
            templateKey: string | null;
            areaKey: string;
            isCustom: boolean;
            title: string;
          };
        }
      ).item;
      expect(cust1.itemKey).toBe('CUST-01');
      expect(cust1.isCustom).toBe(true);
      expect(cust1.templateKey).toBe('web-app-security-audit');
      expect(cust1.areaKey).toBe('IG');

      const [concurrentA, concurrentB] = await Promise.all([
        createCustomAuditItemRoute(
          buildRequest(`/api/v1/audits/${audit1Id}/items`, {
            method: 'POST',
            jar: owner.jar,
            body: { areaKey: 'AC', title: 'Concurrent custom tenant isolation check A' },
          }),
          { params: Promise.resolve({ id: audit1Id }) },
        ),
        createCustomAuditItemRoute(
          buildRequest(`/api/v1/audits/${audit1Id}/items`, {
            method: 'POST',
            jar: assignedAuditor.jar,
            body: { areaKey: 'AC', title: 'Concurrent custom tenant isolation check B' },
          }),
          { params: Promise.resolve({ id: audit1Id }) },
        ),
      ]);
      expect(concurrentA.status).toBe(201);
      expect(concurrentB.status).toBe(201);
      const concurrentKeys = [
        ((await concurrentA.json()) as { item: { itemKey: string } }).item.itemKey,
        ((await concurrentB.json()) as { item: { itemKey: string } }).item.itemKey,
      ].sort();
      expect(concurrentKeys).toEqual(['CUST-02', 'CUST-03']);

      // Verify Audit 1 now has +3 custom items, while Audit 2 and TemplateVersion are 100% untouched!
      const audit1ItemsAfter = (
        (await (
          await listAuditItemsRoute(
            buildRequest(`/api/v1/audits/${audit1Id}/items`, { jar: owner.jar }),
            { params: Promise.resolve({ id: audit1Id }) },
          )
        ).json()) as { items: Array<{ itemKey: string; isCustom: boolean }> }
      ).items;
      expect(audit1ItemsAfter).toHaveLength(initialAudit1Items.length + 3);
      expect(audit1ItemsAfter.filter((i) => i.isCustom).map((i) => i.itemKey)).toEqual([
        'CUST-01',
        'CUST-02',
        'CUST-03',
      ]);

      const audit2ItemsAfter = (
        (await (
          await listAuditItemsRoute(
            buildRequest(`/api/v1/audits/${audit2Id}/items`, { jar: owner.jar }),
            { params: Promise.resolve({ id: audit2Id }) },
          )
        ).json()) as { items: Array<{ itemKey: string; isCustom: boolean }> }
      ).items;
      expect(audit2ItemsAfter).toHaveLength(initialAudit2Items.length);
      expect(audit2ItemsAfter.some((i) => i.isCustom || i.itemKey.startsWith('CUST-'))).toBe(false);

      const tplAfterRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${webTemplateId}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: webTemplateId }) },
      );
      const tplAfterContent = (
        (await tplAfterRes.json()) as { activeVersion: { content: TemplateContent } }
      ).activeVersion.content;
      expect(tplAfterContent).toEqual(tplBeforeContent);

      // 2. Owner marks CUST-01 as FAIL and posts a comment; assigned AUDITOR sees the comment and replies
      const markFailRes = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${audit1Id}/items/${cust1.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: {
            result: ItemResult.FAIL,
            notes: 'Secret internal vulnerability note not logged in activity meta.',
          },
        }),
        { params: Promise.resolve({ id: audit1Id, itemId: cust1.id }) },
      );
      expect(markFailRes.status).toBe(200);

      const ownerCommentBody = 'Confirmed /graphql introspection returns full schema.';
      const createCommentRes = await createAuditCommentRoute(
        buildRequest(`/api/v1/audits/${audit1Id}/comments`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditItemId: cust1.id,
            body: ownerCommentBody,
          },
        }),
        { params: Promise.resolve({ id: audit1Id }) },
      );
      expect(createCommentRes.status).toBe(201);

      const assigneeListCommentsRes = await listAuditCommentsRoute(
        buildRequest(`/api/v1/audits/${audit1Id}/comments?auditItemId=${cust1.id}`, {
          jar: assignedAuditor.jar,
        }),
        { params: Promise.resolve({ id: audit1Id }) },
      );
      expect(assigneeListCommentsRes.status).toBe(200);
      const assigneeComments = (
        (await assigneeListCommentsRes.json()) as {
          comments: Array<{
            body: string;
            author: { id: string; name: string };
            auditItem: { id: string; itemKey: string } | null;
          }>;
        }
      ).comments;
      expect(assigneeComments).toHaveLength(1);
      expect(assigneeComments[0]?.body).toBe(ownerCommentBody);
      expect(assigneeComments[0]?.author).toEqual({
        id: owner.userId,
        name: owner.userName,
      });
      expect(assigneeComments[0]?.auditItem?.itemKey).toBe('CUST-01');

      // 3. Assigned AUDITOR fetches Audit 1's activity feed: lists audit.created, item.custom_created,
      // item.result_updated (with previousResult -> FAIL), and comment.created, without raw note/comment text
      // and without leaking Audit 2's events!
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${audit1Id}/activity`, { jar: assignedAuditor.jar }),
        { params: Promise.resolve({ id: audit1Id }) },
      );
      expect(activityRes.status).toBe(200);
      const entries = (
        (await activityRes.json()) as {
          entries: Array<{
            action: string;
            entityId: string;
            actor: { id: string; name: string } | null;
            meta: Record<string, unknown>;
          }>;
        }
      ).entries;

      const actions = entries.map((e) => e.action);
      expect(actions).toContain(ActivityAction.AUDIT_CREATED);
      expect(actions).toContain(ActivityAction.ITEM_CUSTOM_CREATED);
      expect(actions).toContain(ActivityAction.ITEM_RESULT_UPDATED);
      expect(actions).toContain(ActivityAction.COMMENT_CREATED);

      const resultUpdateEntry = entries.find(
        (e) => e.action === ActivityAction.ITEM_RESULT_UPDATED && e.meta.itemKey === 'CUST-01',
      );
      expect(resultUpdateEntry).toBeDefined();
      expect(resultUpdateEntry?.meta.previousResult).toBe(ItemResult.NOT_STARTED);
      expect(resultUpdateEntry?.meta.result).toBe(ItemResult.FAIL);
      expect(JSON.stringify(entries)).not.toContain('Secret internal vulnerability note');
      expect(JSON.stringify(entries)).not.toContain(ownerCommentBody);
      expect(entries.every((e) => e.entityId === audit1Id || e.meta.auditId === audit1Id)).toBe(
        true,
      );

      // 4. Adding a custom item to a CLOSED audit is rejected inside the transaction with 409 CONFLICT
      await getRepositories().audits.update(owner.orgId, audit1Id, {
        status: AuditStatus.CLOSED,
        closedAt: new Date(),
      });
      const closedCustomRes = await createCustomAuditItemRoute(
        buildRequest(`/api/v1/audits/${audit1Id}/items`, {
          method: 'POST',
          jar: owner.jar,
          body: { areaKey: 'IG', title: 'Should fail on closed audit' },
        }),
        { params: Promise.resolve({ id: audit1Id }) },
      );
      expect(closedCustomRes.status).toBe(409);
    });
  },
);
