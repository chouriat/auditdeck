import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ActivityAction, type TemplateContent } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import {
  DELETE as deleteAuditeeRoute,
  GET as getAuditeeRoute,
  PATCH as patchAuditeeRoute,
} from '../src/app/api/v1/auditees/[id]/route';
import {
  GET as listAuditeesRoute,
  POST as createAuditeeRoute,
} from '../src/app/api/v1/auditees/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import {
  DELETE as deleteTargetRoute,
  GET as getTargetRoute,
  PATCH as patchTargetRoute,
} from '../src/app/api/v1/targets/[id]/route';
import {
  GET as listTargetsRoute,
  POST as createTargetRoute,
} from '../src/app/api/v1/targets/route';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.71',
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

function makeMinimalTemplateContent(keySuffix: string): TemplateContent {
  return {
    key: `tmpl-${keySuffix}`,
    name: `Template ${keySuffix}`,
    version: 1,
    objectives: ['VULNERABILITY_CONFIGURATION'],
    recommendedParties: ['SECOND_PARTY'],
    areas: [
      {
        key: 'web-surface',
        number: 1,
        title: 'Web surface',
        objective: 'Check HTTPS and security headers',
        items: [
          {
            key: 'https-only',
            title: 'HTTPS enforced',
            why: 'Prevents downgrade and MITM attacks.',
            howToTest: ['Request HTTP endpoint and verify redirect + HSTS.'],
            passCriteria: 'All endpoints redirect to HTTPS and serve HSTS.',
            tools: ['curl'],
            references: ['OWASP ASVS V9'],
            defaultSeverity: 'HIGH',
            appliesTo: ['WEBSITE'],
            remediationHint: 'Redirect HTTP to HTTPS and enable HSTS.',
          },
        ],
      },
    ],
  };
}

describe.skipIf(!canRun)(
  'Task 3.1 Auditees and targets API integration tests (PostgreSQL 16)',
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

      await enableMfaOnJar(jar, password);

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
        userId: meJson.user.id,
        orgId: meJson.organization.id,
        orgName: meJson.organization.name,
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

      const jar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          body: {
            name: `${role} ${tag}`,
            email,
            password,
            inviteToken: token,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      if (role === 'LEAD_AUDITOR') {
        await enableMfaOnJar(jar, password);
      }

      const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; email: string };
      };

      return {
        jar,
        userId: meJson.user.id,
        email,
      };
    }

    it('returns 401 UNAUTHENTICATED across all auditee and target endpoints when no session is provided', async () => {
      const idContext = { params: Promise.resolve({ id: 'missing-id' }) };

      expect((await listAuditeesRoute(buildRequest('/api/v1/auditees'))).status).toBe(401);
      expect(
        (
          await createAuditeeRoute(
            buildRequest('/api/v1/auditees', {
              method: 'POST',
              body: { name: 'Unauth Supplier' },
            }),
          )
        ).status,
      ).toBe(401);
      expect(
        (await getAuditeeRoute(buildRequest('/api/v1/auditees/missing-id'), idContext)).status,
      ).toBe(401);
      expect(
        (
          await patchAuditeeRoute(
            buildRequest('/api/v1/auditees/missing-id', {
              method: 'PATCH',
              body: { name: 'Updated' },
            }),
            idContext,
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await deleteAuditeeRoute(
            buildRequest('/api/v1/auditees/missing-id', { method: 'DELETE' }),
            idContext,
          )
        ).status,
      ).toBe(401);

      expect((await listTargetsRoute(buildRequest('/api/v1/targets'))).status).toBe(401);
      expect(
        (
          await createTargetRoute(
            buildRequest('/api/v1/targets', {
              method: 'POST',
              body: {
                auditeeId: 'aud-1',
                name: 'Portal',
                type: 'WEBSITE',
                environment: 'production',
              },
            }),
          )
        ).status,
      ).toBe(401);
      expect(
        (await getTargetRoute(buildRequest('/api/v1/targets/missing-id'), idContext)).status,
      ).toBe(401);
      expect(
        (
          await patchTargetRoute(
            buildRequest('/api/v1/targets/missing-id', {
              method: 'PATCH',
              body: { name: 'Updated' },
            }),
            idContext,
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await deleteTargetRoute(
            buildRequest('/api/v1/targets/missing-id', { method: 'DELETE' }),
            idContext,
          )
        ).status,
      ).toBe(401);
    });

    it('supports full auditee & target CRUD, guards isSelf & referenced deletes (409), normalizes per-type identifiers, and logs activity', async () => {
      const owner = await createOwnerWithMfa('crud');
      const repos = getRepositories();

      // 1. Organization bootstrap created the isSelf auditee; it cannot be duplicated or deleted (409)
      const initialListRes = await listAuditeesRoute(
        buildRequest('/api/v1/auditees', { jar: owner.jar }),
      );
      expect(initialListRes.status).toBe(200);
      const initialListJson = (await initialListRes.json()) as {
        auditees: Array<{ id: string; name: string; isSelf: boolean; targetCount: number }>;
      };
      expect(initialListJson.auditees).toHaveLength(1);
      const selfAuditee = initialListJson.auditees[0]!;
      expect(selfAuditee.isSelf).toBe(true);
      expect(selfAuditee.name).toBe(owner.orgName);

      const deleteSelfRes = await deleteAuditeeRoute(
        buildRequest(`/api/v1/auditees/${selfAuditee.id}`, {
          method: 'DELETE',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: selfAuditee.id }) },
      );
      expect(deleteSelfRes.status).toBe(409);

      const duplicateSelfRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: owner.jar,
          body: { name: 'Second Self', isSelf: true },
        }),
      );
      expect(duplicateSelfRes.status).toBe(409);

      // 2. Create a supplier auditee with primary contact
      const createSupplierRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: owner.jar,
          body: {
            name: 'CloudVault Payments',
            contacts: [
              {
                name: 'Samira Haddad',
                email: 'samira@cloudvault.example',
                role: 'CISO',
              },
            ],
          },
        }),
      );
      expect(createSupplierRes.status).toBe(201);
      const { auditee: supplier } = (await createSupplierRes.json()) as {
        auditee: {
          id: string;
          name: string;
          isSelf: boolean;
          contacts: Array<{ name: string; email?: string; role?: string }>;
        };
      };
      expect(supplier.isSelf).toBe(false);
      expect(supplier.contacts).toHaveLength(1);

      // 3. Update supplier auditee name & contacts
      const patchSupplierRes = await patchAuditeeRoute(
        buildRequest(`/api/v1/auditees/${supplier.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: {
            name: 'CloudVault Payments EU',
            contacts: [
              { name: 'Samira Haddad', email: 'samira@cloudvault.example', role: 'VP Security' },
            ],
          },
        }),
        { params: Promise.resolve({ id: supplier.id }) },
      );
      expect(patchSupplierRes.status).toBe(200);
      const patchedSupplierJson = (await patchSupplierRes.json()) as {
        auditee: { name: string; contacts: Array<{ role?: string }> };
      };
      expect(patchedSupplierJson.auditee.name).toBe('CloudVault Payments EU');
      expect(patchedSupplierJson.auditee.contacts[0]?.role).toBe('VP Security');

      // 4. Create WEBSITE, MOBILE_IOS, and ORGANIZATION targets and verify per-type identifier normalization
      const createWebTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: supplier.id,
            name: 'Checkout Web App',
            type: 'WEBSITE',
            environment: 'production',
            identifiers: {
              urls: ['https://pay.cloudvault.example'],
              domains: ['pay.cloudvault.example'],
              // Non-applicable keys for WEBSITE should be normalized away
              ipRanges: ['203.0.113.0/24'],
              bundleIds: ['com.cloudvault.ignored'],
            },
            techStack: {
              technologies: ['Next.js', 'PostgreSQL'],
              notes: 'Cloudflare WAF',
            },
            ownerContact: {
              name: 'Alex Martin',
              email: 'alex@cloudvault.example',
              role: 'Platform Lead',
            },
          },
        }),
      );
      expect(createWebTargetRes.status).toBe(201);
      const { target: webTarget } = (await createWebTargetRes.json()) as {
        target: {
          id: string;
          type: string;
          identifiers: {
            urls: string[];
            domains: string[];
            ipRanges: string[];
            bundleIds: string[];
          };
          ownerContact: { name: string } | null;
        };
      };
      expect(webTarget.identifiers.urls).toEqual(['https://pay.cloudvault.example']);
      expect(webTarget.identifiers.domains).toEqual(['pay.cloudvault.example']);
      expect(webTarget.identifiers.ipRanges).toEqual([]);
      expect(webTarget.identifiers.bundleIds).toEqual([]);
      expect(webTarget.ownerContact?.name).toBe('Alex Martin');

      const createOrgTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: supplier.id,
            name: 'CloudVault ISMS Scope',
            type: 'ORGANIZATION',
            environment: 'corporate',
            identifiers: {
              urls: ['https://corp.cloudvault.example'],
              domains: ['corp.cloudvault.example'],
              ipRanges: ['198.51.100.0/24'],
            },
          },
        }),
      );
      expect(createOrgTargetRes.status).toBe(201);
      const { target: orgTarget } = (await createOrgTargetRes.json()) as {
        target: {
          id: string;
          identifiers: Record<string, string[]>;
        };
      };
      expect(orgTarget.identifiers).toEqual({
        urls: [],
        domains: [],
        bundleIds: [],
        apiBaseUrls: [],
        ipRanges: [],
        cloudAccounts: [],
      });

      // 5. Filter targets via GET /api/v1/targets?auditeeId=...&type=WEBSITE and fetch single target
      const filteredTargetsRes = await listTargetsRoute(
        buildRequest(`/api/v1/targets?auditeeId=${supplier.id}&type=WEBSITE`, {
          jar: owner.jar,
        }),
      );
      expect(filteredTargetsRes.status).toBe(200);
      const filteredTargetsJson = (await filteredTargetsRes.json()) as {
        targets: Array<{ id: string }>;
      };
      expect(filteredTargetsJson.targets.map((t) => t.id)).toEqual([webTarget.id]);

      const getWebTargetRes = await getTargetRoute(
        buildRequest(`/api/v1/targets/${webTarget.id}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: webTarget.id }) },
      );
      expect(getWebTargetRes.status).toBe(200);

      // 6. PATCH target: changing type from WEBSITE -> INFRASTRUCTURE normalizes away urls/domains and clears ownerContact
      const patchTargetRes = await patchTargetRoute(
        buildRequest(`/api/v1/targets/${webTarget.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          body: {
            type: 'INFRASTRUCTURE',
            environment: 'staging',
            identifiers: {
              urls: ['https://ignored.cloudvault.example'],
              ipRanges: ['203.0.113.0/24'],
              cloudAccounts: ['aws:123456789012'],
            },
            ownerContact: null,
          },
        }),
        { params: Promise.resolve({ id: webTarget.id }) },
      );
      expect(patchTargetRes.status).toBe(200);
      const patchedTargetJson = (await patchTargetRes.json()) as {
        target: {
          type: string;
          environment: string;
          ownerContact: unknown;
          identifiers: {
            urls: string[];
            domains: string[];
            ipRanges: string[];
            cloudAccounts: string[];
          };
        };
      };
      expect(patchedTargetJson.target.type).toBe('INFRASTRUCTURE');
      expect(patchedTargetJson.target.environment).toBe('staging');
      expect(patchedTargetJson.target.ownerContact).toBeNull();
      expect(patchedTargetJson.target.identifiers.urls).toEqual([]);
      expect(patchedTargetJson.target.identifiers.domains).toEqual([]);
      expect(patchedTargetJson.target.identifiers.ipRanges).toEqual(['203.0.113.0/24']);
      expect(patchedTargetJson.target.identifiers.cloudAccounts).toEqual(['aws:123456789012']);

      // 7. Deleting supplier auditee while targets exist returns 409 CONFLICT
      const blockedDeleteSupplierRes = await deleteAuditeeRoute(
        buildRequest(`/api/v1/auditees/${supplier.id}`, {
          method: 'DELETE',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: supplier.id }) },
      );
      expect(blockedDeleteSupplierRes.status).toBe(409);

      // 8. Delete both targets, then delete supplier auditee succeeds (200)
      const delTarget1 = await deleteTargetRoute(
        buildRequest(`/api/v1/targets/${webTarget.id}`, {
          method: 'DELETE',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: webTarget.id }) },
      );
      expect(delTarget1.status).toBe(200);

      const delTarget2 = await deleteTargetRoute(
        buildRequest(`/api/v1/targets/${orgTarget.id}`, {
          method: 'DELETE',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: orgTarget.id }) },
      );
      expect(delTarget2.status).toBe(200);

      const delSupplierRes = await deleteAuditeeRoute(
        buildRequest(`/api/v1/auditees/${supplier.id}`, {
          method: 'DELETE',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: supplier.id }) },
      );
      expect(delSupplierRes.status).toBe(200);

      // 9. Verify ActivityLog recorded auditee & target lifecycle events
      const logs = await repos.activity.list(owner.orgId, { limit: 50 });
      const actions = new Set(logs.map((entry) => entry.action));
      expect(actions.has(ActivityAction.AUDITEE_CREATED)).toBe(true);
      expect(actions.has(ActivityAction.AUDITEE_UPDATED)).toBe(true);
      expect(actions.has(ActivityAction.AUDITEE_DELETED)).toBe(true);
      expect(actions.has(ActivityAction.TARGET_CREATED)).toBe(true);
      expect(actions.has(ActivityAction.TARGET_UPDATED)).toBe(true);
      expect(actions.has(ActivityAction.TARGET_DELETED)).toBe(true);
    });

    it('enforces role permissions (403 for VIEWER, read-only for AUDITOR, full manage for LEAD_AUDITOR) and filters auditee audit history for AUDITOR', async () => {
      const owner = await createOwnerWithMfa('rbac');
      const leadAuditor = await inviteAndJoinMember(owner.jar, 'LEAD_AUDITOR', 'rbac');
      const auditor = await inviteAndJoinMember(owner.jar, 'AUDITOR', 'rbac');
      const viewer = await inviteAndJoinMember(owner.jar, 'VIEWER', 'rbac');

      // LEAD_AUDITOR can create auditee and target
      const createAuditeeRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: leadAuditor.jar,
          body: { name: 'Lead Managed Vendor' },
        }),
      );
      expect(createAuditeeRes.status).toBe(201);
      const { auditee } = (await createAuditeeRes.json()) as { auditee: { id: string } };

      const createTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: leadAuditor.jar,
          body: {
            auditeeId: auditee.id,
            name: 'Vendor API',
            type: 'WEB_API',
            environment: 'production',
            identifiers: {
              apiBaseUrls: ['https://api.vendor.example/v1'],
              domains: ['api.vendor.example'],
            },
          },
        }),
      );
      expect(createTargetRes.status).toBe(201);
      const { target } = (await createTargetRes.json()) as { target: { id: string } };

      // VIEWER receives 403 on all auditee and target endpoints
      expect(
        (await listAuditeesRoute(buildRequest('/api/v1/auditees', { jar: viewer.jar }))).status,
      ).toBe(403);
      expect(
        (
          await getAuditeeRoute(
            buildRequest(`/api/v1/auditees/${auditee.id}`, { jar: viewer.jar }),
            {
              params: Promise.resolve({ id: auditee.id }),
            },
          )
        ).status,
      ).toBe(403);
      expect(
        (await listTargetsRoute(buildRequest('/api/v1/targets', { jar: viewer.jar }))).status,
      ).toBe(403);
      expect(
        (
          await getTargetRoute(buildRequest(`/api/v1/targets/${target.id}`, { jar: viewer.jar }), {
            params: Promise.resolve({ id: target.id }),
          })
        ).status,
      ).toBe(403);

      // AUDITOR receives 200 on GET, and 403 on POST/PATCH/DELETE
      expect(
        (await listAuditeesRoute(buildRequest('/api/v1/auditees', { jar: auditor.jar }))).status,
      ).toBe(200);
      expect(
        (await listTargetsRoute(buildRequest('/api/v1/targets', { jar: auditor.jar }))).status,
      ).toBe(200);
      expect(
        (
          await getTargetRoute(buildRequest(`/api/v1/targets/${target.id}`, { jar: auditor.jar }), {
            params: Promise.resolve({ id: target.id }),
          })
        ).status,
      ).toBe(200);

      expect(
        (
          await createAuditeeRoute(
            buildRequest('/api/v1/auditees', {
              method: 'POST',
              jar: auditor.jar,
              body: { name: 'Auditor Blocked' },
            }),
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await patchAuditeeRoute(
            buildRequest(`/api/v1/auditees/${auditee.id}`, {
              method: 'PATCH',
              jar: auditor.jar,
              body: { name: 'Auditor Rename' },
            }),
            { params: Promise.resolve({ id: auditee.id }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await deleteAuditeeRoute(
            buildRequest(`/api/v1/auditees/${auditee.id}`, {
              method: 'DELETE',
              jar: auditor.jar,
            }),
            { params: Promise.resolve({ id: auditee.id }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await createTargetRoute(
            buildRequest('/api/v1/targets', {
              method: 'POST',
              jar: auditor.jar,
              body: {
                auditeeId: auditee.id,
                name: 'Blocked Target',
                type: 'WEBSITE',
                environment: 'production',
              },
            }),
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await patchTargetRoute(
            buildRequest(`/api/v1/targets/${target.id}`, {
              method: 'PATCH',
              jar: auditor.jar,
              body: { environment: 'staging' },
            }),
            { params: Promise.resolve({ id: target.id }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await deleteTargetRoute(
            buildRequest(`/api/v1/targets/${target.id}`, {
              method: 'DELETE',
              jar: auditor.jar,
            }),
            { params: Promise.resolve({ id: target.id }) },
          )
        ).status,
      ).toBe(403);

      // Seed two audits on `auditee` (one assigned to `auditor`, one unassigned) and verify RBAC audit history filtering + 409 referenced target delete
      const repos = getRepositories();
      const createdTemplate = await repos.templates.createOrgTemplate(
        owner.orgId,
        makeMinimalTemplateContent(randomUUID().slice(0, 8)),
      );
      const templateVersionId = createdTemplate.versions[0]!.id;

      const assignedAudit = await repos.audits.create(owner.orgId, {
        auditeeId: auditee.id,
        title: 'Assigned Vendor API Audit',
        leadId: leadAuditor.userId,
        party: 'SECOND_PARTY',
        objectives: ['VULNERABILITY_CONFIGURATION'],
        targetIds: [target.id],
        templateVersionIds: [templateVersionId],
        assigneeIds: [auditor.userId],
      });
      await repos.audits.create(owner.orgId, {
        auditeeId: auditee.id,
        title: 'Unassigned Vendor API Audit',
        leadId: owner.userId,
        party: 'SECOND_PARTY',
        objectives: ['VULNERABILITY_CONFIGURATION'],
        targetIds: [target.id],
        templateVersionIds: [templateVersionId],
      });

      const ownerDetailRes = await getAuditeeRoute(
        buildRequest(`/api/v1/auditees/${auditee.id}`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditee.id }) },
      );
      expect(ownerDetailRes.status).toBe(200);
      const ownerDetailJson = (await ownerDetailRes.json()) as {
        audits: Array<{ id: string }>;
      };
      expect(ownerDetailJson.audits).toHaveLength(2);

      const auditorDetailRes = await getAuditeeRoute(
        buildRequest(`/api/v1/auditees/${auditee.id}`, { jar: auditor.jar }),
        { params: Promise.resolve({ id: auditee.id }) },
      );
      expect(auditorDetailRes.status).toBe(200);
      const auditorDetailJson = (await auditorDetailRes.json()) as {
        audits: Array<{ id: string }>;
      };
      expect(auditorDetailJson.audits.map((a) => a.id)).toEqual([assignedAudit.id]);

      // Target referenced by an audit cannot be deleted (409 CONFLICT)
      const deleteReferencedTargetRes = await deleteTargetRoute(
        buildRequest(`/api/v1/targets/${target.id}`, {
          method: 'DELETE',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: target.id }) },
      );
      expect(deleteReferencedTargetRes.status).toBe(409);
    });

    it('enforces strict cross-organization isolation with 404 (never 403) across auditees and targets', async () => {
      const orgA = await createOwnerWithMfa('iso-a');
      const orgB = await createOwnerWithMfa('iso-b');

      const createOrgAAuditeeRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: orgA.jar,
          body: { name: 'Org A Private Supplier' },
        }),
      );
      expect(createOrgAAuditeeRes.status).toBe(201);
      const { auditee: orgAAuditee } = (await createOrgAAuditeeRes.json()) as {
        auditee: { id: string };
      };

      const createOrgATargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: orgA.jar,
          body: {
            auditeeId: orgAAuditee.id,
            name: 'Org A Private Portal',
            type: 'WEBSITE',
            environment: 'production',
            identifiers: {
              urls: ['https://private.orga.example'],
              domains: ['private.orga.example'],
            },
          },
        }),
      );
      expect(createOrgATargetRes.status).toBe(201);
      const { target: orgATarget } = (await createOrgATargetRes.json()) as {
        target: { id: string };
      };

      // Org B cannot read, update, or delete Org A's auditee or target (must be 404, not 403)
      const auditeeCtx = { params: Promise.resolve({ id: orgAAuditee.id }) };
      const targetCtx = { params: Promise.resolve({ id: orgATarget.id }) };

      expect(
        (
          await getAuditeeRoute(
            buildRequest(`/api/v1/auditees/${orgAAuditee.id}`, { jar: orgB.jar }),
            auditeeCtx,
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await patchAuditeeRoute(
            buildRequest(`/api/v1/auditees/${orgAAuditee.id}`, {
              method: 'PATCH',
              jar: orgB.jar,
              body: { name: 'Hijack' },
            }),
            auditeeCtx,
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await deleteAuditeeRoute(
            buildRequest(`/api/v1/auditees/${orgAAuditee.id}`, {
              method: 'DELETE',
              jar: orgB.jar,
            }),
            auditeeCtx,
          )
        ).status,
      ).toBe(404);

      expect(
        (
          await getTargetRoute(
            buildRequest(`/api/v1/targets/${orgATarget.id}`, { jar: orgB.jar }),
            targetCtx,
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await patchTargetRoute(
            buildRequest(`/api/v1/targets/${orgATarget.id}`, {
              method: 'PATCH',
              jar: orgB.jar,
              body: { name: 'Hijack' },
            }),
            targetCtx,
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await deleteTargetRoute(
            buildRequest(`/api/v1/targets/${orgATarget.id}`, {
              method: 'DELETE',
              jar: orgB.jar,
            }),
            targetCtx,
          )
        ).status,
      ).toBe(404);

      // Org B cannot create a target pointing to Org A's auditeeId, nor reassign its own target to Org A's auditeeId
      expect(
        (
          await createTargetRoute(
            buildRequest('/api/v1/targets', {
              method: 'POST',
              jar: orgB.jar,
              body: {
                auditeeId: orgAAuditee.id,
                name: 'Cross-Tenant Target',
                type: 'WEBSITE',
                environment: 'production',
              },
            }),
          )
        ).status,
      ).toBe(404);

      const orgBAuditeesRes = await listAuditeesRoute(
        buildRequest('/api/v1/auditees', { jar: orgB.jar }),
      );
      const orgBAuditeesJson = (await orgBAuditeesRes.json()) as {
        auditees: Array<{ id: string }>;
      };
      expect(orgBAuditeesJson.auditees.some((a) => a.id === orgAAuditee.id)).toBe(false);

      const orgBSelfId = orgBAuditeesJson.auditees[0]!.id;
      const createOrgBTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: orgB.jar,
          body: {
            auditeeId: orgBSelfId,
            name: 'Org B Own Target',
            type: 'WEBSITE',
            environment: 'production',
          },
        }),
      );
      expect(createOrgBTargetRes.status).toBe(201);
      const { target: orgBTarget } = (await createOrgBTargetRes.json()) as {
        target: { id: string };
      };

      expect(
        (
          await patchTargetRoute(
            buildRequest(`/api/v1/targets/${orgBTarget.id}`, {
              method: 'PATCH',
              jar: orgB.jar,
              body: { auditeeId: orgAAuditee.id },
            }),
            { params: Promise.resolve({ id: orgBTarget.id }) },
          )
        ).status,
      ).toBe(404);

      const orgBTargetsRes = await listTargetsRoute(
        buildRequest('/api/v1/targets', { jar: orgB.jar }),
      );
      const orgBTargetsJson = (await orgBTargetsRes.json()) as {
        targets: Array<{ id: string }>;
      };
      expect(orgBTargetsJson.targets.some((t) => t.id === orgATarget.id)).toBe(false);
    });

    it('returns 422 VALIDATION_ERROR for malformed auditee/target payloads and non-HTTP(S) target URLs', async () => {
      const owner = await createOwnerWithMfa('validation');
      const listRes = await listAuditeesRoute(buildRequest('/api/v1/auditees', { jar: owner.jar }));
      const listJson = (await listRes.json()) as { auditees: Array<{ id: string }> };
      const selfId = listJson.auditees[0]!.id;

      // Blank auditee name & empty PATCH
      expect(
        (
          await createAuditeeRoute(
            buildRequest('/api/v1/auditees', {
              method: 'POST',
              jar: owner.jar,
              body: { name: '   ' },
            }),
          )
        ).status,
      ).toBe(422);
      expect(
        (
          await patchAuditeeRoute(
            buildRequest(`/api/v1/auditees/${selfId}`, {
              method: 'PATCH',
              jar: owner.jar,
              body: {},
            }),
            { params: Promise.resolve({ id: selfId }) },
          )
        ).status,
      ).toBe(422);

      // Invalid target query type & invalid target type
      expect(
        (
          await listTargetsRoute(
            buildRequest('/api/v1/targets?type=NOT_A_TYPE', { jar: owner.jar }),
          )
        ).status,
      ).toBe(422);
      expect(
        (
          await createTargetRoute(
            buildRequest('/api/v1/targets', {
              method: 'POST',
              jar: owner.jar,
              body: {
                auditeeId: selfId,
                name: 'Bad Type',
                type: 'MAINFRAME',
                environment: 'production',
              },
            }),
          )
        ).status,
      ).toBe(422);

      // Dangerous non-HTTP(S) URL schemes rejected with 422
      for (const badUrl of [
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'file:///etc/passwd',
      ]) {
        const badUrlRes = await createTargetRoute(
          buildRequest('/api/v1/targets', {
            method: 'POST',
            jar: owner.jar,
            body: {
              auditeeId: selfId,
              name: 'XSS URL Target',
              type: 'WEBSITE',
              environment: 'production',
              identifiers: {
                urls: [badUrl],
              },
            },
          }),
        );
        expect(badUrlRes.status).toBe(422);
      }

      // Empty PATCH on target -> 422
      const validTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: selfId,
            name: 'Valid Local Target',
            type: 'WEBSITE',
            environment: 'development',
            identifiers: {
              urls: ['http://localhost:8080'],
              domains: ['localhost'],
            },
          },
        }),
      );
      expect(validTargetRes.status).toBe(201);
      const { target: validTarget } = (await validTargetRes.json()) as { target: { id: string } };

      expect(
        (
          await patchTargetRoute(
            buildRequest(`/api/v1/targets/${validTarget.id}`, {
              method: 'PATCH',
              jar: owner.jar,
              body: {},
            }),
            { params: Promise.resolve({ id: validTarget.id }) },
          )
        ).status,
      ).toBe(422);
    });
  },
);
