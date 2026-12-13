import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  EventTrigger,
  generateAuditItems,
  TargetType,
  type TemplateContent,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { POST as resolveAuditProfileRoute } from '../src/app/api/v1/audit-profiles/resolve/route';
import { GET as getAuditProfilesRoute } from '../src/app/api/v1/audit-profiles/route';
import { POST as createAuditeeRoute } from '../src/app/api/v1/auditees/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { GET as getAuditRoute } from '../src/app/api/v1/audits/[id]/route';
import { GET as listAuditsRoute, POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as listFrameworksRoute } from '../src/app/api/v1/frameworks/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { PATCH as patchTargetRoute } from '../src/app/api/v1/targets/[id]/route';
import { POST as createTargetRoute } from '../src/app/api/v1/targets/route';
import { POST as cloneTemplateRoute } from '../src/app/api/v1/templates/[id]/clone/route';
import { GET as getTemplateRoute } from '../src/app/api/v1/templates/[id]/route';
import { PATCH as patchTemplateVersionRoute } from '../src/app/api/v1/templates/[id]/versions/[v]/route';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.91',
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
  'Task 4.1 New audit wizard, row-locked template versions, and target move guard integration tests (PostgreSQL 16)',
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

    async function createOwnerWithoutMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-nomfa-${tag}-${suffix}@example.test`;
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

      return { jar, email, password, suffix };
    }

    async function createOwnerWithMfa(tag: string) {
      const base = await createOwnerWithoutMfa(tag);
      await enableMfaOnJar(base.jar, base.password);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: base.jar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; email: string };
        organization: { id: string; name: string };
      };

      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return {
        jar: base.jar,
        email: base.email,
        password: base.password,
        userId: meJson.user.id,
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
      const meJson = (await meRes.json()) as { user: { id: string } };

      return { jar, userId: meJson.user.id, email };
    }

    it('enforces 401 unauthenticated, 403 MFA_REQUIRED, and 403 RBAC across audit-profiles, frameworks, and audits routes', async () => {
      const auditCtx = { params: Promise.resolve({ id: 'audit-1' }) };

      expect((await getAuditProfilesRoute(buildRequest('/api/v1/audit-profiles'))).status).toBe(
        401,
      );
      expect(
        (
          await resolveAuditProfileRoute(
            buildRequest('/api/v1/audit-profiles/resolve', {
              method: 'POST',
              body: { party: 'INTERNAL', objectives: ['COMPLIANCE'] },
            }),
          )
        ).status,
      ).toBe(401);
      expect((await listFrameworksRoute(buildRequest('/api/v1/frameworks'))).status).toBe(401);
      expect((await listAuditsRoute(buildRequest('/api/v1/audits'))).status).toBe(401);
      expect(
        (await createAuditRoute(buildRequest('/api/v1/audits', { method: 'POST', body: {} })))
          .status,
      ).toBe(401);
      expect((await getAuditRoute(buildRequest('/api/v1/audits/audit-1'), auditCtx)).status).toBe(
        401,
      );
      expect(
        (await listAuditItemsRoute(buildRequest('/api/v1/audits/audit-1/items'), auditCtx)).status,
      ).toBe(401);

      const unverifiedOwner = await createOwnerWithoutMfa('wiz-mfa');
      const mfaRes = await getAuditProfilesRoute(
        buildRequest('/api/v1/audit-profiles', { jar: unverifiedOwner.jar }),
      );
      expect(mfaRes.status).toBe(403);
      expect(((await mfaRes.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      const owner = await createOwnerWithMfa('wiz-rbac');
      const lead = await inviteAndJoinMember(owner.jar, 'LEAD_AUDITOR', 'wiz-rbac');
      const auditor = await inviteAndJoinMember(owner.jar, 'AUDITOR', 'wiz-rbac');
      const viewer = await inviteAndJoinMember(owner.jar, 'VIEWER', 'wiz-rbac');

      // VIEWER denied on all endpoints
      expect(
        (await getAuditProfilesRoute(buildRequest('/api/v1/audit-profiles', { jar: viewer.jar })))
          .status,
      ).toBe(403);
      expect(
        (await listFrameworksRoute(buildRequest('/api/v1/frameworks', { jar: viewer.jar }))).status,
      ).toBe(403);
      expect(
        (await listAuditsRoute(buildRequest('/api/v1/audits', { jar: viewer.jar }))).status,
      ).toBe(403);

      // AUDITOR can read profiles & frameworks, but cannot create audits (403)
      expect(
        (await getAuditProfilesRoute(buildRequest('/api/v1/audit-profiles', { jar: auditor.jar })))
          .status,
      ).toBe(200);
      expect(
        (
          await resolveAuditProfileRoute(
            buildRequest('/api/v1/audit-profiles/resolve', {
              method: 'POST',
              jar: auditor.jar,
              body: {
                party: AuditParty.EXTERNAL,
                objectives: [AuditObjective.COMPLIANCE],
              },
            }),
          )
        ).status,
      ).toBe(200);
      expect(
        (await listFrameworksRoute(buildRequest('/api/v1/frameworks', { jar: auditor.jar })))
          .status,
      ).toBe(200);
      expect(
        (
          await createAuditRoute(
            buildRequest('/api/v1/audits', {
              method: 'POST',
              jar: auditor.jar,
              body: {},
            }),
          )
        ).status,
      ).toBe(403);

      // LEAD_AUDITOR creates an internal website audit; unassigned AUDITOR gets 403 until assigned
      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: lead.jar,
          body: {
            auditeeId: owner.selfAuditeeId,
            name: 'RBAC Web App',
            type: TargetType.WEBSITE,
            identifiers: { urls: ['https://rbac.example.test'] },
            environment: 'production',
          },
        }),
      );
      const target = ((await targetRes.json()) as { target: { id: string } }).target;

      const tplListRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: lead.jar }),
      );
      const templates = (
        (await tplListRes.json()) as {
          templates: Array<{ key: string; versions: Array<{ id: string }> }>;
        }
      ).templates;
      const webVerId = templates.find((t) => t.key === 'web-app-security-audit')!.versions[0]!.id;

      const createRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: lead.jar,
          body: {
            auditeeId: owner.selfAuditeeId,
            targetIds: [target.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent team.',
            },
            objectiveDetails: {},
            templateVersionIds: [webVerId],
            scope: { inScope: ['https://rbac.example.test'] },
          },
        }),
      );
      expect(createRes.status).toBe(201);
      const createdAudit = ((await createRes.json()) as { audit: { id: string } }).audit;

      // Unassigned AUDITOR sees empty list and gets 403 on GET /audits/:id and GET /audits/:id/items
      const unassignedListRes = await listAuditsRoute(
        buildRequest('/api/v1/audits', { jar: auditor.jar }),
      );
      expect(((await unassignedListRes.json()) as { audits: unknown[] }).audits).toEqual([]);
      expect(
        (
          await getAuditRoute(
            buildRequest(`/api/v1/audits/${createdAudit.id}`, { jar: auditor.jar }),
            { params: Promise.resolve({ id: createdAudit.id }) },
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await listAuditItemsRoute(
            buildRequest(`/api/v1/audits/${createdAudit.id}/items`, { jar: auditor.jar }),
            { params: Promise.resolve({ id: createdAudit.id }) },
          )
        ).status,
      ).toBe(403);

      // Assign AUDITOR -> now sees the audit and its items (200)
      await getRepositories().audits.setAssignees(owner.orgId, createdAudit.id, [auditor.userId]);
      expect(
        (
          await getAuditRoute(
            buildRequest(`/api/v1/audits/${createdAudit.id}`, { jar: auditor.jar }),
            { params: Promise.resolve({ id: createdAudit.id }) },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await listAuditItemsRoute(
            buildRequest(`/api/v1/audits/${createdAudit.id}/items`, { jar: auditor.jar }),
            { params: Promise.resolve({ id: createdAudit.id }) },
          )
        ).status,
      ).toBe(200);
    });

    it('creates internal website vulnerability, external ISO 27001 compliance, and event-driven audits whose DB items match generateAuditItems, and validates 422/404 errors (PLAN 4.1 Verify)', async () => {
      const ownerA = await createOwnerWithMfa('wiz-parity-a');
      const ownerB = await createOwnerWithMfa('wiz-parity-b');

      // Load system templates & content
      const tplListRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: ownerA.jar }),
      );
      const allTemplates = (
        (await tplListRes.json()) as {
          templates: Array<{ id: string; key: string; versions: Array<{ id: string }> }>;
        }
      ).templates;

      async function getLatestTemplateVersion(key: string) {
        const summary = allTemplates.find((t) => t.key === key)!;
        const detailRes = await getTemplateRoute(
          buildRequest(`/api/v1/templates/${summary.id}`, { jar: ownerA.jar }),
          { params: Promise.resolve({ id: summary.id }) },
        );
        const detail = (await detailRes.json()) as {
          activeVersion: { id: string; content: TemplateContent };
        };
        return detail.activeVersion;
      }

      const webTplVer = await getLatestTemplateVersion('web-app-security-audit');
      const compTplVer = await getLatestTemplateVersion('security-program-compliance');
      const eventTplVer = await getLatestTemplateVersion('event-driven-review');

      // Create WEBSITE target on self auditee + client auditee with ORGANIZATION target
      const selfWebTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            name: 'Acme Customer Portal',
            type: TargetType.WEBSITE,
            identifiers: { urls: ['https://portal.acme.example.test'] },
            environment: 'production',
          },
        }),
      );
      const selfWebTarget = ((await selfWebTargetRes.json()) as { target: { id: string } }).target;

      const clientAuditeeRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            name: 'Nimbus Cloud SAS',
            isSelf: false,
          },
        }),
      );
      const clientAuditee = ((await clientAuditeeRes.json()) as { auditee: { id: string } })
        .auditee;

      const clientOrgTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: clientAuditee.id,
            name: 'Nimbus Cloud ISMS',
            type: TargetType.ORGANIZATION,
            environment: 'corporate',
          },
        }),
      );
      const clientOrgTarget = ((await clientOrgTargetRes.json()) as { target: { id: string } })
        .target;

      // Missing required details -> 422 with fields
      const missingDetailsRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [selfWebTarget.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {},
            objectiveDetails: {},
            templateVersionIds: [webTplVer.id],
            scope: { inScope: ['https://portal.acme.example.test'] },
          },
        }),
      );
      expect(missingDetailsRes.status).toBe(422);
      const missingBody = (await missingDetailsRes.json()) as {
        error: { code: string; fields: Record<string, string> };
      };
      expect(missingBody.error.code).toBe('VALIDATION_ERROR');
      expect(missingBody.error.fields.purpose).toBeDefined();
      expect(missingBody.error.fields.independenceNote).toBeDefined();

      // Mismatched auditeeIsSelf (INTERNAL targeting external client auditee) -> 422
      const wrongAuditeeKindRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: clientAuditee.id,
            targetIds: [clientOrgTarget.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent.',
            },
            objectiveDetails: {},
            templateVersionIds: [webTplVer.id],
            scope: { inScope: ['Nimbus ISMS'] },
          },
        }),
      );
      expect(wrongAuditeeKindRes.status).toBe(422);

      // (a) Create internal vulnerability audit of WEBSITE target -> DB items match generator
      const internalAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [selfWebTarget.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Auditors report to CISO and do not operate the portal.',
            },
            objectiveDetails: {},
            templateVersionIds: [webTplVer.id],
            scope: { inScope: ['https://portal.acme.example.test'] },
            authorization: null,
          },
        }),
      );
      expect(internalAuditRes.status).toBe(201);
      const internalCreated = (await internalAuditRes.json()) as {
        audit: { id: string; title: string; status: string };
      };
      expect(internalCreated.audit.status).toBe('DRAFT');
      expect(internalCreated.audit.title).toBe(
        'Website Security Audit Checklist for Acme Customer Portal',
      );

      const internalItemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${internalCreated.audit.id}/items`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: internalCreated.audit.id }) },
      );
      expect(internalItemsRes.status).toBe(200);
      const internalDbItems = (
        (await internalItemsRes.json()) as {
          items: Array<{
            itemKey: string;
            areaKey: string;
            templateKey: string | null;
            sortOrder: number;
          }>;
        }
      ).items;
      const expectedWebItems = generateAuditItems([webTplVer.content], [TargetType.WEBSITE]);
      expect(internalDbItems.map((i) => i.itemKey)).toEqual(expectedWebItems.map((i) => i.itemKey));
      expect(internalDbItems.some((i) => i.itemKey === 'SC-07' || i.itemKey === 'EH-06')).toBe(
        false,
      );

      // (b) Create external ISO 27001 compliance audit -> links AuditFramework and matches generator
      const externalAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: clientAuditee.id,
            targetIds: [clientOrgTarget.id],
            party: AuditParty.EXTERNAL,
            objectives: [AuditObjective.COMPLIANCE],
            partyDetails: {
              assessorFirm: 'Veritas Assurance LLP',
              accreditation: 'ISO_CERTIFICATION_BODY',
              engagementType: 'ISO27001_STAGE2',
              independenceDeclaration: 'Confirmed independent per ISO/IEC 17021-1.',
              periodUnderReview: { start: '2025-01-01', end: '2025-12-31' },
            },
            objectiveDetails: {
              COMPLIANCE: {
                frameworks: ['ISO27001-2022'],
              },
            },
            templateVersionIds: [compTplVer.id],
            scope: { inScope: ['Nimbus Cloud SAS corporate ISMS'] },
            authorization: {
              name: 'Jean-Luc Garnier',
              role: 'CEO',
              date: '2026-12-01',
            },
          },
        }),
      );
      expect(externalAuditRes.status).toBe(201);
      const externalCreated = (await externalAuditRes.json()) as {
        audit: {
          id: string;
          title: string;
          partyDetails: Record<string, unknown>;
          frameworks: Array<{ key: string }>;
        };
      };
      expect(externalCreated.audit.partyDetails.auditee).toBe(clientAuditee.id);
      expect(externalCreated.audit.frameworks.map((fw) => fw.key)).toEqual(['ISO27001-2022']);

      const externalItemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${externalCreated.audit.id}/items`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: externalCreated.audit.id }) },
      );
      const externalDbItems = (
        (await externalItemsRes.json()) as { items: Array<{ itemKey: string }> }
      ).items;
      const expectedCompItems = generateAuditItems([compTplVer.content], [TargetType.ORGANIZATION]);
      expect(externalDbItems.map((i) => i.itemKey)).toEqual(
        expectedCompItems.map((i) => i.itemKey),
      );

      // (c) Event-driven SECURITY_INCIDENT audit filters items by trigger
      const incidentAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [selfWebTarget.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.EVENT_DRIVEN],
            partyDetails: {
              purpose: 'MANAGEMENT_REQUEST',
              independenceNote: 'Independent IR review team.',
            },
            objectiveDetails: {
              EVENT_DRIVEN: {
                trigger: EventTrigger.SECURITY_INCIDENT,
                triggerDate: '2026-12-10',
                deadline: '2026-12-20',
              },
            },
            templateVersionIds: [eventTplVer.id],
            scope: { inScope: ['https://portal.acme.example.test'] },
          },
        }),
      );
      expect(incidentAuditRes.status).toBe(201);
      const incidentId = ((await incidentAuditRes.json()) as { audit: { id: string } }).audit.id;
      const incidentItemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${incidentId}/items`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: incidentId }) },
      );
      const incidentItems = (
        (await incidentItemsRes.json()) as { items: Array<{ itemKey: string; areaKey: string }> }
      ).items;
      const expectedIncidentItems = generateAuditItems(
        [eventTplVer.content],
        [TargetType.WEBSITE],
        EventTrigger.SECURITY_INCIDENT,
      );
      expect(incidentItems.map((i) => i.itemKey)).toEqual(
        expectedIncidentItems.map((i) => i.itemKey),
      );
      expect(incidentItems.every((i) => i.areaKey === 'EVI')).toBe(true);

      // Cross-org isolation (NFR-2): Org B gets 404 on Org A's audits, auditees, and targets
      expect(
        (
          await getAuditRoute(
            buildRequest(`/api/v1/audits/${internalCreated.audit.id}`, { jar: ownerB.jar }),
            { params: Promise.resolve({ id: internalCreated.audit.id }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await listAuditItemsRoute(
            buildRequest(`/api/v1/audits/${internalCreated.audit.id}/items`, { jar: ownerB.jar }),
            { params: Promise.resolve({ id: internalCreated.audit.id }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await createAuditRoute(
            buildRequest('/api/v1/audits', {
              method: 'POST',
              jar: ownerB.jar,
              body: {
                auditeeId: ownerA.selfAuditeeId,
                targetIds: [selfWebTarget.id],
                party: AuditParty.INTERNAL,
                objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
                partyDetails: {
                  purpose: 'ROUTINE_CONTROL_CHECK',
                  independenceNote: 'Cross-org attempt.',
                },
                objectiveDetails: {},
                templateVersionIds: [webTplVer.id],
                scope: { inScope: ['https://evil.example.test'] },
              },
            }),
          )
        ).status,
      ).toBe(404);

      // Verify ActivityLog recorded audit.created
      const logs = await getRepositories().activity.list(ownerA.orgId);
      expect(
        logs.some(
          (entry) =>
            entry.action === ActivityAction.AUDIT_CREATED &&
            entry.entityId === internalCreated.audit.id,
        ),
      ).toBe(true);
    });

    it('serializes concurrent audit creation and unlocked template-version edits via PostgreSQL FOR UPDATE row locks AND blocks moving a target to a different auditee once referenced by an audit', async () => {
      const ownerA = await createOwnerWithMfa('wiz-locks-a');
      const ownerB = await createOwnerWithMfa('wiz-locks-b');

      // 1. Target auditeeId move guard before and after audit creation
      const supplier1Res = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: ownerA.jar,
          body: { name: 'Supplier One', isSelf: false },
        }),
      );
      const supplier1 = ((await supplier1Res.json()) as { auditee: { id: string } }).auditee;

      const supplier2Res = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: ownerA.jar,
          body: { name: 'Supplier Two', isSelf: false },
        }),
      );
      const supplier2 = ((await supplier2Res.json()) as { auditee: { id: string } }).auditee;

      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: supplier1.id,
            name: 'Moveable Vendor Portal',
            type: TargetType.WEBSITE,
            identifiers: { urls: ['https://vendor.example.test'] },
            environment: 'production',
          },
        }),
      );
      const target = ((await targetRes.json()) as { target: { id: string } }).target;

      // Cross-org destination auditeeId -> 404 NOT_FOUND
      const crossOrgMoveRes = await patchTargetRoute(
        buildRequest(`/api/v1/targets/${target.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { auditeeId: ownerB.selfAuditeeId },
        }),
        { params: Promise.resolve({ id: target.id }) },
      );
      expect(crossOrgMoveRes.status).toBe(404);

      // Before any audit uses `target`, moving from supplier1 -> supplier2 succeeds (200)
      const moveBeforeAuditRes = await patchTargetRoute(
        buildRequest(`/api/v1/targets/${target.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { auditeeId: supplier2.id },
        }),
        { params: Promise.resolve({ id: target.id }) },
      );
      expect(moveBeforeAuditRes.status).toBe(200);
      expect(
        ((await moveBeforeAuditRes.json()) as { target: { auditeeId: string } }).target.auditeeId,
      ).toBe(supplier2.id);

      // 2. Concurrent TemplateVersion FOR UPDATE row lock test across simultaneous edit + audit creation
      const tplListRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: ownerA.jar }),
      );
      const vendorSysTpl = (
        (await tplListRes.json()) as { templates: Array<{ id: string; key: string }> }
      ).templates.find((t) => t.key === 'vendor-security-assessment')!;

      for (let round = 1; round <= 3; round += 1) {
        const cloneRes = await cloneTemplateRoute(
          buildRequest(`/api/v1/templates/${vendorSysTpl.id}/clone`, {
            method: 'POST',
            jar: ownerA.jar,
            body: {
              key: `vendor-race-round-${round}`,
              name: `Vendor Race Round ${round}`,
            },
          }),
          { params: Promise.resolve({ id: vendorSysTpl.id }) },
        );
        expect(cloneRes.status).toBe(201);
        const cloned = (await cloneRes.json()) as {
          template: { id: string };
          version: { id: string; content: TemplateContent };
        };

        const editedFirstItemTitle = `Edited Under Row Lock Round ${round}`;
        let updatedFirstWebsiteItem = false;
        const editedContent: TemplateContent = {
          ...cloned.version.content,
          areas: cloned.version.content.areas.map((area) => ({
            ...area,
            items: area.items.map((item) => {
              if (!updatedFirstWebsiteItem && item.appliesTo.includes(TargetType.WEBSITE)) {
                updatedFirstWebsiteItem = true;
                return { ...item, title: editedFirstItemTitle };
              }
              return item;
            }),
          })),
        };

        // Fire audit creation (locks TemplateVersion FOR UPDATE + sets locked = true) and in-place
        // version edit (locks TemplateVersion FOR UPDATE + checks locked) concurrently!
        const [auditCreateRes, versionPatchRes] = await Promise.all([
          createAuditRoute(
            buildRequest('/api/v1/audits', {
              method: 'POST',
              jar: ownerA.jar,
              body: {
                auditeeId: supplier2.id,
                targetIds: [target.id],
                party: AuditParty.SECOND_PARTY,
                objectives: [AuditObjective.COMPLIANCE],
                partyDetails: {
                  contractReference: 'DPA-2026-99',
                  dataShared: ['Customer PII'],
                  contractualRequirements: ['Annual vendor audit'],
                },
                objectiveDetails: {
                  COMPLIANCE: { frameworks: ['SOC2'] },
                },
                templateVersionIds: [cloned.version.id],
                scope: { inScope: ['https://vendor.example.test'] },
              },
            }),
          ),
          patchTemplateVersionRoute(
            buildRequest(`/api/v1/templates/${cloned.template.id}/versions/1`, {
              method: 'PATCH',
              jar: ownerA.jar,
              body: editedContent,
            }),
            { params: Promise.resolve({ id: cloned.template.id, v: '1' }) },
          ),
        ]);

        expect(auditCreateRes.status).toBe(201);
        expect([200, 409]).toContain(versionPatchRes.status);

        const createdAuditId = ((await auditCreateRes.json()) as { audit: { id: string } }).audit
          .id;

        // Reload persisted TemplateVersion and persisted AuditItems: they MUST match 100% with
        // locked === true regardless of which transaction acquired the FOR UPDATE row lock first!
        const finalTplRes = await getTemplateRoute(
          buildRequest(`/api/v1/templates/${cloned.template.id}`, { jar: ownerA.jar }),
          { params: Promise.resolve({ id: cloned.template.id }) },
        );
        const finalVersion = (
          (await finalTplRes.json()) as {
            activeVersion: { locked: boolean; content: TemplateContent };
          }
        ).activeVersion;
        expect(finalVersion.locked).toBe(true);

        const finalItemsRes = await listAuditItemsRoute(
          buildRequest(`/api/v1/audits/${createdAuditId}/items`, { jar: ownerA.jar }),
          { params: Promise.resolve({ id: createdAuditId }) },
        );
        const finalAuditItems = (
          (await finalItemsRes.json()) as { items: Array<{ itemKey: string; title: string }> }
        ).items;

        const expectedFromLockedContent = generateAuditItems(
          [finalVersion.content],
          [TargetType.WEBSITE],
        );
        expect(finalAuditItems.map((i) => ({ key: i.itemKey, title: i.title }))).toEqual(
          expectedFromLockedContent.map((i) => ({ key: i.itemKey, title: i.title })),
        );

        if (versionPatchRes.status === 409) {
          expect(finalAuditItems[0]?.title).not.toBe(editedFirstItemTitle);
        } else {
          expect(finalAuditItems[0]?.title).toBe(editedFirstItemTitle);
        }
      }

      // 3. Now that `target` is referenced by audits, moving `target` back to `supplier1` is rejected with 409 CONFLICT!
      const moveAfterAuditRes = await patchTargetRoute(
        buildRequest(`/api/v1/targets/${target.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { auditeeId: supplier1.id },
        }),
        { params: Promise.resolve({ id: target.id }) },
      );
      expect(moveAfterAuditRes.status).toBe(409);
      const moveErrBody = (await moveAfterAuditRes.json()) as {
        error: { code: string; message: string };
      };
      expect(moveErrBody.error.code).toBe('CONFLICT');
      expect(moveErrBody.error.message).toContain('auditee');

      // Updating non-auditeeId fields on an in-use target still succeeds (200)
      const safeTargetPatchRes = await patchTargetRoute(
        buildRequest(`/api/v1/targets/${target.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { environment: 'pre-production' },
        }),
        { params: Promise.resolve({ id: target.id }) },
      );
      expect(safeTargetPatchRes.status).toBe(200);
    });
  },
);
