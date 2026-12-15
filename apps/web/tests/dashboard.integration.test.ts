import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActionStatus,
  AuditObjective,
  AuditParty,
  AuditStatus,
  CapDecision,
  EventTrigger,
  FindingStatus,
  ScheduledAuditKind,
  TargetType,
  type DashboardSummary,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { PATCH as patchActionRoute } from '../src/app/api/v1/actions/[id]/route';
import { POST as createAuditeeRoute } from '../src/app/api/v1/auditees/route';
import { POST as createAuditActionRoute } from '../src/app/api/v1/audits/[id]/actions/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { POST as createAuditFindingRoute } from '../src/app/api/v1/audits/[id]/findings/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { GET as listAuditsRoute, POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as getDashboardRoute } from '../src/app/api/v1/dashboard/route';
import { PATCH as patchFindingRoute } from '../src/app/api/v1/findings/[id]/route';
import { POST as verifyFindingRoute } from '../src/app/api/v1/findings/[id]/verify/route';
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
  urlPath: string,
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.211',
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

  return new Request(`${BASE_ORIGIN}${urlPath}`, {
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
  'Task 6.5 Dashboard API & audit filtering integration tests (FR-70, FR-103, NFR-1, NFR-2 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 30;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 235 ? 30 : nextIpOctet + 1;
      return `198.51.100.${octet}`;
    }

    beforeAll(() => {
      process.env.APP_NAME = 'AuditDeck';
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

    async function createOwnerWithoutMfaJar(tag: string): Promise<TestCookieJar> {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-nomfa-t65-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T65 NoMFA ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);
      return jar;
    }

    async function createOwner(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-t65-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T65 ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      await enableMfaOnJar(jar, password);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; name: string; email: string };
        organization: { id: string; name: string };
      };

      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return {
        jar,
        email,
        password,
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
      options?: { readonly enableMfa?: boolean },
    ) {
      sentEmails.length = 0;
      const suffix = randomUUID().slice(0, 8);
      const email = `${role.toLowerCase()}-t65-${tag}-${suffix}@example.test`;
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

      if (options?.enableMfa) {
        await enableMfaOnJar(memberJar, password);
      }

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: memberJar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; name: string };
      };

      return {
        jar: memberJar,
        userId: meJson.user.id,
        userName: meJson.user.name,
      };
    }

    async function resolveSystemTemplateVersionIdsByKey(
      jar: TestCookieJar,
    ): Promise<ReadonlyMap<string, string>> {
      const listRes = await listTemplatesRoute(buildRequest('/api/v1/templates', { jar }));
      expect(listRes.status).toBe(200);
      const templates = (
        (await listRes.json()) as {
          templates: Array<{ id: string; key: string; isSystem: boolean }>;
        }
      ).templates.filter((t) => t.isSystem);

      const map = new Map<string, string>();
      for (const tpl of templates) {
        const detailRes = await getTemplateRoute(
          buildRequest(`/api/v1/templates/${tpl.id}`, { jar }),
          { params: Promise.resolve({ id: tpl.id }) },
        );
        expect(detailRes.status).toBe(200);
        const detail = (await detailRes.json()) as {
          template: { versions: Array<{ id: string; version: number }> };
        };
        map.set(tpl.key, detail.template.versions[0]!.id);
      }
      return map;
    }

    it('enforces 401 unauthenticated, 403 MFA_REQUIRED, 403 RBAC (VIEWER), and 422 query validation on GET /api/v1/dashboard', async () => {
      // 1. Unauthenticated -> 401
      const unauthRes = await getDashboardRoute(buildRequest('/api/v1/dashboard'));
      expect(unauthRes.status).toBe(401);

      // 2. Owner without MFA -> 403 MFA_REQUIRED
      const ownerNoMfaJar = await createOwnerWithoutMfaJar('noMfa');
      const noMfaRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard', { jar: ownerNoMfaJar }),
      );
      expect(noMfaRes.status).toBe(403);
      expect(((await noMfaRes.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. Viewer -> 403 FORBIDDEN
      const ownerA = await createOwner('rbacOwner');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'rbacViewer');
      const viewerRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard', { jar: viewerA.jar }),
      );
      expect(viewerRes.status).toBe(403);
      expect(((await viewerRes.json()) as { error: { code: string } }).error.code).toBe(
        'FORBIDDEN',
      );

      // 4. Invalid query parameters -> 422 VALIDATION_ERROR on both /dashboard and /audits
      const invalidPartyRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard?party=NOT_A_PARTY', { jar: ownerA.jar }),
      );
      expect(invalidPartyRes.status).toBe(422);

      const unknownParamRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard?unexpected=1', { jar: ownerA.jar }),
      );
      expect(unknownParamRes.status).toBe(422);

      const overlongSearchRes = await listAuditsRoute(
        buildRequest(`/api/v1/audits?q=${'x'.repeat(205)}`, { jar: ownerA.jar }),
      );
      expect(overlongSearchRes.status).toBe(422);
    });

    it('matches exact counts against a seeded multi-audit fixture, filters by party/objective/status/search, scopes AUDITOR counts, and isolates cross-org data (PLAN 6.5 Verify)', async () => {
      const repos = getRepositories();
      const ownerA = await createOwner('orgA');
      const auditorAssigned = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'assigned');
      const auditorUnassigned = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'unassigned');
      const ownerB = await createOwner('orgB');

      const tplMapA = await resolveSystemTemplateVersionIdsByKey(ownerA.jar);
      const webTplId = tplMapA.get('web-app-security-audit')!;
      const complianceTplId = tplMapA.get('security-program-compliance')!;
      const eventTplId = tplMapA.get('event-driven-review')!;

      // Create targets & external auditees in Org A
      const selfTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            name: 'Acme Checkout Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://checkout.acme.example.test'] },
          },
        }),
      );
      expect(selfTargetRes.status).toBe(201);
      const selfTargetId = ((await selfTargetRes.json()) as { target: { id: string } }).target.id;

      const supplierAuditeeRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: ownerA.jar,
          body: { name: 'Nimbus Vendor SAS' },
        }),
      );
      expect(supplierAuditeeRes.status).toBe(201);
      const supplierAuditeeId = ((await supplierAuditeeRes.json()) as { auditee: { id: string } })
        .auditee.id;

      const supplierTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: supplierAuditeeId,
            name: 'Nimbus Payments API',
            type: TargetType.WEB_API,
            environment: 'production',
            identifiers: { apiBaseUrls: ['https://api.nimbus.example.test'] },
          },
        }),
      );
      expect(supplierTargetRes.status).toBe(201);
      const supplierTargetId = ((await supplierTargetRes.json()) as { target: { id: string } })
        .target.id;

      const clientAuditeeRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: ownerA.jar,
          body: { name: 'Helios Financial' },
        }),
      );
      expect(clientAuditeeRes.status).toBe(201);
      const clientAuditeeId = ((await clientAuditeeRes.json()) as { auditee: { id: string } })
        .auditee.id;

      const clientTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: clientAuditeeId,
            name: 'Helios Banking Web',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://bank.helios.example.test'] },
          },
        }),
      );
      expect(clientTargetRes.status).toBe(201);
      const clientTargetId = ((await clientTargetRes.json()) as { target: { id: string } }).target
        .id;

      // ---- Seed 5 audits in Org A ----
      // Audit 1: INTERNAL + VULNERABILITY_CONFIGURATION -> IN_PROGRESS (assigned to `auditorAssigned`)
      const aud1Res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Acme Checkout Vulnerability Audit',
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [selfTargetId],
            templateVersionIds: [webTplId],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Internal AppSec independence confirmed',
            },
            objectiveDetails: {},
            scope: { inScope: ['https://checkout.acme.example.test'], outOfScope: [] },
            authorization: {
              name: 'CTO Jane',
              role: 'CTO',
              date: '2026-01-10',
            },
          },
        }),
      );
      expect(aud1Res.status).toBe(201);
      const aud1Id = ((await aud1Res.json()) as { audit: { id: string } }).audit.id;

      expect(
        (
          await putAuditAssigneesRoute(
            buildRequest(`/api/v1/audits/${aud1Id}/assignees`, {
              method: 'PUT',
              jar: ownerA.jar,
              body: { assigneeIds: [auditorAssigned.userId] },
            }),
            { params: Promise.resolve({ id: aud1Id }) },
          )
        ).status,
      ).toBe(200);

      expect(
        (
          await transitionAuditRoute(
            buildRequest(`/api/v1/audits/${aud1Id}/transition`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { status: AuditStatus.IN_PROGRESS },
            }),
            { params: Promise.resolve({ id: aud1Id }) },
          )
        ).status,
      ).toBe(200);

      // Audit 2: INTERNAL + EVENT_DRIVEN (OVERDUE deadline in 2020) -> IN_REVIEW (assigned to `auditorAssigned`)
      const aud2Res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Incident Review: Checkout Credential Stuffing',
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.EVENT_DRIVEN],
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [selfTargetId],
            templateVersionIds: [eventTplId],
            partyDetails: {
              purpose: 'MANAGEMENT_REQUEST',
              independenceNote: 'IR Lead independence confirmed',
            },
            objectiveDetails: {
              EVENT_DRIVEN: {
                trigger: EventTrigger.SECURITY_INCIDENT,
                triggerDate: '2020-05-01',
                deadline: '2020-05-15',
                rootCause: 'Missing rate limiting on legacy login endpoint',
              },
            },
            scope: { inScope: ['https://checkout.acme.example.test'], outOfScope: [] },
            authorization: {
              name: 'CISO Mark',
              role: 'CISO',
              date: '2020-05-01',
            },
          },
        }),
      );
      expect(aud2Res.status).toBe(201);
      const aud2Id = ((await aud2Res.json()) as { audit: { id: string } }).audit.id;

      expect(
        (
          await putAuditAssigneesRoute(
            buildRequest(`/api/v1/audits/${aud2Id}/assignees`, {
              method: 'PUT',
              jar: ownerA.jar,
              body: { assigneeIds: [auditorAssigned.userId] },
            }),
            { params: Promise.resolve({ id: aud2Id }) },
          )
        ).status,
      ).toBe(200);

      expect(
        (
          await transitionAuditRoute(
            buildRequest(`/api/v1/audits/${aud2Id}/transition`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { status: AuditStatus.IN_PROGRESS },
            }),
            { params: Promise.resolve({ id: aud2Id }) },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await transitionAuditRoute(
            buildRequest(`/api/v1/audits/${aud2Id}/transition`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { status: AuditStatus.IN_REVIEW },
            }),
            { params: Promise.resolve({ id: aud2Id }) },
          )
        ).status,
      ).toBe(200);

      // Audit 3: INTERNAL + EVENT_DRIVEN (past deadline 2020, but ALREADY PUBLISHED -> must NOT count as overdue!)
      const aud3Res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Post-Release Review 2020',
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.EVENT_DRIVEN],
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [selfTargetId],
            templateVersionIds: [eventTplId],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Release QA lead',
            },
            objectiveDetails: {
              EVENT_DRIVEN: {
                trigger: EventTrigger.MAJOR_CHANGE_OR_RELEASE,
                triggerDate: '2020-03-01',
                deadline: '2020-03-10',
              },
            },
            scope: { inScope: ['https://checkout.acme.example.test'], outOfScope: [] },
            authorization: {
              name: 'CTO Jane',
              role: 'CTO',
              date: '2020-03-01',
            },
          },
        }),
      );
      expect(aud3Res.status).toBe(201);
      const aud3Id = ((await aud3Res.json()) as { audit: { id: string } }).audit.id;

      for (const nextStatus of [
        AuditStatus.IN_PROGRESS,
        AuditStatus.IN_REVIEW,
        AuditStatus.PUBLISHED,
      ] as const) {
        const tr = await transitionAuditRoute(
          buildRequest(`/api/v1/audits/${aud3Id}/transition`, {
            method: 'POST',
            jar: ownerA.jar,
            body: { status: nextStatus },
          }),
          { params: Promise.resolve({ id: aud3Id }) },
        );
        expect(tr.status).toBe(200);
      }

      // Audit 4: SECOND_PARTY + [COMPLIANCE, VULNERABILITY_CONFIGURATION] -> IN_PROGRESS (with CAPs)
      const aud4Res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Nimbus Vendor Compliance & API Assessment',
            party: AuditParty.SECOND_PARTY,
            objectives: [AuditObjective.COMPLIANCE, AuditObjective.VULNERABILITY_CONFIGURATION],
            auditeeId: supplierAuditeeId,
            targetIds: [supplierTargetId],
            templateVersionIds: [complianceTplId, webTplId],
            partyDetails: {
              contractReference: 'MSA-2026-NIMBUS',
              dataShared: ['Customer billing records'],
              contractualRequirements: ['AES-256 encryption at rest'],
              correctiveActionDeadlineDays: 30,
            },
            objectiveDetails: {
              COMPLIANCE: { frameworks: ['ISO27001-2022'] },
            },
            scope: { inScope: ['https://api.nimbus.example.test'], outOfScope: [] },
            authorization: {
              name: 'Procurement VP',
              role: 'VP',
              date: '2026-02-01',
            },
          },
        }),
      );
      expect(aud4Res.status).toBe(201);
      const aud4Id = ((await aud4Res.json()) as { audit: { id: string } }).audit.id;

      expect(
        (
          await transitionAuditRoute(
            buildRequest(`/api/v1/audits/${aud4Id}/transition`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { status: AuditStatus.IN_PROGRESS },
            }),
            { params: Promise.resolve({ id: aud4Id }) },
          )
        ).status,
      ).toBe(200);

      // Audit 5: EXTERNAL + VULNERABILITY_CONFIGURATION -> DRAFT (with future event-driven deadline? No, pure external draft; plus Audit 6 CLOSED)
      const aud5Res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Helios External Web Security Assessment',
            party: AuditParty.EXTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            auditeeId: clientAuditeeId,
            targetIds: [clientTargetId],
            templateVersionIds: [webTplId],
            partyDetails: {
              assessorFirm: 'Bastion Assurance LLP',
              accreditation: 'NONE',
              engagementType: 'INDEPENDENT_PENTEST',
              independenceDeclaration: 'No financial or operational conflict of interest.',
              periodUnderReview: { start: '2026-01-01', end: '2026-03-31' },
            },
            objectiveDetails: {},
            scope: { inScope: ['https://bank.helios.example.test'], outOfScope: [] },
          },
        }),
      );
      expect(aud5Res.status).toBe(201);

      // Audit 6: INTERNAL + EVENT_DRIVEN with FUTURE deadline (2099) -> CLOSED
      const aud6Res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Completed Regulatory Change Review',
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.EVENT_DRIVEN],
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [selfTargetId],
            templateVersionIds: [eventTplId],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Compliance lead',
            },
            objectiveDetails: {
              EVENT_DRIVEN: {
                trigger: EventTrigger.NEW_REGULATION,
                triggerDate: '2026-01-05',
                deadline: '2099-12-31',
              },
            },
            scope: { inScope: ['https://checkout.acme.example.test'], outOfScope: [] },
            authorization: {
              name: 'CTO Jane',
              role: 'CTO',
              date: '2026-01-05',
            },
          },
        }),
      );
      expect(aud6Res.status).toBe(201);
      const aud6Id = ((await aud6Res.json()) as { audit: { id: string } }).audit.id;
      for (const nextStatus of [
        AuditStatus.IN_PROGRESS,
        AuditStatus.IN_REVIEW,
        AuditStatus.PUBLISHED,
        AuditStatus.CLOSED,
      ] as const) {
        const tr = await transitionAuditRoute(
          buildRequest(`/api/v1/audits/${aud6Id}/transition`, {
            method: 'POST',
            jar: ownerA.jar,
            body: { status: nextStatus },
          }),
          { params: Promise.resolve({ id: aud6Id }) },
        );
        expect(tr.status).toBe(200);
      }

      // Note: publishing aud3 and aud6 each auto-created 1 PERIODIC ScheduledAudit follow-up (total 2 pending follow-ups so far).
      // Let's also create 1 RETEST ScheduledAudit on aud4 to have 3 pending follow-ups total (2 INTERNAL, 1 SECOND_PARTY).
      await repos.reports.createScheduledAudit(ownerA.orgId, {
        targetId: supplierTargetId,
        sourceAuditId: aud4Id,
        kind: ScheduledAuditKind.RETEST,
        dueDate: new Date('2099-03-01T00:00:00.000Z'),
      });

      // ---- Seed Findings in Org A ----
      // Aud 1: 1 CRITICAL (OPEN), 1 MEDIUM (VERIFIED -> not open), 1 LOW (FALSE_POSITIVE -> not open)
      const fCritRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${aud1Id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Remote code execution in template renderer',
            description: 'Unsanitized SSTI expression evaluated server-side.',
            areaKey: 'IV',
            likelihood: 5,
            impact: 5,
            remediation: 'Remove dynamic expression evaluation.',
          },
        }),
        { params: Promise.resolve({ id: aud1Id }) },
      );
      expect(fCritRes.status).toBe(201);
      const fCritId = ((await fCritRes.json()) as { finding: { id: string } }).finding.id;

      const fVerifiedRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${aud1Id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Missing Cache-Control header',
            description: 'Profile endpoint lacked Cache-Control: no-store.',
            areaKey: 'SM',
            likelihood: 3,
            impact: 2,
          },
        }),
        { params: Promise.resolve({ id: aud1Id }) },
      );
      expect(fVerifiedRes.status).toBe(201);
      const fVerifiedId = ((await fVerifiedRes.json()) as { finding: { id: string } }).finding.id;
      expect(
        (
          await patchFindingRoute(
            buildRequest(`/api/v1/findings/${fVerifiedId}`, {
              method: 'PATCH',
              jar: ownerA.jar,
              body: { status: FindingStatus.FIXED },
            }),
            { params: Promise.resolve({ id: fVerifiedId }) },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await verifyFindingRoute(
            buildRequest(`/api/v1/findings/${fVerifiedId}/verify`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { note: 'Confirmed fixed' },
            }),
            { params: Promise.resolve({ id: fVerifiedId }) },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await patchFindingRoute(
            buildRequest(`/api/v1/findings/${fVerifiedId}`, {
              method: 'PATCH',
              jar: ownerA.jar,
              body: { status: FindingStatus.VERIFIED },
            }),
            { params: Promise.resolve({ id: fVerifiedId }) },
          )
        ).status,
      ).toBe(200);

      const fFpRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${aud1Id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Scanner banner false alarm',
            description: 'Reverse proxy strips upstream server banner.',
            areaKey: 'SC',
            likelihood: 2,
            impact: 2,
          },
        }),
        { params: Promise.resolve({ id: aud1Id }) },
      );
      expect(fFpRes.status).toBe(201);
      const fFpId = ((await fFpRes.json()) as { finding: { id: string } }).finding.id;
      expect(
        (
          await patchFindingRoute(
            buildRequest(`/api/v1/findings/${fFpId}`, {
              method: 'PATCH',
              jar: ownerA.jar,
              body: { status: FindingStatus.FALSE_POSITIVE },
            }),
            { params: Promise.resolve({ id: fFpId }) },
          )
        ).status,
      ).toBe(200);

      // Aud 4 (SECOND_PARTY): 1 HIGH (OPEN), 1 MEDIUM (IN_REMEDIATION), 1 LOW (OPEN)
      const fSpHighRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${aud4Id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Unencrypted vendor S3 archive bucket',
            description: 'Archive bucket lacks KMS default encryption.',
            areaKey: 'OPS',
            likelihood: 4,
            impact: 4,
            sharedWithAuditee: true,
          },
        }),
        { params: Promise.resolve({ id: aud4Id }) },
      );
      expect(fSpHighRes.status).toBe(201);
      const fSpHighId = ((await fSpHighRes.json()) as { finding: { id: string } }).finding.id;

      const fSpMedRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${aud4Id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Missing webhook signature replay window',
            description: 'Webhook timestamp tolerance exceeds 24 hours.',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
            sharedWithAuditee: true,
          },
        }),
        { params: Promise.resolve({ id: aud4Id }) },
      );
      expect(fSpMedRes.status).toBe(201);
      const fSpMedId = ((await fSpMedRes.json()) as { finding: { id: string } }).finding.id;
      expect(
        (
          await patchFindingRoute(
            buildRequest(`/api/v1/findings/${fSpMedId}`, {
              method: 'PATCH',
              jar: ownerA.jar,
              body: { status: FindingStatus.IN_REMEDIATION },
            }),
            { params: Promise.resolve({ id: fSpMedId }) },
          )
        ).status,
      ).toBe(200);

      const fSpLowRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${aud4Id}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Missing security.txt contact metadata',
            description: 'No /.well-known/security.txt published.',
            areaKey: 'SC',
            likelihood: 2,
            impact: 2,
          },
        }),
        { params: Promise.resolve({ id: aud4Id }) },
      );
      expect(fSpLowRes.status).toBe(201);

      // ---- Seed Actions in Org A ----
      // 1 overdue TODO on Aud 1 (2020-01-15), 1 future TODO on Aud 1 (2099-05-01),
      // 1 past DONE on Aud 1 (2020-02-01 -> NOT overdue), 1 overdue BLOCKED on Aud 4 (2020-06-01)
      const act1OverdueRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${aud1Id}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Patch SSTI template evaluator',
            linkedFindingIds: [fCritId],
            ownerUserId: ownerA.userId,
            dueDate: '2020-01-15',
          },
        }),
        { params: Promise.resolve({ id: aud1Id }) },
      );
      expect(act1OverdueRes.status).toBe(201);

      const act2FutureRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${aud1Id}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Add regression fuzz suite',
            linkedFindingIds: [fCritId],
            ownerUserId: ownerA.userId,
            dueDate: '2099-05-01',
          },
        }),
        { params: Promise.resolve({ id: aud1Id }) },
      );
      expect(act2FutureRes.status).toBe(201);

      const act3DonePastRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${aud1Id}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Add no-store response headers',
            linkedFindingIds: [fVerifiedId],
            ownerUserId: ownerA.userId,
            dueDate: '2020-02-01',
          },
        }),
        { params: Promise.resolve({ id: aud1Id }) },
      );
      expect(act3DonePastRes.status).toBe(201);
      const act3Id = ((await act3DonePastRes.json()) as { action: { id: string } }).action.id;
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${act3Id}`, {
              method: 'PATCH',
              jar: ownerA.jar,
              body: { status: ActionStatus.DONE },
            }),
            { params: Promise.resolve({ id: act3Id }) },
          )
        ).status,
      ).toBe(200);

      const act4OverdueSpRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${aud4Id}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Enable KMS default encryption on vendor archive bucket',
            linkedFindingIds: [fSpHighId],
            ownerExternal: { name: 'Nimbus Ops Lead' },
            dueDate: '2020-06-01',
          },
        }),
        { params: Promise.resolve({ id: aud4Id }) },
      );
      expect(act4OverdueSpRes.status).toBe(201);
      const act4Id = ((await act4OverdueSpRes.json()) as { action: { id: string } }).action.id;
      expect(
        (
          await patchActionRoute(
            buildRequest(`/api/v1/actions/${act4Id}`, {
              method: 'PATCH',
              jar: ownerA.jar,
              body: { status: ActionStatus.BLOCKED },
            }),
            { params: Promise.resolve({ id: act4Id }) },
          )
        ).status,
      ).toBe(200);

      // ---- Seed Corrective Action Plans (CAPs) on Aud 4 (SECOND_PARTY) ----
      // 2 PENDING CAPs + 1 ACCEPTED CAP + 1 REJECTED CAP -> openCapsAwaitingDecision must be 2!
      const cap1 = await repos.findings.createCorrectiveActionPlan(ownerA.orgId, fSpHighId, {
        submittedById: ownerA.userId,
        plannedAction: 'Enable AWS KMS CMK encryption and migrate existing archives',
        ownerName: 'Clara Vendor Security',
        targetDate: '2099-02-15',
        decision: CapDecision.PENDING,
      });
      const cap2 = await repos.findings.createCorrectiveActionPlan(ownerA.orgId, fSpMedId, {
        submittedById: ownerA.userId,
        plannedAction: 'Enforce 5-minute HMAC timestamp window on webhooks',
        ownerName: 'Clara Vendor Security',
        targetDate: '2099-02-01',
        decision: CapDecision.PENDING,
      });
      await repos.findings.createCorrectiveActionPlan(ownerA.orgId, fSpHighId, {
        submittedById: ownerA.userId,
        plannedAction: 'Block public ACLs immediately',
        ownerName: 'Clara Vendor Security',
        targetDate: '2099-01-15',
        decision: CapDecision.ACCEPTED,
        decidedById: ownerA.userId,
      });
      await repos.findings.createCorrectiveActionPlan(ownerA.orgId, fSpMedId, {
        submittedById: ownerA.userId,
        plannedAction: 'Accept 24-hour replay window permanently',
        ownerName: 'Clara Vendor Security',
        targetDate: '2099-06-01',
        decision: CapDecision.REJECTED,
        decidedById: ownerA.userId,
      });

      // ---- Seed noise in Org B to prove 0 cross-tenant bleed (NFR-2) ----
      const tplMapB = await resolveSystemTemplateVersionIdsByKey(ownerB.jar);
      const targetBRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerB.jar,
          body: {
            auditeeId: ownerB.selfAuditeeId,
            name: 'Org B Secret Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://secret.orgb.example.test'] },
          },
        }),
      );
      expect(targetBRes.status).toBe(201);
      const targetBId = ((await targetBRes.json()) as { target: { id: string } }).target.id;

      const audBRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerB.jar,
          body: {
            title: 'Org B Overdue Incident Audit',
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.EVENT_DRIVEN],
            auditeeId: ownerB.selfAuditeeId,
            targetIds: [targetBId],
            templateVersionIds: [tplMapB.get('event-driven-review')!],
            partyDetails: {
              purpose: 'MANAGEMENT_REQUEST',
              independenceNote: 'Org B IR',
            },
            objectiveDetails: {
              EVENT_DRIVEN: {
                trigger: EventTrigger.DATA_BREACH,
                triggerDate: '2020-01-01',
                deadline: '2020-01-05',
              },
            },
            scope: { inScope: ['https://secret.orgb.example.test'], outOfScope: [] },
          },
        }),
      );
      expect(audBRes.status).toBe(201);
      const audBId = ((await audBRes.json()) as { audit: { id: string } }).audit.id;
      const fBRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${audBId}/findings`, {
          method: 'POST',
          jar: ownerB.jar,
          body: {
            title: 'Org B Critical Leak',
            description: 'Cross-tenant sentinel finding.',
            areaKey: 'EVI',
            likelihood: 5,
            impact: 5,
          },
        }),
        { params: Promise.resolve({ id: audBId }) },
      );
      expect(fBRes.status).toBe(201);
      const fBId = ((await fBRes.json()) as { finding: { id: string } }).finding.id;
      await repos.findings.createCorrectiveActionPlan(ownerB.orgId, fBId, {
        submittedById: ownerB.userId,
        plannedAction: 'Org B CAP sentinel',
        ownerName: 'Org B Owner',
        targetDate: '2099-01-01',
        decision: CapDecision.PENDING,
      });

      // Cross-org CAP creation guard returns 404 NotFoundError
      await expect(
        repos.findings.createCorrectiveActionPlan(ownerA.orgId, fBId, {
          submittedById: ownerA.userId,
          plannedAction: 'Cross-org attempt',
          ownerName: 'Attacker',
          targetDate: '2099-01-01',
        }),
      ).rejects.toThrow(/Finding not found/);

      // ---- 1. Verify exact unfiltered dashboard counts for Org A Owner (PLAN 6.5 Verify) ----
      const dashRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard', { jar: ownerA.jar }),
      );
      expect(dashRes.status).toBe(200);
      const dash = (await dashRes.json()) as DashboardSummary;

      expect(dash.counts.totalAudits).toBe(6);
      expect(dash.counts.openAudits).toBe(5);
      expect(dash.counts.auditsByStatus).toEqual({
        DRAFT: 1,
        IN_PROGRESS: 2,
        IN_REVIEW: 1,
        PUBLISHED: 1,
        CLOSED: 1,
        ARCHIVED: 0,
      });

      expect(dash.counts.byParty).toEqual({
        INTERNAL: { total: 4, open: 3 },
        SECOND_PARTY: { total: 1, open: 1 },
        EXTERNAL: { total: 1, open: 1 },
      });

      expect(dash.counts.byObjective).toEqual({
        COMPLIANCE: { total: 1, open: 1 },
        VULNERABILITY_CONFIGURATION: { total: 3, open: 3 },
        PENETRATION_SOCIAL_ENGINEERING: { total: 0, open: 0 },
        RISK_ASSESSMENT: { total: 0, open: 0 },
        EVENT_DRIVEN: { total: 3, open: 2 },
      });

      expect(dash.counts.totalOpenFindings).toBe(4);
      expect(dash.counts.openFindingsByRiskLevel).toEqual({
        CRITICAL: 1,
        HIGH: 1,
        MEDIUM: 1,
        LOW: 1,
      });

      expect(dash.counts.overdueActions).toBe(2);
      expect(dash.overdueActions.map((a) => a.title)).toEqual([
        'Patch SSTI template evaluator',
        'Enable KMS default encryption on vendor archive bucket',
      ]);

      expect(dash.counts.upcomingFollowUps).toBe(3);

      // Only Aud 2 (IN_REVIEW, deadline 2020-05-15) is an overdue event-driven deadline;
      // Aud 3 (PUBLISHED, deadline 2020-03-10) and Aud 6 (CLOSED, deadline 2099-12-31) are excluded!
      expect(dash.counts.overdueEventDeadlines).toBe(1);
      expect(dash.overdueEventDeadlines[0]?.auditId).toBe(aud2Id);
      expect(dash.overdueEventDeadlines[0]?.deadline).toBe('2020-05-15');

      // Only the 2 PENDING CAPs on Aud 4 appear; ACCEPTED, REJECTED, and Org B CAPs are excluded!
      expect(dash.counts.openCapsAwaitingDecision).toBe(2);
      expect(dash.openCapsAwaitingDecision.map((c) => c.id)).toEqual([cap2.id, cap1.id]);

      const rawText = JSON.stringify(dash);
      expect(rawText).not.toContain('Org B');
      expect(rawText).not.toContain('Cross-tenant sentinel');

      // ---- 2. Verify filtering by party, objective, status, and search query `q` (FR-103) ----
      const spRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard?party=SECOND_PARTY', { jar: ownerA.jar }),
      );
      expect(spRes.status).toBe(200);
      const spDash = (await spRes.json()) as DashboardSummary;
      expect(spDash.counts.totalAudits).toBe(1);
      expect(spDash.counts.totalOpenFindings).toBe(3);
      expect(spDash.counts.overdueActions).toBe(1);
      expect(spDash.counts.upcomingFollowUps).toBe(1);
      expect(spDash.counts.overdueEventDeadlines).toBe(0);
      expect(spDash.counts.openCapsAwaitingDecision).toBe(2);
      // Facets still carry full org counts for filter buttons
      expect(spDash.facets.totalAudits).toBe(6);

      const eventSearchRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard?objective=EVENT_DRIVEN&q=credential', {
          jar: ownerA.jar,
        }),
      );
      expect(eventSearchRes.status).toBe(200);
      const eventSearchDash = (await eventSearchRes.json()) as DashboardSummary;
      expect(eventSearchDash.counts.totalAudits).toBe(1);
      expect(eventSearchDash.audits[0]?.id).toBe(aud2Id);
      expect(eventSearchDash.counts.overdueEventDeadlines).toBe(1);

      const auditsListSearchRes = await listAuditsRoute(
        buildRequest('/api/v1/audits?party=SECOND_PARTY&objective=COMPLIANCE&q=nimbus', {
          jar: ownerA.jar,
        }),
      );
      expect(auditsListSearchRes.status).toBe(200);
      const auditsListSearch = (await auditsListSearchRes.json()) as {
        audits: Array<{ id: string }>;
      };
      expect(auditsListSearch.audits.map((a) => a.id)).toEqual([aud4Id]);

      // ---- 3. Verify AUDITOR scoping: assigned auditor sees ONLY aud1 + aud2; unassigned sees 0 ----
      const assignedDashRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard', { jar: auditorAssigned.jar }),
      );
      expect(assignedDashRes.status).toBe(200);
      const assignedDash = (await assignedDashRes.json()) as DashboardSummary;
      expect(assignedDash.counts.totalAudits).toBe(2);
      expect(assignedDash.counts.openAudits).toBe(2);
      expect(assignedDash.counts.totalOpenFindings).toBe(1);
      expect(assignedDash.counts.overdueActions).toBe(1);
      expect(assignedDash.counts.overdueEventDeadlines).toBe(1);
      expect(assignedDash.counts.openCapsAwaitingDecision).toBe(0);
      expect(assignedDash.counts.upcomingFollowUps).toBe(0);

      const unassignedDashRes = await getDashboardRoute(
        buildRequest('/api/v1/dashboard', { jar: auditorUnassigned.jar }),
      );
      expect(unassignedDashRes.status).toBe(200);
      const unassignedDash = (await unassignedDashRes.json()) as DashboardSummary;
      expect(unassignedDash.counts.totalAudits).toBe(0);
      expect(unassignedDash.counts.totalOpenFindings).toBe(0);
      expect(unassignedDash.counts.overdueActions).toBe(0);
      expect(unassignedDash.counts.overdueEventDeadlines).toBe(0);
      expect(unassignedDash.counts.openCapsAwaitingDecision).toBe(0);
      expect(unassignedDash.counts.upcomingFollowUps).toBe(0);
    });
  },
);
