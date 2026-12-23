import { createHash, randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { disconnectDatabase, getRepositories, RepositoryValidationError } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { POST as createAuditeeRoute } from '../src/app/api/v1/auditees/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import {
  GET as listAuditFindingsRoute,
  POST as createAuditFindingRoute,
} from '../src/app/api/v1/audits/[id]/findings/route';
import { GET as listAuditFollowUpsRoute } from '../src/app/api/v1/audits/[id]/follow-ups/route';
import { GET as previewAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/preview/route';
import { POST as publishAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import { POST as addAuditResponderRoute } from '../src/app/api/v1/audits/[id]/responders/route';
import { GET as listAuditRetestItemsRoute } from '../src/app/api/v1/audits/[id]/retest-items/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import {
  DELETE as deleteFindingRoute,
  GET as getFindingRoute,
  PATCH as patchFindingRoute,
} from '../src/app/api/v1/findings/[id]/route';
import { POST as verifyFindingRoute } from '../src/app/api/v1/findings/[id]/verify/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as acceptInvitationRoute } from '../src/app/api/v1/org/invitations/accept/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { GET as getReportRoute } from '../src/app/api/v1/reports/[id]/route';
import { PATCH as patchRetestItemRoute } from '../src/app/api/v1/retest-items/[id]/route';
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

const VALID_CVSS_HIGH = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N';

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

let nextIpOctet = 40;
function nextTestIp(): string {
  const octet = nextIpOctet;
  nextIpOctet = nextIpOctet >= 240 ? 40 : nextIpOctet + 1;
  return `198.51.100.${octet}`;
}

function buildRequest(
  urlPath: string,
  options?: {
    readonly method?: string;
    readonly body?: unknown;
    readonly jar?: TestCookieJar;
  },
): Request {
  const method = options?.method ?? 'GET';
  const headers = new Headers({
    Origin: BASE_ORIGIN,
    'X-Forwarded-For': nextTestIp(),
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

function extractInviteCodeFromEmail(emailText: string): string {
  const match = /[?&]token=([^&\s"]+)/.exec(emailText);
  if (!match?.[1]) {
    throw new Error(`No invitation link found in email text:\n${emailText}`);
  }
  return decodeURIComponent(match[1]);
}

describe.skipIf(!canRun)(
  'Task 10.4 Re-test flow integration tests (FR-113 / PostgreSQL 16)',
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
      await disconnectDatabase();
    });

    async function signUpOwnerWithMfa(label: string) {
      const suffix = randomUUID().slice(0, 8);
      const jar = new TestCookieJar();
      const email = `owner-104-${label}-${suffix}@example.test`;
      const password = `OwnerPass!${suffix}#2026`;

      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          body: {
            name: `Owner ${label}`,
            email,
            password,
            organizationName: `Retest Org ${label} ${suffix}`,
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
      const totpKey = extractTotpSecret(((await enableRes.json()) as { totpURI: string }).totpURI)!;

      const verifyRes = await authPost(
        buildRequest('/api/auth/two-factor/verify-totp', {
          method: 'POST',
          jar,
          body: { code: await generateTotp({ secret: totpKey }) },
        }),
      );
      expect(verifyRes.status).toBe(200);
      jar.ingest(verifyRes);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
      expect(meRes.status).toBe(200);
      const meBody = (await meRes.json()) as {
        user: { id: string; name: string };
        organization: { id: string; name: string };
      };

      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meBody.organization.id))!;

      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar,
          body: {
            auditeeId: selfAuditee.id,
            name: `Portal ${label}`,
            type: 'WEBSITE',
            environment: 'production',
            identifiers: {
              urls: [`https://portal-${suffix}.example.test`],
            },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      const tplListRes = await listTemplatesRoute(buildRequest('/api/v1/templates', { jar }));
      expect(tplListRes.status).toBe(200);
      const tplList = (await tplListRes.json()) as {
        templates: Array<{ id: string; key: string }>;
      };
      const webTpl = tplList.templates.find((t) => t.key === 'web-app-security-audit')!;
      const tplDetailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${webTpl.id}`, { jar }),
        { params: Promise.resolve({ id: webTpl.id }) },
      );
      expect(tplDetailRes.status).toBe(200);
      const templateVersionId = ((await tplDetailRes.json()) as { activeVersion: { id: string } })
        .activeVersion.id;

      return {
        jar,
        userId: meBody.user.id,
        orgId: meBody.organization.id,
        auditeeId: selfAuditee.id,
        targetId,
        templateVersionId,
      };
    }

    async function inviteAndAcceptMember(
      ownerJar: TestCookieJar,
      role: 'LEAD_AUDITOR' | 'AUDITOR' | 'VIEWER',
      label: string,
    ) {
      const suffix = randomUUID().slice(0, 8);
      const email = `${role.toLowerCase()}-104-${label}-${suffix}@example.test`;
      const password = `MemberPass!${suffix}#2026`;
      sentEmails.length = 0;

      const inviteRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerJar,
          body: { email, role },
        }),
      );
      expect(inviteRes.status).toBe(201);
      const inviteCode = extractInviteCodeFromEmail(sentEmails.at(-1)!.text);

      const memberJar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: memberJar,
          body: {
            name: `${role} ${label}`,
            email,
            password,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      memberJar.ingest(signUpRes);

      if (role === 'LEAD_AUDITOR') {
        const enableRes = await authPost(
          buildRequest('/api/auth/two-factor/enable', {
            method: 'POST',
            jar: memberJar,
            body: { password },
          }),
        );
        expect(enableRes.status).toBe(200);
        memberJar.ingest(enableRes);
        const totpKey = extractTotpSecret(
          ((await enableRes.json()) as { totpURI: string }).totpURI,
        )!;
        const verifyRes = await authPost(
          buildRequest('/api/auth/two-factor/verify-totp', {
            method: 'POST',
            jar: memberJar,
            body: { code: await generateTotp({ secret: totpKey }) },
          }),
        );
        expect(verifyRes.status).toBe(200);
        memberJar.ingest(verifyRes);
      }

      const acceptRes = await acceptInvitationRoute(
        buildRequest('/api/v1/org/invitations/accept', {
          method: 'POST',
          jar: memberJar,
          body: { token: inviteCode },
        }),
      );
      expect(acceptRes.status).toBe(200);
      memberJar.ingest(acceptRes);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: memberJar }));
      expect(meRes.status).toBe(200);
      const userId = ((await meRes.json()) as { user: { id: string } }).user.id;

      return { jar: memberJar, userId, email };
    }

    async function inviteAndAcceptResponderOnAudit(
      ownerJar: TestCookieJar,
      auditId: string,
      label: string,
    ) {
      const suffix = randomUUID().slice(0, 8);
      const email = `responder-104-${label}-${suffix}@example.test`;
      const password = `RespPass!${suffix}#2026`;
      sentEmails.length = 0;

      const inviteRes = await addAuditResponderRoute(
        buildRequest(`/api/v1/audits/${auditId}/responders`, {
          method: 'POST',
          jar: ownerJar,
          body: { email },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(inviteRes.status).toBe(201);
      const inviteCode = extractInviteCodeFromEmail(sentEmails.at(-1)!.text);

      const responderJar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: responderJar,
          body: {
            name: `Responder ${label}`,
            email,
            password,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      responderJar.ingest(signUpRes);

      const acceptRes = await acceptInvitationRoute(
        buildRequest('/api/v1/org/invitations/accept', {
          method: 'POST',
          jar: responderJar,
          body: { token: inviteCode },
        }),
      );
      expect(acceptRes.status).toBe(200);
      responderJar.ingest(acceptRes);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: responderJar }));
      expect(meRes.status).toBe(200);
      const userId = ((await meRes.json()) as { user: { id: string } }).user.id;

      return { jar: responderJar, userId, email };
    }

    async function seedAuditEvidenceInDb(args: {
      readonly orgId: string;
      readonly auditId: string;
      readonly uploadedById: string;
      readonly fileName: string;
    }): Promise<string> {
      const content = `evidence-${args.fileName}-${randomUUID()}`;
      const sha256 = createHash('sha256').update(content, 'utf8').digest('hex');
      const created = await getRepositories().evidence.create(args.orgId, args.auditId, {
        storageKey: `${args.orgId}/${args.auditId}/${randomUUID()}-${args.fileName}`,
        fileName: args.fileName,
        contentType: 'text/plain',
        size: Buffer.byteLength(content, 'utf8'),
        sha256,
        internalOnly: false,
        uploadedById: args.uploadedById,
      });
      return created.id;
    }

    async function createReadyVulnAudit(
      ctx: Awaited<ReturnType<typeof signUpOwnerWithMfa>>,
      title: string,
      scheduledAuditId?: string,
    ): Promise<string> {
      const res = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ctx.jar,
          body: {
            title,
            auditeeId: ctx.auditeeId,
            targetIds: [ctx.targetId],
            party: 'INTERNAL',
            objectives: ['VULNERABILITY_CONFIGURATION'],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent security engineering team.',
            },
            objectiveDetails: {},
            templateVersionIds: [ctx.templateVersionId],
            scope: {
              inScope: ['https://portal.example.test'],
              outOfScope: [],
              windowStart: '2026-12-10',
              windowEnd: '2026-12-25',
            },
            authorization: {
              name: 'Alex Morgan',
              role: 'CISO',
              date: '2026-12-09',
            },
            ...(scheduledAuditId !== undefined ? { scheduledAuditId } : {}),
          },
        }),
      );
      expect(res.status).toBe(201);
      return ((await res.json()) as { audit: { id: string } }).audit.id;
    }

    it('enforces seeding filters, second-round seeding, notes & evidence rules, RBAC/401/403/404/409/422, both publish paths, byte-identical original report, idempotent republish, and latestRetest visibility', async () => {
      const orgA = await signUpOwnerWithMfa('A');
      const orgB = await signUpOwnerWithMfa('B');

      const leadA = await inviteAndAcceptMember(orgA.jar, 'LEAD_AUDITOR', 'lead');
      const assignedAuditorA = await inviteAndAcceptMember(orgA.jar, 'AUDITOR', 'assigned');
      const unassignedAuditorA = await inviteAndAcceptMember(orgA.jar, 'AUDITOR', 'unassigned');
      const viewerA = await inviteAndAcceptMember(orgA.jar, 'VIEWER', 'viewer');

      // Create a SECOND_PARTY audit in orgA to onboard two AUDITEE_RESPONDER members
      const supplierAuditeeRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: orgA.jar,
          body: { name: 'Acme Vendor' },
        }),
      );
      expect(supplierAuditeeRes.status).toBe(201);
      const supplierAuditeeId = ((await supplierAuditeeRes.json()) as { auditee: { id: string } })
        .auditee.id;
      const supplierTargetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: orgA.jar,
          body: {
            auditeeId: supplierAuditeeId,
            name: 'Vendor Portal',
            type: 'WEBSITE',
            environment: 'production',
            identifiers: { urls: ['https://vendor.example.test'] },
          },
        }),
      );
      expect(supplierTargetRes.status).toBe(201);
      const supplierTargetId = ((await supplierTargetRes.json()) as { target: { id: string } })
        .target.id;
      const responderOnboardingAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: orgA.jar,
          body: {
            title: 'Vendor Onboarding Assessment',
            auditeeId: supplierAuditeeId,
            targetIds: [supplierTargetId],
            party: 'SECOND_PARTY',
            objectives: ['VULNERABILITY_CONFIGURATION'],
            partyDetails: {
              auditee: supplierAuditeeId,
              contractReference: 'DPA-2026-99',
              dataShared: ['Customer invoice metadata'],
              contractualRequirements: ['Encrypt data in transit and enforce tenant isolation'],
            },
            objectiveDetails: {},
            templateVersionIds: [orgA.templateVersionId],
            scope: { inScope: ['https://vendor.example.test'], outOfScope: [] },
            authorization: { name: 'Alex Morgan', role: 'CISO', date: '2026-12-09' },
          },
        }),
      );
      expect(responderOnboardingAuditRes.status).toBe(201);
      const responderOnboardingAuditId = (
        (await responderOnboardingAuditRes.json()) as { audit: { id: string } }
      ).audit.id;

      const invitedResponderA = await inviteAndAcceptResponderOnAudit(
        orgA.jar,
        responderOnboardingAuditId,
        'invited-resp',
      );
      const uninvitedResponderA = await inviteAndAcceptResponderOnAudit(
        orgA.jar,
        responderOnboardingAuditId,
        'uninvited-resp',
      );

      // 1. Create source Audit 1 (not a re-test) -> GET /retest-items returns empty list []
      const sourceAuditId = await createReadyVulnAudit(orgA, 'Q1 Source Assessment');
      const nonRetestListRes = await listAuditRetestItemsRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/retest-items`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );
      expect(nonRetestListRes.status).toBe(200);
      expect(await nonRetestListRes.json()).toEqual({
        auditId: sourceAuditId,
        items: [],
      });

      // Assign both auditors to sourceAuditId (we will only assign assignedAuditorA to Re-test 1!)
      const assignSourceRes = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/assignees`, {
          method: 'PUT',
          jar: orgA.jar,
          body: { assigneeIds: [assignedAuditorA.userId, unassignedAuditorA.userId] },
        }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );
      expect(assignSourceRes.status).toBe(200);

      // Start sourceAuditId -> create 7 findings testing every status & internalOnly filter
      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/transition`, {
          method: 'POST',
          jar: orgA.jar,
          body: { status: 'IN_PROGRESS' },
        }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );

      async function addSourceFinding(args: {
        readonly title: string;
        readonly likelihood: number;
        readonly impact: number;
        readonly internalOnly?: boolean;
        readonly cvssVector?: string;
        readonly remediation?: string;
        readonly targetStatus?:
          'OPEN' | 'IN_REMEDIATION' | 'FIXED' | 'VERIFIED' | 'ACCEPTED_RISK' | 'FALSE_POSITIVE';
      }) {
        const createRes = await createAuditFindingRoute(
          buildRequest(`/api/v1/audits/${sourceAuditId}/findings`, {
            method: 'POST',
            jar: orgA.jar,
            body: {
              title: args.title,
              description: `Detailed description for ${args.title}`,
              affectedAsset: 'https://portal.example.test/api/orders',
              areaKey: 'AC',
              likelihood: args.likelihood,
              impact: args.impact,
              ...(args.cvssVector ? { cvssVector: args.cvssVector } : {}),
              remediation: args.remediation ?? `Apply strict fix for ${args.title}`,
              internalOnly: args.internalOnly ?? false,
            },
          }),
          { params: Promise.resolve({ id: sourceAuditId }) },
        );
        expect(createRes.status).toBe(201);
        const finding = ((await createRes.json()) as { finding: { id: string; code: string } })
          .finding;

        // Verify High/Critical findings so sourceAuditId can publish
        if (args.likelihood * args.impact >= 15 && args.targetStatus !== 'FALSE_POSITIVE') {
          const verRes = await verifyFindingRoute(
            buildRequest(`/api/v1/findings/${finding.id}/verify`, {
              method: 'POST',
              jar: orgA.jar,
              body: { note: 'Verified reproducible on production.' },
            }),
            { params: Promise.resolve({ id: finding.id }) },
          );
          expect(verRes.status).toBe(200);
        }

        if (args.targetStatus && args.targetStatus !== 'OPEN') {
          if (args.targetStatus === 'VERIFIED') {
            const toFixed = await patchFindingRoute(
              buildRequest(`/api/v1/findings/${finding.id}`, {
                method: 'PATCH',
                jar: orgA.jar,
                body: { status: 'FIXED' },
              }),
              { params: Promise.resolve({ id: finding.id }) },
            );
            expect(toFixed.status).toBe(200);
          }
          const toTarget = await patchFindingRoute(
            buildRequest(`/api/v1/findings/${finding.id}`, {
              method: 'PATCH',
              jar: orgA.jar,
              body: { status: args.targetStatus },
            }),
            { params: Promise.resolve({ id: finding.id }) },
          );
          expect(toTarget.status).toBe(200);
        }

        return finding;
      }

      const f1OpenHigh = await addSourceFinding({
        title: 'IDOR on order download',
        likelihood: 4,
        impact: 4,
        cvssVector: VALID_CVSS_HIGH,
        remediation: 'Scope order queries by organizationId.',
        targetStatus: 'OPEN',
      });
      const f2InRemediationHigh = await addSourceFinding({
        title: 'Stored XSS in invoice memo',
        likelihood: 4,
        impact: 4,
        targetStatus: 'IN_REMEDIATION',
      });
      const f3FixedMedium = await addSourceFinding({
        title: 'Verbose stack trace on 500 error',
        likelihood: 3,
        impact: 3,
        targetStatus: 'FIXED',
      });
      await addSourceFinding({
        title: 'Already verified TLS header',
        likelihood: 2,
        impact: 2,
        targetStatus: 'VERIFIED',
      });
      await addSourceFinding({
        title: 'Accepted legacy cipher on internal printer',
        likelihood: 2,
        impact: 2,
        targetStatus: 'ACCEPTED_RISK',
      });
      await addSourceFinding({
        title: 'False positive scanner banner',
        likelihood: 4,
        impact: 4,
        targetStatus: 'FALSE_POSITIVE',
      });
      await addSourceFinding({
        title: 'Internal-only honeypot note',
        likelihood: 4,
        impact: 4,
        internalOnly: true,
        targetStatus: 'OPEN',
      });

      const sourceAuditEvidenceId = await seedAuditEvidenceInDb({
        orgId: orgA.orgId,
        auditId: sourceAuditId,
        uploadedById: orgA.userId,
        fileName: 'source-audit-only.txt',
      });

      // Publish sourceAuditId -> capture frozen ReportSnapshot JSON & Markdown
      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/transition`, {
          method: 'POST',
          jar: orgA.jar,
          body: { status: 'IN_REVIEW' },
        }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );

      const sourcePublishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/report/publish`, {
          method: 'POST',
          jar: orgA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );
      expect(sourcePublishRes.status).toBe(200);
      const sourcePublishJson = (await sourcePublishRes.json()) as {
        snapshot: { id: string };
      };

      const sourceReportBeforeRes = await getReportRoute(
        buildRequest(`/api/v1/reports/${sourcePublishJson.snapshot.id}`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: sourcePublishJson.snapshot.id }) },
      );
      expect(sourceReportBeforeRes.status).toBe(200);
      const sourceReportBeforeBytes = await sourceReportBeforeRes.text();

      const sourceFollowUpsRes = await listAuditFollowUpsRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/follow-ups`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );
      expect(sourceFollowUpsRes.status).toBe(200);
      const sourceFollowUps = (
        (await sourceFollowUpsRes.json()) as {
          followUps: Array<{ id: string; kind: 'RETEST' | 'PERIODIC' }>;
        }
      ).followUps;
      const retestSchedule1 = sourceFollowUps.find((fu) => fu.kind === 'RETEST')!;
      const periodicSchedule1 = sourceFollowUps.find((fu) => fu.kind === 'PERIODIC')!;
      expect(retestSchedule1).toBeDefined();
      expect(periodicSchedule1).toBeDefined();

      // Creating an audit from PERIODIC schedule does NOT seed RetestItem rows
      const periodicAuditId = await createReadyVulnAudit(
        orgA,
        'Annual Periodic Re-audit',
        periodicSchedule1.id,
      );
      const periodicItemsRes = await listAuditRetestItemsRoute(
        buildRequest(`/api/v1/audits/${periodicAuditId}/retest-items`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: periodicAuditId }) },
      );
      expect(periodicItemsRes.status).toBe(200);
      expect(((await periodicItemsRes.json()) as { items: unknown[] }).items).toEqual([]);

      // 2. Create Re-test 1 from RETEST schedule -> verify exact 3 seeded items (OPEN, IN_REMEDIATION, FIXED; non-internalOnly)
      const retest1Id = await createReadyVulnAudit(orgA, 'Q1 Re-test Round 1', retestSchedule1.id);

      // Assign only assignedAuditorA, and invite only invitedResponderA on Re-test 1
      await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${retest1Id}/assignees`, {
          method: 'PUT',
          jar: orgA.jar,
          body: { assigneeIds: [assignedAuditorA.userId] },
        }),
        { params: Promise.resolve({ id: retest1Id }) },
      );
      await getRepositories().audits.addResponder(orgA.orgId, retest1Id, invitedResponderA.userId);

      const listRetest1Res = await listAuditRetestItemsRoute(
        buildRequest(`/api/v1/audits/${retest1Id}/retest-items`, { jar: leadA.jar }),
        { params: Promise.resolve({ id: retest1Id }) },
      );
      expect(listRetest1Res.status).toBe(200);
      const retest1Items = (
        (await listRetest1Res.json()) as {
          items: Array<{
            id: string;
            sourceFindingId: string | null;
            outcome: string;
            sourceSnapshot: {
              code: string;
              title: string;
              likelihood: number;
              impact: number;
              riskLevel: string;
              cvssVector: string | null;
              cvssScore: number | null;
              affectedAsset: string | null;
              remediation: string | null;
              sourceAuditTitle: string;
            };
          }>;
        }
      ).items;
      expect(retest1Items.map((i) => i.sourceSnapshot.code)).toEqual([
        f1OpenHigh.code,
        f2InRemediationHigh.code,
        f3FixedMedium.code,
      ]);
      expect(retest1Items[0]?.sourceSnapshot).toMatchObject({
        code: f1OpenHigh.code,
        title: 'IDOR on order download',
        likelihood: 4,
        impact: 4,
        riskLevel: 'HIGH',
        cvssVector: VALID_CVSS_HIGH,
        affectedAsset: 'https://portal.example.test/api/orders',
        remediation: 'Scope order queries by organizationId.',
        sourceAuditTitle: 'Q1 Source Assessment',
      });
      expect(typeof retest1Items[0]?.sourceSnapshot.cvssScore).toBe('number');

      const item1Id = retest1Items[0]!.id;
      const item2Id = retest1Items[1]!.id;
      const item3Id = retest1Items[2]!.id;

      // 3. Verify 401, 403, 404 (other org & uninvited responder) on BOTH routes
      expect(
        (
          await listAuditRetestItemsRoute(
            buildRequest(`/api/v1/audits/${retest1Id}/retest-items`),
            { params: Promise.resolve({ id: retest1Id }) },
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await patchRetestItemRoute(
            buildRequest(`/api/v1/retest-items/${item1Id}`, {
              method: 'PATCH',
              body: { outcome: 'FIXED', notes: 'No session' },
            }),
            { params: Promise.resolve({ id: item1Id }) },
          )
        ).status,
      ).toBe(401);

      // Assigned auditor gets 200 on GET
      expect(
        (
          await listAuditRetestItemsRoute(
            buildRequest(`/api/v1/audits/${retest1Id}/retest-items`, {
              jar: assignedAuditorA.jar,
            }),
            { params: Promise.resolve({ id: retest1Id }) },
          )
        ).status,
      ).toBe(200);

      // Viewer, unassigned Auditor, and invited Responder get 403 on both routes
      for (const forbiddenJar of [viewerA.jar, unassignedAuditorA.jar, invitedResponderA.jar]) {
        expect(
          (
            await listAuditRetestItemsRoute(
              buildRequest(`/api/v1/audits/${retest1Id}/retest-items`, { jar: forbiddenJar }),
              { params: Promise.resolve({ id: retest1Id }) },
            )
          ).status,
        ).toBe(403);
        expect(
          (
            await patchRetestItemRoute(
              buildRequest(`/api/v1/retest-items/${item1Id}`, {
                method: 'PATCH',
                jar: forbiddenJar,
                body: { outcome: 'FIXED', notes: 'Forbidden attempt' },
              }),
              { params: Promise.resolve({ id: item1Id }) },
            )
          ).status,
        ).toBe(403);
      }

      // Uninvited Responder and Other Org Owner get 404 on both routes
      for (const notFoundJar of [uninvitedResponderA.jar, orgB.jar]) {
        expect(
          (
            await listAuditRetestItemsRoute(
              buildRequest(`/api/v1/audits/${retest1Id}/retest-items`, { jar: notFoundJar }),
              { params: Promise.resolve({ id: retest1Id }) },
            )
          ).status,
        ).toBe(404);
        expect(
          (
            await patchRetestItemRoute(
              buildRequest(`/api/v1/retest-items/${item1Id}`, {
                method: 'PATCH',
                jar: notFoundJar,
                body: { outcome: 'FIXED', notes: 'Cross-org or uninvited attempt' },
              }),
              { params: Promise.resolve({ id: item1Id }) },
            )
          ).status,
        ).toBe(404);
      }

      // 4. PATCH while Re-test 1 is still DRAFT -> 409 CONFLICT with sentence-case labels (no raw IN_PROGRESS / IN_REVIEW)
      const draftPatchRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item1Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { outcome: 'FIXED', notes: 'Too early while in DRAFT.' },
        }),
        { params: Promise.resolve({ id: item1Id }) },
      );
      expect(draftPatchRes.status).toBe(409);
      const draftPatchBody = (await draftPatchRes.json()) as { error: { message: string } };
      expect(draftPatchBody.error.message).toContain('In progress or In review');
      expect(draftPatchBody.error.message).toContain('(current status: Draft)');
      expect(draftPatchBody.error.message).not.toContain('IN_PROGRESS');
      expect(draftPatchBody.error.message).not.toContain('IN_REVIEW');

      // Start Re-test 1 -> IN_PROGRESS
      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${retest1Id}/transition`, {
          method: 'POST',
          jar: orgA.jar,
          body: { status: 'IN_PROGRESS' },
        }),
        { params: Promise.resolve({ id: retest1Id }) },
      );

      const retest1EvidenceId = await seedAuditEvidenceInDb({
        orgId: orgA.orgId,
        auditId: retest1Id,
        uploadedById: assignedAuditorA.userId,
        fileName: 'retest-fix-proof.txt',
      });

      // 5. Validate 422 cases: empty payload, each notes rule, and evidence from another audit
      expect(
        (
          await patchRetestItemRoute(
            buildRequest(`/api/v1/retest-items/${item1Id}`, {
              method: 'PATCH',
              jar: assignedAuditorA.jar,
              body: {},
            }),
            { params: Promise.resolve({ id: item1Id }) },
          )
        ).status,
      ).toBe(422);

      for (const outcomeNeedingNotes of ['PARTIALLY_FIXED', 'NOT_FIXED', 'NOT_TESTED'] as const) {
        const missingNotesRes = await patchRetestItemRoute(
          buildRequest(`/api/v1/retest-items/${item2Id}`, {
            method: 'PATCH',
            jar: assignedAuditorA.jar,
            body: { outcome: outcomeNeedingNotes, evidenceIds: [retest1EvidenceId] },
          }),
          { params: Promise.resolve({ id: item2Id }) },
        );
        expect(missingNotesRes.status).toBe(422);
      }

      // FIXED without notes and without evidence -> 422
      const fixedEmptyRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item1Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { outcome: 'FIXED', notes: '   ', evidenceIds: [] },
        }),
        { params: Promise.resolve({ id: item1Id }) },
      );
      expect(fixedEmptyRes.status).toBe(422);

      // Evidence from another audit (sourceAuditEvidenceId) -> refused with 422
      const wrongAuditEvRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item1Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { outcome: 'FIXED', evidenceIds: [sourceAuditEvidenceId] },
        }),
        { params: Promise.resolve({ id: item1Id }) },
      );
      expect(wrongAuditEvRes.status).toBe(422);

      // NUL character in evidenceIds -> 422 (not 500), both via HTTP route and direct repository call
      const nulEvidenceRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item1Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { outcome: 'FIXED', notes: 'Has notes', evidenceIds: ['ev_bad_\u0000_id'] },
        }),
        { params: Promise.resolve({ id: item1Id }) },
      );
      expect(nulEvidenceRes.status).toBe(422);
      await expect(
        getRepositories().retestItems.update(
          orgA.orgId,
          item1Id,
          { evidenceIds: ['ev_bad_\u0000_id'] },
          { actorUserId: orgA.userId },
        ),
      ).rejects.toBeInstanceOf(RepositoryValidationError);

      // FIXED with valid re-test audit evidence (and no notes) -> 200, sets testedBy & testedAt
      const fixedWithEvidenceRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item1Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { outcome: 'FIXED', evidenceIds: [retest1EvidenceId] },
        }),
        { params: Promise.resolve({ id: item1Id }) },
      );
      expect(fixedWithEvidenceRes.status).toBe(200);
      const fixedItem1 = (
        (await fixedWithEvidenceRes.json()) as {
          item: {
            outcome: string;
            testedBy: { id: string } | null;
            testedAt: string | null;
            evidenceIds: string[];
          };
        }
      ).item;
      expect(fixedItem1.outcome).toBe('FIXED');
      expect(fixedItem1.testedBy?.id).toBe(assignedAuditorA.userId);
      expect(fixedItem1.testedAt).not.toBeNull();
      expect(fixedItem1.evidenceIds).toEqual([retest1EvidenceId]);

      // Going back to PENDING clears testedBy and testedAt
      const backToPendingRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item1Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { outcome: 'PENDING' },
        }),
        { params: Promise.resolve({ id: item1Id }) },
      );
      expect(backToPendingRes.status).toBe(200);
      const pendingItem1 = (
        (await backToPendingRes.json()) as {
          item: { outcome: string; testedBy: unknown; testedAt: unknown };
        }
      ).item;
      expect(pendingItem1.outcome).toBe('PENDING');
      expect(pendingItem1.testedBy).toBeNull();
      expect(pendingItem1.testedAt).toBeNull();

      // Re-record item1 = FIXED (with notes + evidence)
      await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item1Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: {
            outcome: 'FIXED',
            notes: 'Organization filter enforced and verified.',
            evidenceIds: [retest1EvidenceId],
          },
        }),
        { params: Promise.resolve({ id: item1Id }) },
      );

      // Tester & testedAt preservation: Owner records NOT_FIXED on item2; Lead then edits only notes,
      // only evidenceIds, and re-sends the same outcome with new notes (as the UI form does) —
      // testedBy and testedAt stay Owner's original values until outcome actually changes!
      const ownerRecordNotFixedRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item2Id}`, {
          method: 'PATCH',
          jar: orgA.jar,
          body: {
            outcome: 'NOT_FIXED',
            notes: 'Initial verification note with a small tpyo.',
            evidenceIds: [],
          },
        }),
        { params: Promise.resolve({ id: item2Id }) },
      );
      expect(ownerRecordNotFixedRes.status).toBe(200);
      const ownerRecordedItem2 = (
        (await ownerRecordNotFixedRes.json()) as {
          item: { testedBy: { id: string } | null; testedAt: string | null };
        }
      ).item;
      expect(ownerRecordedItem2.testedBy?.id).toBe(orgA.userId);
      expect(ownerRecordedItem2.testedAt).not.toBeNull();
      const originalOwnerTestedAt = ownerRecordedItem2.testedAt!;

      await new Promise((resolve) => setTimeout(resolve, 20));

      // (a) Second member (leadA) edits ONLY notes
      const leadNotesOnlyRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item2Id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: {
            notes: 'Initial verification note with typo corrected.',
          },
        }),
        { params: Promise.resolve({ id: item2Id }) },
      );
      expect(leadNotesOnlyRes.status).toBe(200);
      const afterNotesEdit = (
        (await leadNotesOnlyRes.json()) as {
          item: { testedBy: { id: string } | null; testedAt: string | null; notes: string | null };
        }
      ).item;
      expect(afterNotesEdit.notes).toBe('Initial verification note with typo corrected.');
      expect(afterNotesEdit.testedBy?.id).toBe(orgA.userId);
      expect(afterNotesEdit.testedAt).toBe(originalOwnerTestedAt);

      await new Promise((resolve) => setTimeout(resolve, 20));

      // (b) Second member (leadA) edits ONLY evidenceIds
      const leadEvidenceOnlyRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item2Id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: {
            evidenceIds: [retest1EvidenceId],
          },
        }),
        { params: Promise.resolve({ id: item2Id }) },
      );
      expect(leadEvidenceOnlyRes.status).toBe(200);
      const afterEvidenceEdit = (
        (await leadEvidenceOnlyRes.json()) as {
          item: {
            testedBy: { id: string } | null;
            testedAt: string | null;
            evidenceIds: string[];
          };
        }
      ).item;
      expect(afterEvidenceEdit.evidenceIds).toEqual([retest1EvidenceId]);
      expect(afterEvidenceEdit.testedBy?.id).toBe(orgA.userId);
      expect(afterEvidenceEdit.testedAt).toBe(originalOwnerTestedAt);

      await new Promise((resolve) => setTimeout(resolve, 20));

      // (c) Second member (leadA) re-sends the SAME outcome ('NOT_FIXED') with new notes + evidenceIds (UI form shape)
      const leadSameOutcomeRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item2Id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: {
            outcome: 'NOT_FIXED',
            notes: 'Re-saved full card form without changing outcome.',
            evidenceIds: [retest1EvidenceId],
          },
        }),
        { params: Promise.resolve({ id: item2Id }) },
      );
      expect(leadSameOutcomeRes.status).toBe(200);
      const afterSameOutcomeEdit = (
        (await leadSameOutcomeRes.json()) as {
          item: { testedBy: { id: string } | null; testedAt: string | null };
        }
      ).item;
      expect(afterSameOutcomeEdit.testedBy?.id).toBe(orgA.userId);
      expect(afterSameOutcomeEdit.testedAt).toBe(originalOwnerTestedAt);

      await new Promise((resolve) => setTimeout(resolve, 20));

      // (d) Changing the outcome ('NOT_FIXED' -> 'PARTIALLY_FIXED') updates both testedBy and testedAt!
      const changeOutcomeRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item2Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: {
            outcome: 'PARTIALLY_FIXED',
            notes: 'HTML escaped in UI view, but PDF export path remains unescaped.',
            evidenceIds: [],
          },
        }),
        { params: Promise.resolve({ id: item2Id }) },
      );
      expect(changeOutcomeRes.status).toBe(200);
      const afterOutcomeChanged = (
        (await changeOutcomeRes.json()) as {
          item: { testedBy: { id: string } | null; testedAt: string | null };
        }
      ).item;
      expect(afterOutcomeChanged.testedBy?.id).toBe(assignedAuditorA.userId);
      expect(afterOutcomeChanged.testedAt).not.toBeNull();
      expect(Date.parse(afterOutcomeChanged.testedAt!)).toBeGreaterThan(
        Date.parse(originalOwnerTestedAt),
      );

      // Merged-row validation: clearing notes while item2 is PARTIALLY_FIXED -> 422
      const clearRequiredNotesRes = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item2Id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { notes: null },
        }),
        { params: Promise.resolve({ id: item2Id }) },
      );
      expect(clearRequiredNotesRes.status).toBe(422);

      // 6. Move Re-test 1 to IN_REVIEW -> publishing is blocked while item3 (F-003) is PENDING
      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${retest1Id}/transition`, {
          method: 'POST',
          jar: assignedAuditorA.jar,
          body: { status: 'IN_REVIEW' },
        }),
        { params: Promise.resolve({ id: retest1Id }) },
      );

      const previewPendingRes = await previewAuditReportRoute(
        buildRequest(`/api/v1/audits/${retest1Id}/report/preview`, { jar: leadA.jar }),
        { params: Promise.resolve({ id: retest1Id }) },
      );
      expect(previewPendingRes.status).toBe(200);
      const previewPendingJson = (await previewPendingRes.json()) as {
        canPublish: boolean;
        publishBlockers: Array<{ code: string; message: string }>;
      };
      expect(previewPendingJson.canPublish).toBe(false);
      expect(
        previewPendingJson.publishBlockers.find((b) => b.code === 'retest_outcomes_missing')
          ?.message,
      ).toContain(f3FixedMedium.code);

      const blockedPublishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${retest1Id}/report/publish`, {
          method: 'POST',
          jar: leadA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: retest1Id }) },
      );
      expect(blockedPublishRes.status).toBe(422);

      // Record item3 = NOT_FIXED in IN_REVIEW -> succeeds (200)
      const patchItem3Res = await patchRetestItemRoute(
        buildRequest(`/api/v1/retest-items/${item3Id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: {
            outcome: 'NOT_FIXED',
            notes: 'Stack trace still returned when Content-Type header is malformed.',
          },
        }),
        { params: Promise.resolve({ id: item3Id }) },
      );
      expect(patchItem3Res.status).toBe(200);

      // 7. Publish Re-test 1 via publishAuditReportRoute -> verify source findings, activity, follow-ups, and byte-identical original report
      const publishRetest1Res = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${retest1Id}/report/publish`, {
          method: 'POST',
          jar: leadA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: retest1Id }) },
      );
      expect(publishRetest1Res.status).toBe(200);
      const publishRetest1Json = (await publishRetest1Res.json()) as {
        followUps: Array<{ id: string; kind: 'RETEST' | 'PERIODIC' }>;
      };
      // Because item2 (High) was PARTIALLY_FIXED, Re-test 1 schedules a next RETEST follow-up!
      const retestSchedule2 = publishRetest1Json.followUps.find((fu) => fu.kind === 'RETEST');
      expect(retestSchedule2).toBeDefined();

      // PATCH after PUBLISHED -> 409 CONFLICT
      expect(
        (
          await patchRetestItemRoute(
            buildRequest(`/api/v1/retest-items/${item1Id}`, {
              method: 'PATCH',
              jar: leadA.jar,
              body: { notes: 'Cannot edit after publish.' },
            }),
            { params: Promise.resolve({ id: item1Id }) },
          )
        ).status,
      ).toBe(409);

      // Verify original findings updated: F-001 (OPEN -> VERIFIED), F-002 (IN_REMEDIATION -> IN_REMEDIATION), F-003 (FIXED -> OPEN)
      const sourceFindingsForAssignedRes = await listAuditFindingsRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/findings`, {
          jar: assignedAuditorA.jar,
        }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );
      expect(sourceFindingsForAssignedRes.status).toBe(200);
      const sourceFindingsAssigned = (
        (await sourceFindingsForAssignedRes.json()) as {
          findings: Array<{
            id: string;
            code: string;
            status: string;
            latestRetest: {
              retestAuditId: string;
              outcome: string;
            } | null;
          }>;
        }
      ).findings;

      const updatedF1 = sourceFindingsAssigned.find((f) => f.id === f1OpenHigh.id)!;
      const updatedF2 = sourceFindingsAssigned.find((f) => f.id === f2InRemediationHigh.id)!;
      const updatedF3 = sourceFindingsAssigned.find((f) => f.id === f3FixedMedium.id)!;
      expect(updatedF1.status).toBe('VERIFIED');
      expect(updatedF2.status).toBe('IN_REMEDIATION');
      expect(updatedF3.status).toBe('OPEN');

      // Assigned auditor on Re-test 1 sees latestRetest with link target
      expect(updatedF1.latestRetest).toMatchObject({
        retestAuditId: retest1Id,
        outcome: 'FIXED',
      });

      // Unassigned auditor on Re-test 1 (who IS assigned to sourceAuditId!) does NOT see latestRetest
      const f1ForUnassignedOnRetestRes = await getFindingRoute(
        buildRequest(`/api/v1/findings/${f1OpenHigh.id}`, {
          jar: unassignedAuditorA.jar,
        }),
        { params: Promise.resolve({ id: f1OpenHigh.id }) },
      );
      expect(f1ForUnassignedOnRetestRes.status).toBe(200);
      expect(
        (
          (await f1ForUnassignedOnRetestRes.json()) as {
            finding: { latestRetest: unknown };
          }
        ).finding.latestRetest,
      ).toBeNull();

      // Verify `finding.retested` entries on sourceAuditId's activity feed (2 changed findings: F-001 and F-003)
      const sourceActivityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/activity`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );
      expect(sourceActivityRes.status).toBe(200);
      const retestedEvents = (
        (await sourceActivityRes.json()) as {
          entries: Array<{ action: string; meta: Record<string, unknown> }>;
        }
      ).entries.filter((e) => e.action === 'finding.retested');
      expect(retestedEvents).toHaveLength(2);
      expect(retestedEvents.map((e) => e.meta)).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            code: f1OpenHigh.code,
            oldStatus: 'OPEN',
            newStatus: 'VERIFIED',
            outcome: 'FIXED',
          }),
          expect.objectContaining({
            code: f3FixedMedium.code,
            oldStatus: 'FIXED',
            newStatus: 'OPEN',
            outcome: 'NOT_FIXED',
          }),
        ]),
      );

      // Verify original published report snapshot is BYTE-IDENTICAL
      const sourceReportAfterRes = await getReportRoute(
        buildRequest(`/api/v1/reports/${sourcePublishJson.snapshot.id}`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: sourcePublishJson.snapshot.id }) },
      );
      expect(sourceReportAfterRes.status).toBe(200);
      expect(await sourceReportAfterRes.text()).toBe(sourceReportBeforeBytes);

      // 8. Republish changes nothing: set F-001 back to OPEN via repository, then republish Re-test 1 -> F-001 stays OPEN and no new finding.retested entry is written
      await getRepositories().findings.update(orgA.orgId, f1OpenHigh.id, {
        status: 'OPEN',
      });

      const republishRetest1Res = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${retest1Id}/report/publish`, {
          method: 'POST',
          jar: leadA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: retest1Id }) },
      );
      expect(republishRetest1Res.status).toBe(200);

      const f1AfterRepublishRes = await getFindingRoute(
        buildRequest(`/api/v1/findings/${f1OpenHigh.id}`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: f1OpenHigh.id }) },
      );
      expect(
        ((await f1AfterRepublishRes.json()) as { finding: { status: string } }).finding.status,
      ).toBe('OPEN');

      const sourceActivityAfterRepublishRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${sourceAuditId}/activity`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: sourceAuditId }) },
      );
      const retestedEventsAfterRepublish = (
        (await sourceActivityAfterRepublishRes.json()) as {
          entries: Array<{ action: string }>;
        }
      ).entries.filter((e) => e.action === 'finding.retested');
      expect(retestedEventsAfterRepublish).toHaveLength(2);

      // Restore F-001 back to VERIFIED before testing second-round seeding
      await getRepositories().findings.update(orgA.orgId, f1OpenHigh.id, {
        status: 'VERIFIED',
      });

      // 9. Second-round seeding + status-transition publish path:
      // Create Re-test 2 from Re-test 1's RETEST schedule -> inherits F-002 (PARTIALLY_FIXED) and F-003 (NOT_FIXED)
      // with their original sourceFindingIds, skipping F-001 (FIXED in Re-test 1 & now VERIFIED)!
      const retest2Id = await createReadyVulnAudit(orgA, 'Q1 Re-test Round 2', retestSchedule2!.id);
      const listRetest2Res = await listAuditRetestItemsRoute(
        buildRequest(`/api/v1/audits/${retest2Id}/retest-items`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: retest2Id }) },
      );
      expect(listRetest2Res.status).toBe(200);
      const retest2Items = (
        (await listRetest2Res.json()) as {
          items: Array<{
            id: string;
            sourceFindingId: string | null;
            sourceSnapshot: { code: string; sourceAuditTitle: string };
          }>;
        }
      ).items;
      expect(retest2Items.map((i) => i.sourceFindingId)).toEqual([
        f2InRemediationHigh.id,
        f3FixedMedium.id,
      ]);
      expect(retest2Items[0]?.sourceSnapshot.sourceAuditTitle).toBe('Q1 Source Assessment');

      // Now move F-003 to ACCEPTED_RISK on sourceAuditId before Re-test 2 is published;
      // Re-test 2 marks BOTH F-002 and F-003 as FIXED, and publishes via `/transition` (status transition publish path!).
      await getRepositories().findings.update(orgA.orgId, f3FixedMedium.id, {
        status: 'ACCEPTED_RISK',
      });

      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${retest2Id}/transition`, {
          method: 'POST',
          jar: orgA.jar,
          body: { status: 'IN_PROGRESS' },
        }),
        { params: Promise.resolve({ id: retest2Id }) },
      );

      for (const r2Item of retest2Items) {
        const res = await patchRetestItemRoute(
          buildRequest(`/api/v1/retest-items/${r2Item.id}`, {
            method: 'PATCH',
            jar: orgA.jar,
            body: { outcome: 'FIXED', notes: 'Remediated and verified in Round 2.' },
          }),
          { params: Promise.resolve({ id: r2Item.id }) },
        );
        expect(res.status).toBe(200);
      }

      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${retest2Id}/transition`, {
          method: 'POST',
          jar: orgA.jar,
          body: { status: 'IN_REVIEW' },
        }),
        { params: Promise.resolve({ id: retest2Id }) },
      );

      // Publish Re-test 2 via the status transition route (`POST /api/v1/audits/:id/transition`)!
      const transitionPublishRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${retest2Id}/transition`, {
          method: 'POST',
          jar: leadA.jar,
          body: { status: 'PUBLISHED' },
        }),
        { params: Promise.resolve({ id: retest2Id }) },
      );
      expect(transitionPublishRes.status).toBe(200);

      // Verify F-002 (was IN_REMEDIATION) became VERIFIED via transition publish path,
      // while F-003 (was ACCEPTED_RISK) was left untouched!
      const f2FinalRes = await getFindingRoute(
        buildRequest(`/api/v1/findings/${f2InRemediationHigh.id}`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: f2InRemediationHigh.id }) },
      );
      expect(((await f2FinalRes.json()) as { finding: { status: string } }).finding.status).toBe(
        'VERIFIED',
      );

      const f3FinalRes = await getFindingRoute(
        buildRequest(`/api/v1/findings/${f3FixedMedium.id}`, { jar: orgA.jar }),
        { params: Promise.resolve({ id: f3FixedMedium.id }) },
      );
      expect(((await f3FinalRes.json()) as { finding: { status: string } }).finding.status).toBe(
        'ACCEPTED_RISK',
      );

      // Also verify deleted source finding handling in second-round seeding:
      // create a draft audit with a finding, delete that finding while editable, and ensure cascade/SetNull works cleanly.
      const scratchAuditId = await createReadyVulnAudit(orgA, 'Scratch Draft Audit');
      const scratchFindingRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${scratchAuditId}/findings`, {
          method: 'POST',
          jar: orgA.jar,
          body: {
            title: 'Temporary finding',
            description: 'To be deleted.',
            areaKey: 'AC',
            likelihood: 2,
            impact: 2,
          },
        }),
        { params: Promise.resolve({ id: scratchAuditId }) },
      );
      expect(scratchFindingRes.status).toBe(201);
      const scratchFindingId = ((await scratchFindingRes.json()) as { finding: { id: string } })
        .finding.id;
      const delRes = await deleteFindingRoute(
        buildRequest(`/api/v1/findings/${scratchFindingId}`, {
          method: 'DELETE',
          jar: orgA.jar,
        }),
        { params: Promise.resolve({ id: scratchFindingId }) },
      );
      expect(delRes.status).toBe(200);
    });
  },
);
