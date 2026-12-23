import { randomUUID } from 'node:crypto';
import http from 'node:http';
import { type AddressInfo } from 'node:net';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditOpinion,
  AuditParty,
  AuditStatus,
  FindingClassification,
  ItemResult,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { startS3TestServer, type RunningS3TestServer } from '../e2e/helpers/s3-test-server';
import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { POST as createAuditeeRoute } from '../src/app/api/v1/auditees/route';
import { POST as generateAuditActionsRoute } from '../src/app/api/v1/audits/[id]/actions/generate/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { POST as createAuditFindingRoute } from '../src/app/api/v1/audits/[id]/findings/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { GET as previewAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/preview/route';
import { POST as publishAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import { PATCH as patchAuditRoute } from '../src/app/api/v1/audits/[id]/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { POST as verifyFindingRoute } from '../src/app/api/v1/findings/[id]/verify/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { GET as getReportHtmlRoute } from '../src/app/api/v1/reports/[id]/html/route';
import { GET as getReportRoute } from '../src/app/api/v1/reports/[id]/route';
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
import { REPORT_RENDER_TOKEN_HEADER } from '../src/server/report-render-token';
import {
  setReportChromiumForTesting,
  setReportRenderBaseUrlForTesting,
  waitForAllInFlightReportPdfJobsForTesting,
} from '../src/server/services/reports';
import { setEvidenceStorageConfigForTesting } from '../src/server/storage/s3';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const TEST_S3_BUCKET = 'evidence';
const TEST_S3_ACCESS_KEY = 'report_s3_access_key';
const TEST_S3_SECRET_KEY = 'report_s3_secret_key_value';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.245',
  });

  if (options?.jar) {
    const cookieHeader = options.jar.toHeader();
    if (cookieHeader.length > 0) {
      headers.set('Cookie', cookieHeader);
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
  'Task 6.2 Report preview, publish, Markdown/PDF download & Chromium HTML-to-PDF integration tests (FR-60, FR-61, FR-102, NFR-1, NFR-2 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let s3Server: RunningS3TestServer | null = null;
    let htmlRenderServer: http.Server | null = null;
    let nextIpOctet = 45;

    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 235 ? 45 : nextIpOctet + 1;
      return `198.51.100.${octet}`;
    }

    beforeAll(async () => {
      process.env.APP_NAME ??= 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_REGION = 'us-east-1';
      process.env.S3_BUCKET = TEST_S3_BUCKET;
      process.env.S3_ACCESS_KEY_ID = TEST_S3_ACCESS_KEY;
      process.env.S3_SECRET_ACCESS_KEY = TEST_S3_SECRET_KEY;
      process.env.S3_FORCE_PATH_STYLE = 'true';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';

      s3Server = await startS3TestServer({
        port: 0,
        host: '127.0.0.1',
        bucket: TEST_S3_BUCKET,
        region: 'us-east-1',
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        reuseExternalIfListening: false,
      });
      process.env.S3_ENDPOINT = s3Server.endpoint;
      setEvidenceStorageConfigForTesting({
        endpoint: s3Server.endpoint,
        region: 'us-east-1',
        bucket: TEST_S3_BUCKET,
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        forcePathStyle: true,
      });

      // Local HTTP server bridging `/api/v1/reports/:id/html` for headless Playwright Chromium
      htmlRenderServer = http.createServer((req, res) => {
        void (async () => {
          const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
          const match = /^\/api\/v1\/reports\/([^/]+)\/html$/.exec(reqUrl.pathname);
          if (!match?.[1] || req.method !== 'GET') {
            res.writeHead(404).end('Not Found');
            return;
          }
          // Verify no secret token is ever leaked in the query string
          if (reqUrl.search.length > 0) {
            res.writeHead(400).end('Unexpected query parameters');
            return;
          }
          const reportId = decodeURIComponent(match[1]);
          const forwardHeaders = new Headers();
          const tokenHeader = req.headers[REPORT_RENDER_TOKEN_HEADER];
          if (typeof tokenHeader === 'string') {
            forwardHeaders.set(REPORT_RENDER_TOKEN_HEADER, tokenHeader);
          }
          const webReq = new Request(`http://127.0.0.1${reqUrl.pathname}`, {
            method: 'GET',
            headers: forwardHeaders,
          });
          const webRes = await getReportHtmlRoute(webReq, {
            params: Promise.resolve({ id: reportId }),
          });
          const bodyText = await webRes.text();
          res.writeHead(webRes.status, {
            'Content-Type': webRes.headers.get('Content-Type') ?? 'text/html; charset=utf-8',
          });
          res.end(bodyText);
        })().catch(() => {
          res.writeHead(500).end('Internal Error');
        });
      });

      await new Promise<void>((resolve) => {
        htmlRenderServer!.listen(0, '127.0.0.1', () => resolve());
      });
      const boundPort = (htmlRenderServer.address() as AddressInfo).port;
      setReportRenderBaseUrlForTesting(`http://127.0.0.1:${boundPort}`);

      resetAuthForTesting();
      setEmailSenderForTesting(memoryEmailSender);
    });

    beforeEach(() => {
      sentEmails.length = 0;
      resetAuthRateLimitersForTesting();
    });

    afterAll(async () => {
      await waitForAllInFlightReportPdfJobsForTesting();
      setReportChromiumForTesting(null);
      setReportRenderBaseUrlForTesting(null);
      setEvidenceStorageConfigForTesting(null);
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();

      if (htmlRenderServer) {
        await new Promise<void>((resolve) => htmlRenderServer!.close(() => resolve()));
      }
      if (s3Server) {
        await s3Server.close();
      }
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
      const email = `owner-nomfa-t62-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T62 ${tag} ${suffix}`,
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
      const email = `${role.toLowerCase()}-t62-${tag}-${suffix}@example.test`;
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

    async function getSystemTemplateVersionId(jar: TestCookieJar, templateKey: string) {
      const listTplRes = await listTemplatesRoute(buildRequest('/api/v1/templates', { jar }));
      const tplList = (
        (await listTplRes.json()) as {
          templates: Array<{ id: string; key: string }>;
        }
      ).templates;
      const summary = tplList.find((t) => t.key === templateKey)!;
      const detailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${summary.id}`, { jar }),
        { params: Promise.resolve({ id: summary.id }) },
      );
      const detail = (await detailRes.json()) as {
        template: { versions: Array<{ id: string }> };
      };
      return detail.template.versions[0]!.id;
    }

    it('enforces 401/403/404/409/422, publishes vulnerability report beginning with "🔒 **Website Security Audit Checklist for", renders Chromium PDF into S3, and increments snapshot versions (PLAN 6.2 Verify)', async () => {
      const ownerA = await createOwnerWithMfa('org-a');
      const ownerNoMfa = await createOwnerWithoutMfa('no-mfa');
      const assignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'assigned');
      const unassignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'unassigned');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'viewer');

      const ownerB = await createOwnerWithMfa('org-b');
      const auditorB = await inviteAndJoinMember(ownerB.jar, 'AUDITOR', 'b-auditor');

      // Create WEBSITE target "Acme Portal" + draft internal vulnerability audit WITHOUT authorization
      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            name: 'Acme Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://portal.acme.example'] },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;
      const webVersionId = await getSystemTemplateVersionId(ownerA.jar, 'web-app-security-audit');

      const createAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [targetId],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent security engineering auditors.',
            },
            objectiveDetails: {},
            templateVersionIds: [webVersionId],
            scope: {
              inScope: ['https://portal.acme.example/*'],
              outOfScope: [],
            },
          },
        }),
      );
      expect(createAuditRes.status).toBe(201);
      const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

      // Assign assignedAuditorA
      const assignRes = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [assignedAuditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignRes.status).toBe(200);

      // 1. Auth & RBAC & Cross-org 404 on preview and publish
      const unauthPreview = await previewAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/preview`),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(unauthPreview.status).toBe(401);

      const noMfaPreview = await previewAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/preview`, { jar: ownerNoMfa.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(noMfaPreview.status).toBe(403);

      const unassignedPreview = await previewAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/preview`, { jar: unassignedAuditorA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(unassignedPreview.status).toBe(403);

      const viewerDraftPreview = await previewAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/preview`, { jar: viewerA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(viewerDraftPreview.status).toBe(404);

      for (const crossOrgJar of [ownerB.jar, auditorB.jar]) {
        const crossPreview = await previewAuditReportRoute(
          buildRequest(`/api/v1/audits/${auditId}/report/preview`, { jar: crossOrgJar }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(crossPreview.status).toBe(404);

        const crossPublish = await publishAuditReportRoute(
          buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
            method: 'POST',
            jar: crossOrgJar,
          }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(crossPublish.status).toBe(404);
      }

      // Assigned auditor CAN preview, CANNOT publish (403)
      const auditorPreviewRes = await previewAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/preview`, { jar: assignedAuditorA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(auditorPreviewRes.status).toBe(200);
      const initialPreview = (await auditorPreviewRes.json()) as {
        markdown: string;
        canPublish: boolean;
        publishBlockers: Array<{ code: string }>;
      };
      expect(
        initialPreview.markdown.startsWith(
          '🔒 **Website Security Audit Checklist for Acme Portal**',
        ),
      ).toBe(true);
      expect(initialPreview.canPublish).toBe(false);
      expect(initialPreview.publishBlockers.length).toBeGreaterThan(0);

      const auditorPublishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: assignedAuditorA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(auditorPublishRes.status).toBe(403);

      // 2. FR-31 status flow enforcement: publishing from DRAFT or IN_PROGRESS returns 409 CONFLICT
      const createFindingRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditId}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Cross-account invoice IDOR',
            description: 'Invoice endpoint omits customer ownership check.',
            areaKey: 'AC',
            likelihood: 4,
            impact: 4,
            remediation: 'Scope invoice queries by authenticated customerId.',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(createFindingRes.status).toBe(201);
      const findingId = ((await createFindingRes.json()) as { finding: { id: string } }).finding.id;

      // Record authorization first; publishing while still DRAFT must return 409 (not skip FR-31)
      const authPatchRes = await patchAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: {
            authorization: {
              name: 'Claire Moreau',
              role: 'CISO',
              date: '2026-12-15',
            },
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(authPatchRes.status).toBe(200);

      const draftPublishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(draftPublishRes.status).toBe(409);
      const draftPublishErr = (await draftPublishRes.json()) as {
        error: { code: string; message: string };
      };
      expect(draftPublishErr.error.code).toBe('CONFLICT');
      expect(draftPublishErr.error.message).toContain('IN_REVIEW');

      // Transition DRAFT -> IN_PROGRESS (stamps startedAt) -> publishing from IN_PROGRESS still returns 409
      const inProgressRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(inProgressRes.status).toBe(200);
      const inProgressStartedAt = (
        (await inProgressRes.json()) as { audit: { startedAt: string | null } }
      ).audit.startedAt;
      expect(inProgressStartedAt).toBeTruthy();

      const inProgressPublishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(inProgressPublishRes.status).toBe(409);

      // Transition IN_PROGRESS -> IN_REVIEW -> now publish evaluates canTransition & returns 422 while High finding is unverified
      const inReviewRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          body: { status: AuditStatus.IN_REVIEW },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(inReviewRes.status).toBe(200);

      const blockedPublishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(blockedPublishRes.status).toBe(422);

      // Manually verify High finding and generate Next Steps action
      const verifyRes = await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${findingId}/verify`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: findingId }) },
      );
      expect(verifyRes.status).toBe(200);

      const genActionsRes = await generateAuditActionsRoute(
        buildRequest(`/api/v1/audits/${auditId}/actions/generate`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(genActionsRes.status).toBe(200);

      // 3. Publish report v1 from IN_REVIEW -> transitions audit to PUBLISHED (preserving startedAt), freezes ReportSnapshot v1, renders PDF
      const publishV1Res = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishV1Res.status).toBe(200);
      const publishV1Json = (await publishV1Res.json()) as {
        snapshot: { id: string; version: number };
        previousStatus: string;
        auditStatus: string;
        markdown: string;
      };
      expect(publishV1Json.previousStatus).toBe('IN_REVIEW');
      expect(publishV1Json.auditStatus).toBe('PUBLISHED');
      expect(publishV1Json.snapshot.version).toBe(1);
      expect(
        publishV1Json.markdown.startsWith(
          '🔒 **Website Security Audit Checklist for Acme Portal**',
        ),
      ).toBe(true);
      expect(publishV1Json.markdown).toContain('Cross-account invoice IDOR');

      const auditAfterPublish = await getRepositories().audits.getById(ownerA.orgId, auditId);
      expect(auditAfterPublish.startedAt?.toISOString()).toBe(inProgressStartedAt);

      const reportIdV1 = publishV1Json.snapshot.id;

      // Cross-org access on /reports/:id.md, /reports/:id.pdf, and /reports/:id/html returns 404
      for (const suffix of ['.md', '.pdf', ''] as const) {
        const crossReportRes = await getReportRoute(
          buildRequest(`/api/v1/reports/${reportIdV1}${suffix}`, { jar: ownerB.jar }),
          { params: Promise.resolve({ id: `${reportIdV1}${suffix}` }) },
        );
        expect(crossReportRes.status).toBe(404);
      }
      const crossHtmlRes = await getReportHtmlRoute(
        buildRequest(`/api/v1/reports/${reportIdV1}/html`, { jar: ownerB.jar }),
        { params: Promise.resolve({ id: reportIdV1 }) },
      );
      expect(crossHtmlRes.status).toBe(404);

      // Download Markdown (.md)
      const mdRes = await getReportRoute(
        buildRequest(`/api/v1/reports/${reportIdV1}.md`, { jar: assignedAuditorA.jar }),
        { params: Promise.resolve({ id: `${reportIdV1}.md` }) },
      );
      expect(mdRes.status).toBe(200);
      expect(mdRes.headers.get('Content-Type')).toContain('text/markdown');
      expect(mdRes.headers.get('Content-Disposition')).toContain('attachment; filename="');
      const mdText = await mdRes.text();
      expect(mdText.startsWith('🔒 **Website Security Audit Checklist for Acme Portal**')).toBe(
        true,
      );

      // Download PDF (.pdf) -> verifies Chromium rendered A4 PDF stored in S3
      const pdfRes = await getReportRoute(
        buildRequest(`/api/v1/reports/${reportIdV1}.pdf`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: `${reportIdV1}.pdf` }) },
      );
      expect(pdfRes.status).toBe(200);
      expect(pdfRes.headers.get('Content-Type')).toBe('application/pdf');
      expect(pdfRes.headers.get('Content-Disposition')).toContain('.pdf"');
      const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
      expect(pdfBytes.byteLength).toBeGreaterThan(1000);
      expect(pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');

      const storedSnap = await getRepositories().reports.getById(ownerA.orgId, reportIdV1);
      expect(storedSnap.pdfKey).toBeTruthy();
      expect(storedSnap.htmlKey).toBeTruthy();
      expect(s3Server!.hasObject(storedSnap.pdfKey!)).toBe(true);
      expect(s3Server!.hasObject(storedSnap.htmlKey!)).toBe(true);

      // Re-publishing while PUBLISHED creates snapshot version 2 (n + 1)
      const publishV2Res = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishV2Res.status).toBe(200);
      const publishV2Json = (await publishV2Res.json()) as {
        snapshot: { id: string; version: number };
        previousStatus: string;
        snapshots: Array<{ version: number }>;
      };
      expect(publishV2Json.previousStatus).toBe('PUBLISHED');
      expect(publishV2Json.snapshot.version).toBe(2);
      expect(publishV2Json.snapshots.map((s) => s.version)).toEqual([2, 1]);

      await waitForAllInFlightReportPdfJobsForTesting();

      // When Chromium cannot launch, publish STILL succeeds (200 + .md available), and .pdf download
      // returns 503 SERVICE_UNAVAILABLE with Retry-After: 5 until Chromium recovers
      setReportChromiumForTesting({
        async launch() {
          throw new Error("browserType.launch: Executable doesn't exist");
        },
      });
      try {
        const publishV3Res = await publishAuditReportRoute(
          buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
            method: 'POST',
            jar: ownerA.jar,
          }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(publishV3Res.status).toBe(200);
        const publishV3Json = (await publishV3Res.json()) as {
          snapshot: { id: string; version: number };
        };
        expect(publishV3Json.snapshot.version).toBe(3);

        await waitForAllInFlightReportPdfJobsForTesting();

        const v3MdRes = await getReportRoute(
          buildRequest(`/api/v1/reports/${publishV3Json.snapshot.id}.md`, { jar: ownerA.jar }),
          { params: Promise.resolve({ id: `${publishV3Json.snapshot.id}.md` }) },
        );
        expect(v3MdRes.status).toBe(200);

        const unavailablePdfRes = await getReportRoute(
          buildRequest(`/api/v1/reports/${publishV3Json.snapshot.id}.pdf`, { jar: ownerA.jar }),
          { params: Promise.resolve({ id: `${publishV3Json.snapshot.id}.pdf` }) },
        );
        expect(unavailablePdfRes.status).toBe(503);
        expect(unavailablePdfRes.headers.get('Retry-After')).toBe('5');
        const unavailableErr = (await unavailablePdfRes.json()) as {
          error: { code: string; message: string };
        };
        expect(unavailableErr.error.code).toBe('SERVICE_UNAVAILABLE');
        expect(unavailableErr.error.message).toContain('retry');
      } finally {
        setReportChromiumForTesting(null);
      }

      // Closing the audit blocks further report publishing with 409 CONFLICT
      const closeRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          body: { status: AuditStatus.CLOSED },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(closeRes.status).toBe(200);

      const publishAfterCloseRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishAfterCloseRes.status).toBe(409);

      // Activity feed records REPORT_PUBLISHED without ipHash
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditId}/activity`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(activityRes.status).toBe(200);
      const activityEntries = (
        (await activityRes.json()) as {
          entries: Array<{ action: string; meta: Record<string, unknown> }>;
        }
      ).entries;
      expect(activityEntries.some((e) => e.action === ActivityAction.REPORT_PUBLISHED)).toBe(true);
      for (const entry of activityEntries) {
        expect('ipHash' in entry.meta).toBe(false);
      }
    }, 45_000);

    it('derives live ISO 27001 control statuses for external compliance audits, enforces opinion & classification gates, and renders opinion + control conformity table (PLAN 6.2 Verify)', async () => {
      const owner = await createOwnerWithMfa('ext-iso');

      const auditeeRes = await createAuditeeRoute(
        buildRequest('/api/v1/auditees', {
          method: 'POST',
          jar: owner.jar,
          body: {
            name: 'Nimbus Cloud SAS',
            contacts: [{ name: 'Jean Dupont', email: 'jean@nimbus.example' }],
          },
        }),
      );
      expect(auditeeRes.status).toBe(201);
      const clientAuditeeId = ((await auditeeRes.json()) as { auditee: { id: string } }).auditee.id;

      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: clientAuditeeId,
            name: 'Nimbus Cloud ISMS',
            type: TargetType.ORGANIZATION,
            environment: 'corporate',
            identifiers: { domains: ['nimbus.example'] },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;
      const complianceVersionId = await getSystemTemplateVersionId(
        owner.jar,
        'security-program-compliance',
      );

      const createAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditeeId: clientAuditeeId,
            targetIds: [targetId],
            party: AuditParty.EXTERNAL,
            objectives: [AuditObjective.COMPLIANCE],
            partyDetails: {
              assessorFirm: 'Veritas Assurance LLP',
              accreditation: 'ISO_CERTIFICATION_BODY',
              engagementType: 'ISO27001_STAGE2',
              independenceDeclaration:
                'Veritas Assurance LLP confirms independence under ISO/IEC 17021-1.',
              periodUnderReview: {
                start: '2025-04-01',
                end: '2026-03-31',
              },
            },
            objectiveDetails: {
              COMPLIANCE: {
                frameworks: ['ISO27001-2022'],
              },
            },
            templateVersionIds: [complianceVersionId],
            scope: {
              inScope: ['Nimbus Cloud ISMS'],
              outOfScope: [],
            },
            authorization: {
              name: 'Jean Dupont',
              role: 'CEO',
              date: '2026-03-20',
            },
          },
        }),
      );
      expect(createAuditRes.status).toBe(201);
      const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

      // Transition DRAFT -> IN_PROGRESS -> IN_REVIEW before attempting first publish
      const isoInProgressRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(isoInProgressRes.status).toBe(200);

      const isoInReviewBeforeItemsRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: AuditStatus.IN_REVIEW },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(isoInReviewBeforeItemsRes.status).toBe(200);

      // Publish blocked in IN_REVIEW because mapped ISO 27001 controls are NOT_ASSESSED and opinion is missing
      const blockedRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(blockedRes.status).toBe(422);

      // Mark all compliance checklist items PASS (except OPS-01 FAIL) while IN_REVIEW
      const listItemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditId}/items`, { jar: owner.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      const items = (
        (await listItemsRes.json()) as {
          items: Array<{ id: string; itemKey: string }>;
        }
      ).items;
      expect(items.length).toBeGreaterThan(10);

      for (const item of items) {
        const patchItemRes = await patchAuditItemRoute(
          buildRequest(`/api/v1/audits/${auditId}/items/${item.id}`, {
            method: 'PATCH',
            jar: owner.jar,
            body: {
              result: item.itemKey === 'OPS-01' ? ItemResult.FAIL : ItemResult.PASS,
              notes:
                item.itemKey === 'OPS-01'
                  ? 'Staging hosts missed monthly patch SLA.'
                  : 'Conformity verified against ISMS records.',
            },
          }),
          { params: Promise.resolve({ id: auditId, itemId: item.id }) },
        );
        expect(patchItemRes.status).toBe(200);
      }

      // Create classified nonconformity finding + record formal opinion
      const findingRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${auditId}/findings`, {
          method: 'POST',
          jar: owner.jar,
          body: {
            title: 'Staging hosts missed monthly vulnerability patching SLA',
            description: 'Three staging hosts exceeded 30-day patch SLA.',
            areaKey: 'OPS',
            likelihood: 2,
            impact: 3,
            classification: FindingClassification.MINOR_NONCONFORMITY,
            remediation: 'Add staging hosts to automated weekly patch maintenance window.',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(findingRes.status).toBe(201);

      await getRepositories().audits.update(owner.orgId, auditId, {
        opinion: {
          value: AuditOpinion.CONFORMS_WITH_EXCEPTIONS,
          statement:
            'ISMS conforms to ISO/IEC 27001:2022 subject to corrective action on one minor nonconformity.',
          decidedById: owner.userId,
          decidedAt: '2026-04-15T15:30:00.000Z',
        },
      });

      const publishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: owner.jar,
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishRes.status).toBe(200);
      const published = (await publishRes.json()) as {
        snapshot: { id: string };
        markdown: string;
      };

      await waitForAllInFlightReportPdfJobsForTesting();

      // External compliance report MUST contain the opinion and control conformity table (PLAN 6.2 Verify / Task 10.5b human labels)
      expect(published.markdown).toContain('## Audit Opinion & Conformity Summary');
      expect(published.markdown).toContain('- **Overall Opinion:** **Conforms with Exceptions**');
      expect(published.markdown).not.toContain('CONFORMS_WITH_EXCEPTIONS');
      expect(published.markdown).toContain('## Control Conformity Table');
      expect(published.markdown).toContain('ISO/IEC 27001:2022 (`ISO27001-2022`)');
      expect(published.markdown).toContain('| `A.5.1` | Information security policies | Met |');
      expect(published.markdown).toContain(
        '| `A.8.8` | Technical vulnerability management | Not Met |',
      );

      const htmlRes = await getReportHtmlRoute(
        buildRequest(`/api/v1/reports/${published.snapshot.id}/html`, { jar: owner.jar }),
        { params: Promise.resolve({ id: published.snapshot.id }) },
      );
      expect(htmlRes.status).toBe(200);
      const htmlText = await htmlRes.text();
      expect(htmlText).toContain('data-section="opinion"');
      expect(htmlText).toContain('Conforms with Exceptions');
      expect(htmlText).not.toContain('CONFORMS_WITH_EXCEPTIONS');
      expect(htmlText).toContain('data-section="control_conformity"');
      expect(htmlText).toContain('<code>A.5.1</code>');
      expect(htmlText).toContain('<code>A.8.8</code>');
    }, 30_000);
  },
);
