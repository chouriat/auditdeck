import { createHash, randomUUID } from 'node:crypto';
import http from 'node:http';
import { type AddressInfo } from 'node:net';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActionStatus,
  ActivityAction,
  AuditObjective,
  AuditParty,
  AuditStatus,
  ItemResult,
  SHARE_LINK_TOKEN_BYTES,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, expireShareLinkForTesting, getRepositories } from '@auditdeck/db';

import { startS3TestServer, type RunningS3TestServer } from '../e2e/helpers/s3-test-server';
import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { PATCH as patchActionRoute } from '../src/app/api/v1/actions/[id]/route';
import {
  GET as listAuditActionsRoute,
  POST as createAuditActionRoute,
} from '../src/app/api/v1/audits/[id]/actions/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { POST as createAuditFindingRoute } from '../src/app/api/v1/audits/[id]/findings/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { GET as previewAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/preview/route';
import { POST as publishAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import { GET as getAuditDetailRoute } from '../src/app/api/v1/audits/[id]/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import {
  GET as getAuditViewersRoute,
  PUT as putAuditViewersRoute,
} from '../src/app/api/v1/audits/[id]/viewers/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as downloadEvidenceRoute } from '../src/app/api/v1/evidence/[id]/download/route';
import { POST as confirmEvidenceRoute } from '../src/app/api/v1/evidence/confirm/route';
import { POST as presignEvidenceRoute } from '../src/app/api/v1/evidence/presign/route';
import { POST as verifyFindingRoute } from '../src/app/api/v1/findings/[id]/verify/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as acceptInviteRoute } from '../src/app/api/v1/org/invitations/accept/route';
import { PATCH as patchMemberRoleRoute } from '../src/app/api/v1/org/members/[id]/route';
import {
  GET as listMembersRoute,
  POST as inviteMemberRoute,
} from '../src/app/api/v1/org/members/route';
import { GET as getPortalAuditDetailRoute } from '../src/app/api/v1/portal/audits/[id]/route';
import { GET as getPortalOverviewRoute } from '../src/app/api/v1/portal/route';
import { GET as getReportHtmlRoute } from '../src/app/api/v1/reports/[id]/html/route';
import { GET as getReportRoute } from '../src/app/api/v1/reports/[id]/route';
import {
  GET as listReportShareLinksRoute,
  POST as createReportShareLinkRoute,
} from '../src/app/api/v1/reports/[id]/share-links/route';
import { GET as getPublicShareRoute } from '../src/app/api/v1/share/[token]/route';
import { DELETE as revokeShareLinkRoute } from '../src/app/api/v1/share-links/[id]/route';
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
  setReportRenderBaseUrlForTesting,
  waitForAllInFlightReportPdfJobsForTesting,
} from '../src/server/services/reports';
import {
  hashShareLinkToken,
  resolvePublicShareLinkReportOrNull,
} from '../src/server/services/share-links';
import { setEvidenceStorageConfigForTesting } from '../src/server/storage/s3';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const TEST_S3_BUCKET = 'evidence';
const TEST_S3_ACCESS_KEY = 'viewer_s3_access_key';
const TEST_S3_SECRET_KEY = 'viewer_s3_secret_key_value';
const canRun = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

const VALID_PNG_BYTES = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
  'hex',
);

function sha256Hex(input: Buffer | string): string {
  return createHash('sha256').update(input).digest('hex');
}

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
    'X-Forwarded-For': options?.ip ?? '198.51.100.246',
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
  'Task 6.4 Viewer portal & expiring share links integration tests (FR-62, SPEC §2/§7.3/§11 #6, NFR-1, NFR-2 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let s3Server: RunningS3TestServer | null = null;
    let renderHttpServer: http.Server | null = null;
    let nextIpOctet = 40;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 235 ? 40 : nextIpOctet + 1;
      return `198.51.100.${octet}`;
    }

    beforeAll(async () => {
      s3Server = await startS3TestServer({
        port: 0,
        host: '127.0.0.1',
        bucket: TEST_S3_BUCKET,
        region: 'us-east-1',
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        reuseExternalIfListening: false,
      });

      renderHttpServer = http.createServer((req, res) => {
        void (async () => {
          try {
            const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
            const match = /^\/api\/v1\/reports\/([^/]+)\/html$/.exec(parsedUrl.pathname);
            if (!match?.[1]) {
              res.writeHead(404);
              res.end('Not Found');
              return;
            }
            const reportId = decodeURIComponent(match[1]);
            const headers = new Headers();
            const renderTokenHeader = req.headers[REPORT_RENDER_TOKEN_HEADER];
            if (typeof renderTokenHeader === 'string') {
              headers.set(REPORT_RENDER_TOKEN_HEADER, renderTokenHeader);
            }
            const routeRes = await getReportHtmlRoute(
              new Request(`http://127.0.0.1${parsedUrl.pathname}`, {
                method: 'GET',
                headers,
              }),
              { params: Promise.resolve({ id: reportId }) },
            );
            const htmlBody = await routeRes.text();
            res.writeHead(routeRes.status, {
              'Content-Type': routeRes.headers.get('Content-Type') ?? 'text/html; charset=utf-8',
            });
            res.end(htmlBody);
          } catch (err) {
            res.writeHead(500);
            res.end(err instanceof Error ? err.message : 'Render error');
          }
        })();
      });

      await new Promise<void>((resolve) => {
        renderHttpServer!.listen(0, '127.0.0.1', () => resolve());
      });
      const renderPort = (renderHttpServer.address() as AddressInfo).port;
      setReportRenderBaseUrlForTesting(`http://127.0.0.1:${renderPort}`);

      process.env.APP_NAME ??= 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_ENDPOINT = s3Server.endpoint;
      process.env.S3_REGION = 'us-east-1';
      process.env.S3_BUCKET = TEST_S3_BUCKET;
      process.env.S3_ACCESS_KEY_ID = TEST_S3_ACCESS_KEY;
      process.env.S3_SECRET_ACCESS_KEY = TEST_S3_SECRET_KEY;
      process.env.S3_FORCE_PATH_STYLE = 'true';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';

      setEvidenceStorageConfigForTesting({
        endpoint: s3Server.endpoint,
        region: 'us-east-1',
        bucket: TEST_S3_BUCKET,
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        forcePathStyle: true,
      });

      resetAuthForTesting();
      setEmailSenderForTesting(memoryEmailSender);
    });

    beforeEach(() => {
      sentEmails.length = 0;
      resetAuthRateLimitersForTesting();
    });

    afterAll(async () => {
      await waitForAllInFlightReportPdfJobsForTesting();
      setReportRenderBaseUrlForTesting(null);
      setEvidenceStorageConfigForTesting(null);
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();
      if (renderHttpServer) {
        await new Promise<void>((resolve) => renderHttpServer!.close(() => resolve()));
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

    async function createOwner(tag: string, withMfa: boolean) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-t64-${tag}-${suffix}@example.test`;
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
            organizationName: `Org T64 ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      if (withMfa) {
        await enableMfaOnJar(jar, password);
      }

      const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
      if (!withMfa) {
        expect(meRes.status).toBe(403);
        return { jar, email, password, userId: '', orgId: '', selfAuditeeId: '' };
      }
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; name: string };
        organization: { id: string; name: string };
      };
      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return {
        jar,
        email,
        password,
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
      const email = `${role.toLowerCase()}-t64-${tag}-${suffix}@example.test`;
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
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      memberJar.ingest(signUpRes);

      const acceptRes = await acceptInviteRoute(
        buildRequest('/api/v1/org/invitations/accept', {
          method: 'POST',
          jar: memberJar,
          body: { token },
        }),
      );
      expect(acceptRes.status).toBe(200);
      const acceptJson = (await acceptRes.json()) as {
        member: { id: string; userId: string };
      };

      if (role === 'LEAD_AUDITOR') {
        await enableMfaOnJar(memberJar, password);
      }

      return {
        jar: memberJar,
        userId: acceptJson.member.userId,
        membershipId: acceptJson.member.id,
        email,
      };
    }

    async function getSystemTemplateVersionId(jar: TestCookieJar, key: string): Promise<string> {
      const listRes = await listTemplatesRoute(buildRequest('/api/v1/templates', { jar }));
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as {
        templates: Array<{ id: string; key: string; isSystem: boolean }>;
      };
      const tpl = listJson.templates.find((t) => t.isSystem && t.key === key)!;
      const detailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${tpl.id}`, { jar }),
        {
          params: Promise.resolve({ id: tpl.id }),
        },
      );
      expect(detailRes.status).toBe(200);
      const detailJson = (await detailRes.json()) as {
        template: { versions: Array<{ id: string; version: number }> };
      };
      return detailJson.template.versions[0]!.id;
    }

    async function uploadPngEvidence(
      jar: TestCookieJar,
      auditId: string,
      fileName: string,
      internalOnly: boolean,
    ): Promise<string> {
      const digest = sha256Hex(VALID_PNG_BYTES);
      const presignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar,
          body: {
            auditId,
            fileName,
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: digest,
            internalOnly,
          },
        }),
      );
      expect(presignRes.status).toBe(200);
      const presignJson = (await presignRes.json()) as {
        uploadUrl: string;
        uploadHeaders: Record<string, string>;
        uploadToken: string;
      };

      const putRes = await fetch(presignJson.uploadUrl, {
        method: 'PUT',
        headers: presignJson.uploadHeaders,
        body: VALID_PNG_BYTES,
      });
      expect(putRes.status).toBe(200);

      const confirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar,
          body: {
            uploadToken: presignJson.uploadToken,
          },
        }),
      );
      expect(confirmRes.status).toBe(201);
      return ((await confirmRes.json()) as { evidence: { id: string } }).evidence.id;
    }

    it('enforces 32-byte SHA-256 hashed share links (<= 30 days, revoked/expired -> 404), blocks Viewer from draft/unshared audits (404) & internal evidence (404), and lets Viewer update only assigned action status (PLAN 6.4 Verify)', async () => {
      const ownerA = await createOwner('org-a', true);
      const ownerNoMfa = await createOwner('no-mfa', false);
      const auditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'aud-a');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'viewer-a');
      const viewerAUnshared = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'viewer-unshared');

      const ownerB = await createOwner('org-b', true);
      const auditorB = await inviteAndJoinMember(ownerB.jar, 'AUDITOR', 'aud-b');
      const viewerB = await inviteAndJoinMember(ownerB.jar, 'VIEWER', 'viewer-b');

      // Create target + 2 audits in Org A: `draftAuditId` (stays DRAFT/IN_PROGRESS/IN_REVIEW) and `pubAuditId` (published)
      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            name: 'Helios Customer Portal',
            type: TargetType.WEBSITE,
            environment: 'production',
            identifiers: { urls: ['https://portal.helios.example'] },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;
      const webVersionId = await getSystemTemplateVersionId(ownerA.jar, 'web-app-security-audit');

      async function createTestAudit(title: string): Promise<string> {
        const res = await createAuditRoute(
          buildRequest('/api/v1/audits', {
            method: 'POST',
            jar: ownerA.jar,
            body: {
              auditeeId: ownerA.selfAuditeeId,
              targetIds: [targetId],
              title,
              party: AuditParty.INTERNAL,
              objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
              partyDetails: {
                purpose: 'ROUTINE_CONTROL_CHECK',
                independenceNote: 'Independent security engineering team.',
              },
              objectiveDetails: {},
              templateVersionIds: [webVersionId],
              scope: {
                inScope: ['https://portal.helios.example/*'],
                outOfScope: [],
              },
              authorization: {
                name: 'Lucas Martin',
                role: 'CTO',
                date: '2026-06-01',
              },
            },
          }),
        );
        expect(res.status).toBe(201);
        return ((await res.json()) as { audit: { id: string } }).audit.id;
      }

      const draftAuditId = await createTestAudit('Helios Draft Security Audit');
      const pubAuditId = await createTestAudit('Helios Published Security Audit');

      // ---- 1. PLAN 6.4 Verify: Viewer CANNOT see draft audit (404 across DRAFT, IN_PROGRESS, IN_REVIEW) ----
      for (const draftState of [
        AuditStatus.DRAFT,
        AuditStatus.IN_PROGRESS,
        AuditStatus.IN_REVIEW,
      ] as const) {
        if (draftState !== AuditStatus.DRAFT) {
          const tr = await transitionAuditRoute(
            buildRequest(`/api/v1/audits/${draftAuditId}/transition`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { status: draftState },
            }),
            { params: Promise.resolve({ id: draftAuditId }) },
          );
          expect(tr.status).toBe(200);
        }

        const viewerGetAudit = await getAuditDetailRoute(
          buildRequest(`/api/v1/audits/${draftAuditId}`, { jar: viewerA.jar }),
          { params: Promise.resolve({ id: draftAuditId }) },
        );
        expect(viewerGetAudit.status).toBe(404);

        const viewerPreview = await previewAuditReportRoute(
          buildRequest(`/api/v1/audits/${draftAuditId}/report/preview`, { jar: viewerA.jar }),
          { params: Promise.resolve({ id: draftAuditId }) },
        );
        expect(viewerPreview.status).toBe(404);

        const viewerPortalDetail = await getPortalAuditDetailRoute(
          buildRequest(`/api/v1/portal/audits/${draftAuditId}`, { jar: viewerA.jar }),
          { params: Promise.resolve({ id: draftAuditId }) },
        );
        expect(viewerPortalDetail.status).toBe(404);
      }

      // Cannot grant Viewer access before publishing (409 CONFLICT)
      const shareDraftViewersRes = await putAuditViewersRoute(
        buildRequest(`/api/v1/audits/${draftAuditId}/viewers`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { viewerUserIds: [viewerA.userId] },
        }),
        { params: Promise.resolve({ id: draftAuditId }) },
      );
      expect(shareDraftViewersRes.status).toBe(409);

      // ---- 2. Prepare `pubAuditId` with public + internal-only evidence, verified High finding, 2 actions, and publish ----
      const publicEvidenceId = await uploadPngEvidence(
        ownerA.jar,
        pubAuditId,
        'public-header-proof.png',
        false,
      );
      const internalEvidenceId = await uploadPngEvidence(
        ownerA.jar,
        pubAuditId,
        'internal-redteam-notes.png',
        true,
      );

      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/items`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      const firstItem = ((await itemsRes.json()) as { items: Array<{ id: string }> }).items[0]!;
      await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/items/${firstItem.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { result: ItemResult.FAIL, notes: 'Missing strict tenant check.' },
        }),
        { params: Promise.resolve({ id: pubAuditId, itemId: firstItem.id }) },
      );

      const findingRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Broken tenant isolation on billing export',
            description: 'Billing export lacked tenant filter.',
            areaKey: 'AC',
            likelihood: 4,
            impact: 4,
            linkedItemIds: [firstItem.id],
            remediation: 'Scope billing export query by orgId.',
          },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(findingRes.status).toBe(201);
      const findingId = ((await findingRes.json()) as { finding: { id: string } }).finding.id;

      await verifyFindingRoute(
        buildRequest(`/api/v1/findings/${findingId}/verify`, {
          method: 'POST',
          jar: ownerA.jar,
          body: { note: 'Confirmed reproducible on production staging mirror.' },
        }),
        { params: Promise.resolve({ id: findingId }) },
      );

      // Internal-only finding F-002 (never shown in published reports or Viewer endpoints)
      const internalFindingTitle = 'Internal red-team jump-box SSH key exposure';
      const internalFindingRes = await createAuditFindingRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/findings`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: internalFindingTitle,
            description: 'Internal-only lateral movement note reserved for audit team.',
            areaKey: 'AC',
            likelihood: 3,
            impact: 3,
            internalOnly: true,
            remediation: 'Rotate internal bastion SSH keys.',
          },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(internalFindingRes.status).toBe(201);
      const internalFindingJson = (await internalFindingRes.json()) as {
        finding: { id: string; code: string };
      };
      const internalFindingId = internalFindingJson.finding.id;
      expect(internalFindingJson.finding.code).toBe('F-002');

      // Action 1 assigned to viewerA (linked to BOTH public F-001 and internal F-002 to verify PATCH response stripping too)
      const viewerActionRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Deploy tenant filter on billing export endpoint',
            linkedFindingIds: [findingId, internalFindingId],
            ownerUserId: viewerA.userId,
          },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(viewerActionRes.status).toBe(201);
      const viewerActionId = ((await viewerActionRes.json()) as { action: { id: string } }).action
        .id;

      // Action 2 assigned to ownerA (linked to public F-001)
      const ownerActionRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Add regression integration test for billing export',
            linkedFindingIds: [findingId],
            ownerUserId: ownerA.userId,
          },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(ownerActionRes.status).toBe(201);
      const ownerActionId = ((await ownerActionRes.json()) as { action: { id: string } }).action.id;

      // Action 3 linked ONLY to internalOnly finding F-002 (even when assigned to viewerA, must stay hidden & 404 on PATCH)
      const hiddenActionTitle = 'Rotate internal jump-box SSH key';
      const internalOnlyActionRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: hiddenActionTitle,
            linkedFindingIds: [internalFindingId],
            ownerUserId: viewerA.userId,
          },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(internalOnlyActionRes.status).toBe(201);
      const internalOnlyActionId = (
        (await internalOnlyActionRes.json()) as { action: { id: string } }
      ).action.id;

      // Action 4 linked to BOTH public F-001 and internal F-002 with external owner email (email must be omitted for Viewer)
      const externalOwnerEmail = 'secops-private@partner.example.test';
      const mixedActionRes = await createAuditActionRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            title: 'Coordinate partner billing gateway tenant header check',
            linkedFindingIds: [findingId, internalFindingId],
            ownerExternal: {
              name: 'Partner Security Ops',
              email: externalOwnerEmail,
            },
          },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(mixedActionRes.status).toBe(201);
      const mixedActionId = ((await mixedActionRes.json()) as { action: { id: string } }).action.id;

      // Transition DRAFT -> IN_PROGRESS -> IN_REVIEW -> Publish ReportSnapshot v1
      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          body: { status: AuditStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          body: { status: AuditStatus.IN_REVIEW },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );

      const publishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(publishRes.status).toBe(200);
      const reportId = ((await publishRes.json()) as { snapshot: { id: string } }).snapshot.id;
      await waitForAllInFlightReportPdfJobsForTesting();

      // ---- 3. Before sharing, even a PUBLISHED report returns 404 to `viewerA` ----
      expect(
        (
          await getReportRoute(buildRequest(`/api/v1/reports/${reportId}`, { jar: viewerA.jar }), {
            params: Promise.resolve({ id: reportId }),
          })
        ).status,
      ).toBe(404);
      expect(
        (
          await getReportRoute(
            buildRequest(`/api/v1/reports/${reportId}.md`, { jar: viewerA.jar }),
            { params: Promise.resolve({ id: `${reportId}.md` }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await getPortalAuditDetailRoute(
            buildRequest(`/api/v1/portal/audits/${pubAuditId}`, { jar: viewerA.jar }),
            { params: Promise.resolve({ id: pubAuditId }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await downloadEvidenceRoute(
            buildRequest(`/api/v1/evidence/${publicEvidenceId}/download`, { jar: viewerA.jar }),
            { params: { id: publicEvidenceId } },
          )
        ).status,
      ).toBe(404);

      const emptyPortalRes = await getPortalOverviewRoute(
        buildRequest('/api/v1/portal', { jar: viewerA.jar }),
      );
      expect(emptyPortalRes.status).toBe(200);
      expect(((await emptyPortalRes.json()) as { sharedAudits: unknown[] }).sharedAudits).toEqual(
        [],
      );

      // ---- 4. Auth (401), MFA (403), RBAC (403), Validation (422), and Cross-Org (404) on new endpoints ----
      expect(
        (
          await getAuditViewersRoute(buildRequest(`/api/v1/audits/${pubAuditId}/viewers`), {
            params: Promise.resolve({ id: pubAuditId }),
          })
        ).status,
      ).toBe(401);
      expect(
        (
          await createReportShareLinkRoute(
            buildRequest(`/api/v1/reports/${reportId}/share-links`, {
              method: 'POST',
              body: { expiresInDays: 7 },
            }),
            { params: Promise.resolve({ id: reportId }) },
          )
        ).status,
      ).toBe(401);
      expect((await getPortalOverviewRoute(buildRequest('/api/v1/portal'))).status).toBe(401);

      expect(
        (
          await createReportShareLinkRoute(
            buildRequest(`/api/v1/reports/${reportId}/share-links`, {
              method: 'POST',
              jar: ownerNoMfa.jar,
              body: { expiresInDays: 7 },
            }),
            { params: Promise.resolve({ id: reportId }) },
          )
        ).status,
      ).toBe(403);

      // AUDITOR and VIEWER cannot manage share links or viewer grants (403)
      for (const deniedJar of [auditorA.jar, viewerA.jar]) {
        expect(
          (
            await getAuditViewersRoute(
              buildRequest(`/api/v1/audits/${pubAuditId}/viewers`, { jar: deniedJar }),
              { params: Promise.resolve({ id: pubAuditId }) },
            )
          ).status,
        ).toBe(403);
        expect(
          (
            await putAuditViewersRoute(
              buildRequest(`/api/v1/audits/${pubAuditId}/viewers`, {
                method: 'PUT',
                jar: deniedJar,
                body: { viewerUserIds: [viewerA.userId] },
              }),
              { params: Promise.resolve({ id: pubAuditId }) },
            )
          ).status,
        ).toBe(403);
        expect(
          (
            await listReportShareLinksRoute(
              buildRequest(`/api/v1/reports/${reportId}/share-links`, { jar: deniedJar }),
              { params: Promise.resolve({ id: reportId }) },
            )
          ).status,
        ).toBe(403);
        expect(
          (
            await createReportShareLinkRoute(
              buildRequest(`/api/v1/reports/${reportId}/share-links`, {
                method: 'POST',
                jar: deniedJar,
                body: { expiresInDays: 7 },
              }),
              { params: Promise.resolve({ id: reportId }) },
            )
          ).status,
        ).toBe(403);
      }

      // 422 when granting Viewer access to a non-VIEWER member; 404 for cross-org userId
      expect(
        (
          await putAuditViewersRoute(
            buildRequest(`/api/v1/audits/${pubAuditId}/viewers`, {
              method: 'PUT',
              jar: ownerA.jar,
              body: { viewerUserIds: [auditorA.userId] },
            }),
            { params: Promise.resolve({ id: pubAuditId }) },
          )
        ).status,
      ).toBe(422);
      expect(
        (
          await putAuditViewersRoute(
            buildRequest(`/api/v1/audits/${pubAuditId}/viewers`, {
              method: 'PUT',
              jar: ownerA.jar,
              body: { viewerUserIds: [viewerB.userId] },
            }),
            { params: Promise.resolve({ id: pubAuditId }) },
          )
        ).status,
      ).toBe(404);

      // 422 when share-link expiry exceeds 30 days (both `expiresInDays: 31` and `expiresAt > now + 30d`)
      expect(
        (
          await createReportShareLinkRoute(
            buildRequest(`/api/v1/reports/${reportId}/share-links`, {
              method: 'POST',
              jar: ownerA.jar,
              body: { expiresInDays: 31 },
            }),
            { params: Promise.resolve({ id: reportId }) },
          )
        ).status,
      ).toBe(422);
      expect(
        (
          await createReportShareLinkRoute(
            buildRequest(`/api/v1/reports/${reportId}/share-links`, {
              method: 'POST',
              jar: ownerA.jar,
              body: {
                expiresAt: new Date(Date.now() + 31 * 86_400_000).toISOString(),
              },
            }),
            { params: Promise.resolve({ id: reportId }) },
          )
        ).status,
      ).toBe(422);

      // ---- 5. Expiring Share Links: 32-byte random token, SHA-256 hash stored, public download, revoke -> 404, expired -> 404 ----
      const createLinkRes = await createReportShareLinkRoute(
        buildRequest(`/api/v1/reports/${reportId}/share-links`, {
          method: 'POST',
          jar: ownerA.jar,
          body: { expiresInDays: 14 },
        }),
        { params: Promise.resolve({ id: reportId }) },
      );
      expect(createLinkRes.status).toBe(201);
      const createdLinkBody = (await createLinkRes.json()) as {
        shareLink: { id: string; status: string; reportId: string };
        token: string;
        shareUrl: string;
      };
      expect(createdLinkBody.shareLink.status).toBe('ACTIVE');
      expect(createdLinkBody.shareLink.reportId).toBe(reportId);
      expect(Buffer.from(createdLinkBody.token, 'hex').byteLength).toBe(SHARE_LINK_TOKEN_BYTES);
      expect(createdLinkBody.shareUrl).toBe(`${BASE_ORIGIN}/share/${createdLinkBody.token}`);

      // Verify DB stores ONLY the 64-char SHA-256 hash of `token`, and list endpoint omits both `token` and `tokenHash`
      const dbLinks = await getRepositories().reports.listShareLinks(ownerA.orgId, reportId);
      expect(dbLinks).toHaveLength(1);
      expect(dbLinks[0]!.tokenHash).toBe(sha256Hex(createdLinkBody.token));
      expect(dbLinks[0]!.tokenHash).not.toBe(createdLinkBody.token);

      const listLinksRes = await listReportShareLinksRoute(
        buildRequest(`/api/v1/reports/${reportId}/share-links`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: reportId }) },
      );
      expect(listLinksRes.status).toBe(200);
      const listLinksRawText = await listLinksRes.text();
      expect(listLinksRawText).not.toContain(createdLinkBody.token);
      expect(listLinksRawText).not.toContain(dbLinks[0]!.tokenHash);

      // Cross-org isolation (404 across OWNER, AUDITOR, VIEWER in Org B)
      for (const crossJar of [ownerB.jar, auditorB.jar, viewerB.jar]) {
        expect(
          (
            await getAuditViewersRoute(
              buildRequest(`/api/v1/audits/${pubAuditId}/viewers`, { jar: crossJar }),
              { params: Promise.resolve({ id: pubAuditId }) },
            )
          ).status,
        ).toBe(404);
        expect(
          (
            await listReportShareLinksRoute(
              buildRequest(`/api/v1/reports/${reportId}/share-links`, { jar: crossJar }),
              { params: Promise.resolve({ id: reportId }) },
            )
          ).status,
        ).toBe(404);
        expect(
          (
            await revokeShareLinkRoute(
              buildRequest(`/api/v1/share-links/${createdLinkBody.shareLink.id}`, {
                method: 'DELETE',
                jar: crossJar,
              }),
              { params: Promise.resolve({ id: createdLinkBody.shareLink.id }) },
            )
          ).status,
        ).toBe(404);
        expect(
          (
            await getPortalAuditDetailRoute(
              buildRequest(`/api/v1/portal/audits/${pubAuditId}`, { jar: crossJar }),
              { params: Promise.resolve({ id: pubAuditId }) },
            )
          ).status,
        ).toBe(404);
      }

      // Anonymous access to active share link succeeds on JSON, .md, and .pdf with Referrer-Policy: no-referrer & Cache-Control: no-store
      const publicJsonRes = await getPublicShareRoute(
        buildRequest(`/api/v1/share/${createdLinkBody.token}`),
        { params: Promise.resolve({ token: createdLinkBody.token }) },
      );
      expect(publicJsonRes.status).toBe(200);
      expect(publicJsonRes.headers.get('Referrer-Policy')).toBe('no-referrer');
      expect(publicJsonRes.headers.get('Cache-Control')).toContain('no-store');
      const publicJson = (await publicJsonRes.json()) as {
        reportId: string;
        markdown: string;
      };
      expect(publicJson.reportId).toBe(reportId);
      expect(publicJson.markdown).toContain('Broken tenant isolation on billing export');

      const publicMdRes = await getPublicShareRoute(
        buildRequest(`/api/v1/share/${createdLinkBody.token}.md`),
        { params: Promise.resolve({ token: `${createdLinkBody.token}.md` }) },
      );
      expect(publicMdRes.status).toBe(200);
      expect(publicMdRes.headers.get('Content-Type')).toContain('text/markdown');
      expect(await publicMdRes.text()).toContain('Helios Customer Portal');

      const publicPdfRes = await getPublicShareRoute(
        buildRequest(`/api/v1/share/${createdLinkBody.token}.pdf`),
        { params: Promise.resolve({ token: `${createdLinkBody.token}.pdf` }) },
      );
      expect(publicPdfRes.status).toBe(200);
      expect(publicPdfRes.headers.get('Content-Type')).toBe('application/pdf');
      const pdfBytes = Buffer.from(await publicPdfRes.arrayBuffer());
      expect(pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');

      // Revoke share link -> subsequent JSON, .md, .pdf, and page helper all return 404 (PLAN 6.4 Verify)
      const revokeRes = await revokeShareLinkRoute(
        buildRequest(`/api/v1/share-links/${createdLinkBody.shareLink.id}`, {
          method: 'DELETE',
          jar: ownerA.jar,
        }),
        { params: Promise.resolve({ id: createdLinkBody.shareLink.id }) },
      );
      expect(revokeRes.status).toBe(200);
      expect(((await revokeRes.json()) as { shareLink: { status: string } }).shareLink.status).toBe(
        'REVOKED',
      );

      for (const suffix of ['', '.md', '.pdf'] as const) {
        const afterRevokeRes = await getPublicShareRoute(
          buildRequest(`/api/v1/share/${createdLinkBody.token}${suffix}`),
          { params: Promise.resolve({ token: `${createdLinkBody.token}${suffix}` }) },
        );
        expect(afterRevokeRes.status).toBe(404);
      }
      expect(await resolvePublicShareLinkReportOrNull(createdLinkBody.token)).toBeNull();

      // Expired share link -> 404 (PLAN 6.4 Verify)
      const shortLivedRes = await createReportShareLinkRoute(
        buildRequest(`/api/v1/reports/${reportId}/share-links`, {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            expiresInDays: 1,
          },
        }),
        { params: Promise.resolve({ id: reportId }) },
      );
      expect(shortLivedRes.status).toBe(201);
      const shortLivedToken = ((await shortLivedRes.json()) as { token: string }).token;

      await expireShareLinkForTesting(ownerA.orgId, hashShareLinkToken(shortLivedToken));

      for (const suffix of ['', '.md', '.pdf'] as const) {
        const expiredRes = await getPublicShareRoute(
          buildRequest(`/api/v1/share/${shortLivedToken}${suffix}`),
          { params: Promise.resolve({ token: `${shortLivedToken}${suffix}` }) },
        );
        expect(expiredRes.status).toBe(404);
      }
      expect(await resolvePublicShareLinkReportOrNull(shortLivedToken)).toBeNull();

      // Per-IP rate limit on `/api/v1/share/*` returns 429 with Retry-After when PDF render budget is exhausted
      const burstIp = '198.51.100.250';
      let saw429 = false;
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const burstRes = await getPublicShareRoute(
          buildRequest(`/api/v1/share/${shortLivedToken}.pdf`, { ip: burstIp }),
          { params: Promise.resolve({ token: `${shortLivedToken}.pdf` }) },
        );
        if (burstRes.status === 429) {
          saw429 = true;
          expect(Number(burstRes.headers.get('Retry-After'))).toBeGreaterThanOrEqual(1);
          break;
        }
      }
      expect(saw429).toBe(true);

      // ---- 6. Authenticated `VIEWER` Member Share: sees published report + public evidence, 404 on internal evidence, hides internal-only findings/actions, updates assigned action status ONLY ----
      const grantViewerRes = await putAuditViewersRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/viewers`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { viewerUserIds: [viewerA.userId] },
        }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(grantViewerRes.status).toBe(200);
      expect(
        ((await grantViewerRes.json()) as { sharedViewerUserIds: string[] }).sharedViewerUserIds,
      ).toEqual([viewerA.userId]);

      // Unshared `viewerAUnshared` STILL gets 404 on the published report & portal detail
      expect(
        (
          await getReportRoute(
            buildRequest(`/api/v1/reports/${reportId}`, { jar: viewerAUnshared.jar }),
            { params: Promise.resolve({ id: reportId }) },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await getPortalAuditDetailRoute(
            buildRequest(`/api/v1/portal/audits/${pubAuditId}`, { jar: viewerAUnshared.jar }),
            { params: Promise.resolve({ id: pubAuditId }) },
          )
        ).status,
      ).toBe(404);

      // Shared `viewerA` sees the report in Portal overview & detail, plus `.md`, `.pdf`, and `/html`
      const portalOverviewRes = await getPortalOverviewRoute(
        buildRequest('/api/v1/portal', { jar: viewerA.jar }),
      );
      expect(portalOverviewRes.status).toBe(200);
      const portalOverviewText = await portalOverviewRes.text();
      expect(portalOverviewText).not.toContain(internalFindingTitle);
      expect(portalOverviewText).not.toContain(hiddenActionTitle);
      expect(portalOverviewText).not.toContain('F-002');
      expect(portalOverviewText).not.toContain(externalOwnerEmail);
      const portalOverview = JSON.parse(portalOverviewText) as {
        sharedAudits: Array<{
          auditId: string;
          actionCount: number;
          assignedToMeCount: number;
        }>;
        actions: Array<{
          id: string;
          linkedFindingCodes: string[];
          assignedToMe: boolean;
          canUpdateStatus: boolean;
        }>;
      };
      expect(portalOverview.sharedAudits.map((a) => a.auditId)).toEqual([pubAuditId]);
      expect(portalOverview.sharedAudits[0]!.actionCount).toBe(3);
      expect(portalOverview.sharedAudits[0]!.assignedToMeCount).toBe(1);
      expect(portalOverview.actions).toHaveLength(3);
      expect(portalOverview.actions.some((a) => a.id === internalOnlyActionId)).toBe(false);
      expect(
        portalOverview.actions.find((a) => a.id === mixedActionId)?.linkedFindingCodes,
      ).toEqual(['F-001']);

      const portalDetailRes = await getPortalAuditDetailRoute(
        buildRequest(`/api/v1/portal/audits/${pubAuditId}`, { jar: viewerA.jar }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(portalDetailRes.status).toBe(200);
      const portalDetailText = await portalDetailRes.text();
      expect(portalDetailText).not.toContain(internalFindingTitle);
      expect(portalDetailText).not.toContain(hiddenActionTitle);
      expect(portalDetailText).not.toContain('F-002');
      expect(portalDetailText).not.toContain(externalOwnerEmail);
      const portalDetail = JSON.parse(portalDetailText) as {
        actions: Array<{ id: string; linkedFindingCodes: string[] }>;
        publicEvidence: Array<{ id: string; fileName: string }>;
      };
      expect(portalDetail.actions).toHaveLength(3);
      expect(portalDetail.actions.some((a) => a.id === internalOnlyActionId)).toBe(false);
      expect(portalDetail.actions.find((a) => a.id === mixedActionId)?.linkedFindingCodes).toEqual([
        'F-001',
      ]);
      // SPEC §11 #6: Viewer sees ONLY external evidence (`publicEvidenceId`), NEVER `internalEvidenceId`
      expect(portalDetail.publicEvidence.map((ev) => ev.id)).toEqual([publicEvidenceId]);

      expect(
        (
          await downloadEvidenceRoute(
            buildRequest(`/api/v1/evidence/${publicEvidenceId}/download`, { jar: viewerA.jar }),
            { params: { id: publicEvidenceId } },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await downloadEvidenceRoute(
            buildRequest(`/api/v1/evidence/${internalEvidenceId}/download`, { jar: viewerA.jar }),
            { params: { id: internalEvidenceId } },
          )
        ).status,
      ).toBe(404);

      for (const suffix of ['', '.md', '.pdf'] as const) {
        const viewerReportRes = await getReportRoute(
          buildRequest(`/api/v1/reports/${reportId}${suffix}`, { jar: viewerA.jar }),
          { params: Promise.resolve({ id: `${reportId}${suffix}` }) },
        );
        expect(viewerReportRes.status).toBe(200);
      }
      expect(
        (
          await getReportHtmlRoute(
            buildRequest(`/api/v1/reports/${reportId}/html`, { jar: viewerA.jar }),
            { params: Promise.resolve({ id: reportId }) },
          )
        ).status,
      ).toBe(200);

      // Shared `viewerA` can list actions (200): internal-only action is absent, mixed action shows ONLY F-001,
      // `linkedFindingIds` and `ownerExternal.email` are omitted, and internal finding title never leaks
      const viewerActionsListRes = await listAuditActionsRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/actions`, { jar: viewerA.jar }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(viewerActionsListRes.status).toBe(200);
      const viewerActionsListText = await viewerActionsListRes.text();
      expect(viewerActionsListText).not.toContain(internalFindingTitle);
      expect(viewerActionsListText).not.toContain(hiddenActionTitle);
      expect(viewerActionsListText).not.toContain('F-002');
      expect(viewerActionsListText).not.toContain(externalOwnerEmail);
      expect(viewerActionsListText).not.toContain('linkedFindingIds');
      const viewerActionsListJson = JSON.parse(viewerActionsListText) as {
        actions: Array<{
          id: string;
          ownerExternal: { name: string; email?: string } | null;
          linkedFindingCodes: string[];
          linkedFindings: Array<{ code: string; title: string }>;
        }>;
      };
      expect(viewerActionsListJson.actions).toHaveLength(3);
      expect(viewerActionsListJson.actions.some((a) => a.id === internalOnlyActionId)).toBe(false);
      const mixedInActionsList = viewerActionsListJson.actions.find((a) => a.id === mixedActionId)!;
      expect(mixedInActionsList.linkedFindingCodes).toEqual(['F-001']);
      expect(mixedInActionsList.linkedFindings.map((f) => f.code)).toEqual(['F-001']);
      expect(mixedInActionsList.ownerExternal).toEqual({ name: 'Partner Security Ops' });

      // PATCH status on the hidden internal-only action returns 404 (even though ownerUserId === viewerA.userId!)
      const hiddenActionPatchRes = await patchActionRoute(
        buildRequest(`/api/v1/actions/${internalOnlyActionId}`, {
          method: 'PATCH',
          jar: viewerA.jar,
          body: { status: ActionStatus.DONE },
        }),
        { params: Promise.resolve({ id: internalOnlyActionId }) },
      );
      expect(hiddenActionPatchRes.status).toBe(404);

      // PATCH status on visible assigned `viewerActionId` succeeds (200) and response also strips internal finding F-002 & linkedFindingIds
      const viewerStatusPatchRes = await patchActionRoute(
        buildRequest(`/api/v1/actions/${viewerActionId}`, {
          method: 'PATCH',
          jar: viewerA.jar,
          body: { status: ActionStatus.DONE },
        }),
        { params: Promise.resolve({ id: viewerActionId }) },
      );
      expect(viewerStatusPatchRes.status).toBe(200);
      const viewerStatusPatchText = await viewerStatusPatchRes.text();
      expect(viewerStatusPatchText).not.toContain(internalFindingTitle);
      expect(viewerStatusPatchText).not.toContain('F-002');
      expect(viewerStatusPatchText).not.toContain('linkedFindingIds');
      const viewerStatusPatchJson = JSON.parse(viewerStatusPatchText) as {
        action: { status: string; linkedFindingCodes: string[] };
      };
      expect(viewerStatusPatchJson.action.status).toBe(ActionStatus.DONE);
      expect(viewerStatusPatchJson.action.linkedFindingCodes).toEqual(['F-001']);

      const viewerUnassignedPatchRes = await patchActionRoute(
        buildRequest(`/api/v1/actions/${ownerActionId}`, {
          method: 'PATCH',
          jar: viewerA.jar,
          body: { status: ActionStatus.IN_PROGRESS },
        }),
        { params: Promise.resolve({ id: ownerActionId }) },
      );
      expect(viewerUnassignedPatchRes.status).toBe(403);

      const viewerTitlePatchRes = await patchActionRoute(
        buildRequest(`/api/v1/actions/${viewerActionId}`, {
          method: 'PATCH',
          jar: viewerA.jar,
          body: { title: 'Viewer attempted title edit', status: ActionStatus.DONE },
        }),
        { params: Promise.resolve({ id: viewerActionId }) },
      );
      expect(viewerTitlePatchRes.status).toBe(403);

      // Changing `viewerA` role to AUDITOR automatically strips stale Viewer share from `Audit.sharedWithViewerIds`
      const membersListRes = await listMembersRoute(
        buildRequest('/api/v1/org/members', { jar: ownerA.jar }),
      );
      expect(membersListRes.status).toBe(200);
      const roleChangeRes = await patchMemberRoleRoute(
        buildRequest(`/api/v1/org/members/${viewerA.membershipId}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { role: 'AUDITOR' },
        }),
        { params: Promise.resolve({ id: viewerA.membershipId }) },
      );
      expect(roleChangeRes.status).toBe(200);

      const viewersAfterRoleChangeRes = await getAuditViewersRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/viewers`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(
        (
          (await viewersAfterRoleChangeRes.json()) as {
            sharedViewerUserIds: string[];
          }
        ).sharedViewerUserIds,
      ).toEqual([]);

      // Activity feed records SHARE_LINK_CREATED, SHARE_LINK_REVOKED, and AUDIT_VIEWERS_UPDATED without leaking tokens or ipHash
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${pubAuditId}/activity`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: pubAuditId }) },
      );
      expect(activityRes.status).toBe(200);
      const activityText = await activityRes.text();
      expect(activityText).not.toContain('ipHash');
      expect(activityText).not.toContain(createdLinkBody.token);
      expect(activityText).not.toContain(shortLivedToken);
      const activityEntries = (JSON.parse(activityText) as { entries: Array<{ action: string }> })
        .entries;
      expect(activityEntries.some((e) => e.action === ActivityAction.SHARE_LINK_CREATED)).toBe(
        true,
      );
      expect(activityEntries.some((e) => e.action === ActivityAction.SHARE_LINK_REVOKED)).toBe(
        true,
      );
      expect(activityEntries.some((e) => e.action === ActivityAction.AUDIT_VIEWERS_UPDATED)).toBe(
        true,
      );
    }, 45_000);
  },
);
