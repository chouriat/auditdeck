import { createHash, randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  EvidenceRequestStatus,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { startS3TestServer, type RunningS3TestServer } from '../e2e/helpers/s3-test-server';
import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { GET as listAuditEvidenceRoute } from '../src/app/api/v1/audits/[id]/evidence/route';
import {
  GET as listEvidenceRequestsRoute,
  POST as createEvidenceRequestRoute,
} from '../src/app/api/v1/audits/[id]/evidence-requests/route';
import {
  GET as listAuditFindingsRoute,
  POST as createFindingRoute,
} from '../src/app/api/v1/audits/[id]/findings/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { DELETE as removeResponderRoute } from '../src/app/api/v1/audits/[id]/responders/[userId]/route';
import {
  GET as listRespondersRoute,
  POST as inviteResponderRoute,
} from '../src/app/api/v1/audits/[id]/responders/route';
import { GET as getAuditDetailRoute } from '../src/app/api/v1/audits/[id]/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as downloadEvidenceRoute } from '../src/app/api/v1/evidence/[id]/download/route';
import { POST as confirmEvidenceRoute } from '../src/app/api/v1/evidence/confirm/route';
import { POST as presignEvidenceRoute } from '../src/app/api/v1/evidence/presign/route';
import { PATCH as patchEvidenceRequestRoute } from '../src/app/api/v1/evidence-requests/[id]/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { DELETE as removeOrgMemberRoute } from '../src/app/api/v1/org/members/[id]/route';
import { GET as listOrgMembersRoute } from '../src/app/api/v1/org/members/route';
import { GET as getResponderAuditRoute } from '../src/app/api/v1/responder/audits/[id]/route';
import { GET as getResponderOverviewRoute } from '../src/app/api/v1/responder/route';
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
import { setEvidenceStorageConfigForTesting } from '../src/server/storage/s3';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const TEST_S3_BUCKET = 'evidence';
const TEST_S3_REGION = 'us-east-1';
const TEST_S3_ACCESS_KEY = 'int_t56_s3_access';
const TEST_S3_SECRET_KEY = 'int_t56_s3_secret_value';

const canRun = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

const VALID_PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
]);

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.212',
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
  'Task 5.6 Evidence requests & auditee responders (FR-94, FR-97, SPEC §9.13 & §11 #11 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let s3Server: RunningS3TestServer;
    let nextIpOctet = 45;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 45 : nextIpOctet + 1;
      return `203.0.113.${octet}`;
    }

    beforeAll(async () => {
      s3Server = await startS3TestServer({
        port: 0,
        region: TEST_S3_REGION,
        bucket: TEST_S3_BUCKET,
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        reuseExternalIfListening: false,
      });

      process.env.APP_NAME ??= 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_ENDPOINT = s3Server.endpoint;
      process.env.S3_REGION = TEST_S3_REGION;
      process.env.S3_BUCKET = TEST_S3_BUCKET;
      process.env.S3_ACCESS_KEY_ID = TEST_S3_ACCESS_KEY;
      process.env.S3_SECRET_ACCESS_KEY = TEST_S3_SECRET_KEY;
      process.env.S3_FORCE_PATH_STYLE = 'true';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';

      setEvidenceStorageConfigForTesting({
        endpoint: s3Server.endpoint,
        region: TEST_S3_REGION,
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
      setEvidenceStorageConfigForTesting(null);
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();
      await s3Server.close();
      await disconnectDatabase();
    });

    async function createOwnerWithMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-t56-${tag}-${suffix}@example.test`;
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

      const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; email: string };
        organization: { id: string; name: string };
      };
      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return { jar, email, password, me: { ...meJson, selfAuditeeId: selfAuditee.id } };
    }

    async function signUpResponderViaInvite(options: {
      readonly email: string;
      readonly name: string;
      readonly inviteToken: string;
    }) {
      const jar = new TestCookieJar();
      const password = `ResponderPass!${randomUUID().slice(0, 8)}#2026`;
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            name: options.name,
            email: options.email,
            password,
            inviteToken: options.inviteToken,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; email: string };
        membership: { role: string };
      };
      expect(meJson.membership.role).toBe('AUDITEE_RESPONDER');
      return { jar, userId: meJson.user.id, email: options.email, password };
    }

    async function uploadPngEvidence(options: {
      readonly jar: TestCookieJar;
      readonly auditId: string;
      readonly fileName: string;
      readonly internalOnly: boolean;
      readonly findingId?: string;
      readonly auditItemId?: string;
      readonly evidenceRequestId?: string;
    }): Promise<string> {
      const presignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: options.jar,
          ip: nextTestIp(),
          body: {
            auditId: options.auditId,
            fileName: options.fileName,
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
            internalOnly: options.internalOnly,
            ...(options.findingId !== undefined ? { findingId: options.findingId } : {}),
            ...(options.auditItemId !== undefined ? { auditItemId: options.auditItemId } : {}),
            ...(options.evidenceRequestId !== undefined
              ? { evidenceRequestId: options.evidenceRequestId }
              : {}),
          },
        }),
      );
      expect(presignRes.status).toBe(200);
      const presigned = (await presignRes.json()) as {
        uploadUrl: string;
        uploadMethod: 'PUT';
        uploadHeaders: Record<string, string>;
        uploadToken: string;
      };

      const putRes = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: VALID_PNG_BYTES,
      });
      expect(putRes.ok).toBe(true);

      const confirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: options.jar,
          ip: nextTestIp(),
          body: {
            uploadToken: presigned.uploadToken,
            internalOnly: options.internalOnly,
          },
        }),
      );
      expect(confirmRes.status).toBe(201);
      const confirmed = (await confirmRes.json()) as { evidence: { id: string } };
      return confirmed.evidence.id;
    }

    async function createComplianceAuditInProgress(
      ownerJar: TestCookieJar,
      selfAuditeeId: string,
      title: string,
    ): Promise<{ auditId: string; firstItemId: string }> {
      const tplListRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: ownerJar, ip: nextTestIp() }),
      );
      expect(tplListRes.status).toBe(200);
      const tplListJson = (await tplListRes.json()) as {
        templates: Array<{ id: string; key: string; isSystem: boolean }>;
      };
      const compTpl = tplListJson.templates.find(
        (t) => t.key === 'security-program-compliance' && t.isSystem,
      )!;
      const tplDetailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${compTpl.id}`, { jar: ownerJar, ip: nextTestIp() }),
        { params: Promise.resolve({ id: compTpl.id }) },
      );
      const tplDetailJson = (await tplDetailRes.json()) as {
        template: { versions: Array<{ id: string }> };
      };
      const templateVersionId = tplDetailJson.template.versions[0]!.id;

      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerJar,
          ip: nextTestIp(),
          body: {
            auditeeId: selfAuditeeId,
            name: `${title} Target`,
            type: TargetType.ORGANIZATION,
            environment: 'production',
            identifiers: {},
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetJson = (await targetRes.json()) as { target: { id: string } };

      const createRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerJar,
          ip: nextTestIp(),
          body: {
            title,
            auditeeId: selfAuditeeId,
            targetIds: [targetJson.target.id],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.COMPLIANCE],
            templateVersionIds: [templateVersionId],
            partyDetails: {
              purpose: 'READINESS_FOR_EXTERNAL_AUDIT',
              independenceNote: 'Independent internal compliance team.',
            },
            objectiveDetails: {
              COMPLIANCE: {
                frameworks: ['ISO27001-2022'],
              },
            },
            scope: {
              inScope: ['Corporate ISMS'],
              outOfScope: [],
            },
            authorization: {
              name: 'CTO',
              role: 'Chief Technology Officer',
              date: '2026-12-01',
            },
          },
        }),
      );
      expect(createRes.status).toBe(201);
      const auditId = ((await createRes.json()) as { audit: { id: string } }).audit.id;

      const startRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerJar,
          ip: nextTestIp(),
          body: { status: 'IN_PROGRESS' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(startRes.status).toBe(200);

      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditId}/items`, { jar: ownerJar, ip: nextTestIp() }),
        { params: Promise.resolve({ id: auditId }) },
      );
      const itemsJson = (await itemsRes.json()) as { items: Array<{ id: string }> };
      return { auditId, firstItemId: itemsJson.items[0]!.id };
    }

    it('enforces audit-scoped responder invites, 404 on uninvited audits, internal evidence/finding invisibility, presigned responder uploads, and full request review lifecycle', async () => {
      const org1 = await createOwnerWithMfa('org1');
      const org2 = await createOwnerWithMfa('org2');

      const auditA = await createComplianceAuditInProgress(
        org1.jar,
        org1.me.selfAuditeeId,
        'Audit A — ISO 27001 Readiness',
      );
      const auditB = await createComplianceAuditInProgress(
        org1.jar,
        org1.me.selfAuditeeId,
        'Audit B — Separate Internal Audit',
      );
      const crossOrgAudit = await createComplianceAuditInProgress(
        org2.jar,
        org2.me.selfAuditeeId,
        'Org 2 Confidential Audit',
      );

      // Inviting an existing internal member as responder is rejected with 409 CONFLICT
      const selfInviteConflict = await inviteResponderRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/responders`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: { email: org1.email },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(selfInviteConflict.status).toBe(409);

      // 1. Invite Responder 1 & Responder 2 scoped strictly to Audit A
      const resp1Email = `resp1-${randomUUID().slice(0, 8)}@supplier.example`;
      const invite1Res = await inviteResponderRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/responders`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: { email: resp1Email },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(invite1Res.status).toBe(201);
      const invite1Email = sentEmails.find((m) => m.to === resp1Email)!;
      expect(invite1Email).toBeDefined();
      expect(invite1Email.subject).toContain('Audit A — ISO 27001 Readiness');

      // Org-wide /api/v1/org/members pending invitations list must NOT include audit-scoped responder invites
      const orgMembersRes = await listOrgMembersRoute(
        buildRequest('/api/v1/org/members', { jar: org1.jar, ip: nextTestIp() }),
      );
      expect(orgMembersRes.status).toBe(200);
      const orgMembersJson = (await orgMembersRes.json()) as {
        invitations: Array<{ email: string }>;
      };
      expect(orgMembersJson.invitations.some((inv) => inv.email === resp1Email)).toBe(false);

      const responder1 = await signUpResponderViaInvite({
        email: resp1Email,
        name: 'Nora Responder',
        inviteToken: extractInviteTokenFromEmail(invite1Email.text),
      });

      const resp2Email = `resp2-${randomUUID().slice(0, 8)}@supplier.example`;
      const invite2Res = await inviteResponderRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/responders`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: { email: resp2Email },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(invite2Res.status).toBe(201);
      const invite2Email = sentEmails.find((m) => m.to === resp2Email)!;
      const responder2 = await signUpResponderViaInvite({
        email: resp2Email,
        name: 'Omar Responder',
        inviteToken: extractInviteTokenFromEmail(invite2Email.text),
      });

      const respondersListRes = await listRespondersRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/responders`, {
          jar: org1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(respondersListRes.status).toBe(200);
      const respondersListJson = (await respondersListRes.json()) as {
        responders: Array<{ userId: string }>;
      };
      expect(respondersListJson.responders.map((r) => r.userId)).toEqual(
        expect.arrayContaining([responder1.userId, responder2.userId]),
      );

      // 2. Create 2 Evidence Requests on Audit A:
      // - Req 1: open to any responder on Audit A, linked to ISO27001-2022/A.5.1 + checklist item
      // - Req 2: specifically addressed to Responder 2 (invisible to Responder 1!)
      const createReq1Res = await createEvidenceRequestRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/evidence-requests`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: {
            title: 'Information Security Policy (Signed v2026)',
            description: 'Upload latest approved ISMS policy.',
            controlRefs: ['ISO27001-2022/A.5.1'],
            auditItemIds: [auditA.firstItemId],
            requestedFromName: 'ISMS Team',
            dueDate: '2026-12-28',
          },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(createReq1Res.status).toBe(201);
      const req1Id = ((await createReq1Res.json()) as { evidenceRequest: { id: string } })
        .evidenceRequest.id;

      const createReq2Res = await createEvidenceRequestRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/evidence-requests`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: {
            title: 'HR Background Screening SOP',
            requestedFromUserId: responder2.userId,
          },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(createReq2Res.status).toBe(201);
      const req2Id = ((await createReq2Res.json()) as { evidenceRequest: { id: string } })
        .evidenceRequest.id;

      // 3. Create 3 Findings + Public & Internal Evidence on Audit A:
      // - Shared public finding F-1 (with 1 public PNG + 1 internalOnly PNG)
      // - Unshared finding F-2
      // - InternalOnly finding F-3 (even with sharedWithAuditee: true!)
      // - InternalOnly checklist item PNG
      const createSharedFindingRes = await createFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/findings`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: {
            title: 'Shared Nonconformity: Policy review overdue',
            description: 'Annual ISMS policy review exceeded 12 months.',
            areaKey: 'GOV',
            likelihood: 3,
            impact: 3,
            remediation: 'Complete and sign annual review.',
            sharedWithAuditee: true,
            internalOnly: false,
          },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(createSharedFindingRes.status).toBe(201);
      const sharedFindingId = ((await createSharedFindingRes.json()) as { finding: { id: string } })
        .finding.id;

      const createUnsharedFindingRes = await createFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/findings`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: {
            title: 'Unshared Finding: Draft access control gap',
            description: 'Still being validated by audit team.',
            areaKey: 'GOV',
            likelihood: 2,
            impact: 3,
            sharedWithAuditee: false,
            internalOnly: false,
          },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(createUnsharedFindingRes.status).toBe(201);

      const createInternalFindingRes = await createFindingRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/findings`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: {
            title: 'Internal-Only Working Note Finding',
            description: 'Strictly confidential auditor note.',
            areaKey: 'GOV',
            likelihood: 4,
            impact: 4,
            remediation: 'Internal remediation draft.',
            sharedWithAuditee: true,
            internalOnly: true,
          },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(createInternalFindingRes.status).toBe(201);

      const publicSharedFindingEvId = await uploadPngEvidence({
        jar: org1.jar,
        auditId: auditA.auditId,
        findingId: sharedFindingId,
        fileName: 'public-shared-finding.png',
        internalOnly: false,
      });
      const internalOnSharedFindingEvId = await uploadPngEvidence({
        jar: org1.jar,
        auditId: auditA.auditId,
        findingId: sharedFindingId,
        fileName: 'internal-auditor-only.png',
        internalOnly: true,
      });
      const internalItemEvId = await uploadPngEvidence({
        jar: org1.jar,
        auditId: auditA.auditId,
        auditItemId: auditA.firstItemId,
        fileName: 'internal-checklist-note.png',
        internalOnly: true,
      });

      // 4. VERIFY STRICT RESPONDER ISOLATION (PLAN 5.6 Verify & SPEC §11 #11)
      // 4a. Responder 1 overview lists ONLY Audit A (never Audit B)
      const overviewRes = await getResponderOverviewRoute(
        buildRequest('/api/v1/responder', { jar: responder1.jar, ip: nextTestIp() }),
      );
      expect(overviewRes.status).toBe(200);
      const overviewJson = (await overviewRes.json()) as {
        audits: Array<{ auditId: string; sharedFindingsCount: number }>;
      };
      expect(overviewJson.audits.map((a) => a.auditId)).toEqual([auditA.auditId]);
      expect(overviewJson.audits[0]!.sharedFindingsCount).toBe(1);

      // 4b. Responder 1 gets 404 on Audit B (same org, not invited!) across ALL routes
      const uninvitedChecks = await Promise.all([
        getResponderAuditRoute(
          buildRequest(`/api/v1/responder/audits/${auditB.auditId}`, {
            jar: responder1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditB.auditId }) },
        ),
        getAuditDetailRoute(
          buildRequest(`/api/v1/audits/${auditB.auditId}`, {
            jar: responder1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditB.auditId }) },
        ),
        listAuditItemsRoute(
          buildRequest(`/api/v1/audits/${auditB.auditId}/items`, {
            jar: responder1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditB.auditId }) },
        ),
        listAuditFindingsRoute(
          buildRequest(`/api/v1/audits/${auditB.auditId}/findings`, {
            jar: responder1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditB.auditId }) },
        ),
        listAuditEvidenceRoute(
          buildRequest(`/api/v1/audits/${auditB.auditId}/evidence`, {
            jar: responder1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditB.auditId }) },
        ),
        listEvidenceRequestsRoute(
          buildRequest(`/api/v1/audits/${auditB.auditId}/evidence-requests`, {
            jar: responder1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditB.auditId }) },
        ),
        listRespondersRoute(
          buildRequest(`/api/v1/audits/${auditB.auditId}/responders`, {
            jar: responder1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: auditB.auditId }) },
        ),
      ]);
      for (const res of uninvitedChecks) {
        expect(res.status).toBe(404);
      }

      // 4c. On Audit A, Responder 1 sees ONLY Req 1 (not Req 2) & ONLY F-1 with ONLY public evidence
      const respAuditARes = await getResponderAuditRoute(
        buildRequest(`/api/v1/responder/audits/${auditA.auditId}`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(respAuditARes.status).toBe(200);
      const respAuditAJson = (await respAuditARes.json()) as {
        evidenceRequests: Array<{ id: string; auditItemIds: string[] }>;
        sharedFindings: Array<{
          id: string;
          title: string;
          evidence: Array<{ id: string; fileName: string }>;
        }>;
      };
      expect(respAuditAJson.evidenceRequests.map((r) => r.id)).toEqual([req1Id]);
      expect(respAuditAJson.evidenceRequests[0]!.auditItemIds).toEqual([]);
      expect(respAuditAJson.sharedFindings.map((f) => f.id)).toEqual([sharedFindingId]);
      expect(respAuditAJson.sharedFindings[0]!.evidence.map((e) => e.id)).toEqual([
        publicSharedFindingEvId,
      ]);

      // 4d. Internal evidence download ALWAYS returns 404 to Responder 1, while shared public evidence returns 200
      const dlPublicSharedRes = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${publicSharedFindingEvId}/download`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: publicSharedFindingEvId }) },
      );
      expect(dlPublicSharedRes.status).toBe(200);

      for (const secretEvId of [internalOnSharedFindingEvId, internalItemEvId]) {
        const dlSecretRes = await downloadEvidenceRoute(
          buildRequest(`/api/v1/evidence/${secretEvId}/download`, {
            jar: responder1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: secretEvId }) },
        );
        expect(dlSecretRes.status).toBe(404);
      }

      // 4e. Responder 1 cannot touch Req 2 (404), cannot attach internal evidence IDs via PATCH evidenceIds (404),
      // and cannot presign internalOnly or non-request uploads (403)
      const patchOtherResponderReq = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req2Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.PROVIDED },
        }),
        { params: Promise.resolve({ id: req2Id }) },
      );
      expect(patchOtherResponderReq.status).toBe(404);

      const idorAttachInternalEv = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { evidenceIds: [internalOnSharedFindingEvId] },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(idorAttachInternalEv.status).toBe(404);

      const presignInternalAsResponder = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: {
            auditId: auditA.auditId,
            evidenceRequestId: req1Id,
            fileName: 'sneaky.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
            internalOnly: true,
          },
        }),
      );
      expect(presignInternalAsResponder.status).toBe(403);

      const presignWithoutReqAsResponder = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: {
            auditId: auditA.auditId,
            fileName: 'unscoped.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
            internalOnly: false,
          },
        }),
      );
      expect(presignWithoutReqAsResponder.status).toBe(403);

      // 5. RESPONDER UPLOAD & REVIEW LIFECYCLE
      // Submitting PROVIDED before uploading any evidence fails with 422
      const submitEmptyRes = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.PROVIDED },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(submitEmptyRes.status).toBe(422);

      // Responder 1 uploads PNG evidence linked to Req 1
      const responderUploadedEvId = await uploadPngEvidence({
        jar: responder1.jar,
        auditId: auditA.auditId,
        evidenceRequestId: req1Id,
        fileName: 'isms-policy-signed-2026.png',
        internalOnly: false,
      });

      // Responder 1 can download their uploaded evidence (200) and submit Req 1 as PROVIDED (200)
      const dlResponderEv = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${responderUploadedEvId}/download`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: responderUploadedEvId }) },
      );
      expect(dlResponderEv.status).toBe(200);

      const submitProvidedRes = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.PROVIDED },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(submitProvidedRes.status).toBe(200);
      const providedJson = (await submitProvidedRes.json()) as {
        evidenceRequest: { status: string; evidence: Array<{ id: string }> };
      };
      expect(providedJson.evidenceRequest.status).toBe('PROVIDED');
      expect(providedJson.evidenceRequest.evidence.map((e) => e.id)).toEqual([
        responderUploadedEvId,
      ]);

      // Responder 1 cannot mark ACCEPTED (403) or edit title (403)
      const selfAcceptRes = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.ACCEPTED },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(selfAcceptRes.status).toBe(403);

      const editTitleAsResponderRes = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { title: 'Tampered title' },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(editTitleAsResponderRes.status).toBe(403);

      // Lead rejects -> Responder resubmits -> Lead accepts -> Responder locked (409)
      const rejectRes = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: org1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.REJECTED },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(rejectRes.status).toBe(200);

      const resubmitRes = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.PROVIDED },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(resubmitRes.status).toBe(200);

      const acceptRes = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: org1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.ACCEPTED },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(acceptRes.status).toBe(200);

      const postAcceptResponderPatch = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.PROVIDED },
        }),
        { params: Promise.resolve({ id: req1Id }) },
      );
      expect(postAcceptResponderPatch.status).toBe(409);

      // 6. Activity log records responder & evidence-request actions without leaking responder email PII
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/activity`, {
          jar: org1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(activityRes.status).toBe(200);
      const activityText = await activityRes.text();
      expect(activityText).toContain(ActivityAction.AUDIT_RESPONDER_INVITED);
      expect(activityText).toContain(ActivityAction.EVIDENCE_REQUEST_CREATED);
      expect(activityText).toContain(ActivityAction.EVIDENCE_REQUEST_RESPONDED);
      expect(activityText).toContain(ActivityAction.EVIDENCE_REQUEST_UPDATED);
      expect(activityText).not.toContain(resp1Email);
      expect(activityText).not.toContain(resp2Email);

      // 6b. Revoking Responder 2 MUST NOT expose Responder 2's private request (Req 2) or
      // uploaded evidence to Responder 1, while preserving the Lead's re-address flow
      const r2UploadedEvId = await uploadPngEvidence({
        jar: responder2.jar,
        auditId: auditA.auditId,
        evidenceRequestId: req2Id,
        fileName: 'hr-background-screening-sop.png',
        internalOnly: false,
      });

      const removeResp2Res = await removeResponderRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/responders/${responder2.userId}`, {
          method: 'DELETE',
          jar: org1.jar,
          ip: nextTestIp(),
        }),
        {
          params: Promise.resolve({
            id: auditA.auditId,
            userId: responder2.userId,
          }),
        },
      );
      expect(removeResp2Res.status).toBe(200);

      // Responder 1 still sees ONLY Req 1 (never Req 2)
      const r1ReqsAfterR2RevokeRes = await listEvidenceRequestsRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/evidence-requests`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(r1ReqsAfterR2RevokeRes.status).toBe(200);
      const r1ReqsAfterR2RevokeJson = (await r1ReqsAfterR2RevokeRes.json()) as {
        evidenceRequests: Array<{ id: string }>;
      };
      expect(r1ReqsAfterR2RevokeJson.evidenceRequests.map((r) => r.id)).toEqual([req1Id]);

      const r1PatchR2ReqAfterRevoke = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req2Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.PROVIDED },
        }),
        { params: Promise.resolve({ id: req2Id }) },
      );
      expect(r1PatchR2ReqAfterRevoke.status).toBe(404);

      const r1PresignR2ReqAfterRevoke = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: {
            auditId: auditA.auditId,
            evidenceRequestId: req2Id,
            fileName: 'unauthorized-followup.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
            internalOnly: false,
          },
        }),
      );
      expect(r1PresignR2ReqAfterRevoke.status).toBe(404);

      const r1DownloadR2EvAfterRevoke = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${r2UploadedEvId}/download`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: r2UploadedEvId }) },
      );
      expect(r1DownloadR2EvAfterRevoke.status).toBe(404);

      // Lead can update Req 2 while its current addressee is revoked, and can re-address Req 2 to R1
      const leadUpdateOrphanedReqRes = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req2Id}`, {
          method: 'PATCH',
          jar: org1.jar,
          ip: nextTestIp(),
          body: { description: 'Re-assigning after HR contact offboarded.' },
        }),
        { params: Promise.resolve({ id: req2Id }) },
      );
      expect(leadUpdateOrphanedReqRes.status).toBe(200);

      const leadReaddressReq2Res = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req2Id}`, {
          method: 'PATCH',
          jar: org1.jar,
          ip: nextTestIp(),
          body: { requestedFromUserId: responder1.userId },
        }),
        { params: Promise.resolve({ id: req2Id }) },
      );
      expect(leadReaddressReq2Res.status).toBe(200);

      const r1ReqsAfterReaddressRes = await listEvidenceRequestsRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/evidence-requests`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(r1ReqsAfterReaddressRes.status).toBe(200);
      const r1ReqsAfterReaddressJson = (await r1ReqsAfterReaddressRes.json()) as {
        evidenceRequests: Array<{ id: string }>;
      };
      expect(r1ReqsAfterReaddressJson.evidenceRequests.map((r) => r.id)).toEqual([req1Id, req2Id]);

      const r1DownloadAfterReaddressRes = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${r2UploadedEvId}/download`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: r2UploadedEvId }) },
      );
      expect(r1DownloadAfterReaddressRes.status).toBe(200);

      // Removing an AUDITEE_RESPONDER membership at the org level (`DELETE /api/v1/org/members/:id`)
      // also preserves `requestedFromUserId` so their private requests never leak to other responders
      const resp3Email = `resp3-${randomUUID().slice(0, 8)}@supplier.example`;
      const invite3Res = await inviteResponderRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/responders`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: { email: resp3Email },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(invite3Res.status).toBe(201);
      const invite3Email = sentEmails.find((m) => m.to === resp3Email)!;
      const responder3 = await signUpResponderViaInvite({
        email: resp3Email,
        name: 'Priya Responder',
        inviteToken: extractInviteTokenFromEmail(invite3Email.text),
      });

      const createReq3Res = await createEvidenceRequestRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/evidence-requests`, {
          method: 'POST',
          jar: org1.jar,
          ip: nextTestIp(),
          body: {
            title: 'Legal Subprocessor Roster',
            requestedFromUserId: responder3.userId,
          },
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(createReq3Res.status).toBe(201);
      const req3Id = ((await createReq3Res.json()) as { evidenceRequest: { id: string } })
        .evidenceRequest.id;

      const r3UploadedEvId = await uploadPngEvidence({
        jar: responder3.jar,
        auditId: auditA.auditId,
        evidenceRequestId: req3Id,
        fileName: 'legal-subprocessor-roster.png',
        internalOnly: false,
      });

      const membersWithR3Res = await listOrgMembersRoute(
        buildRequest('/api/v1/org/members', { jar: org1.jar, ip: nextTestIp() }),
      );
      const membersWithR3Json = (await membersWithR3Res.json()) as {
        members: Array<{ id: string; userId: string }>;
      };
      const r3MembershipId = membersWithR3Json.members.find(
        (m) => m.userId === responder3.userId,
      )!.id;

      const removeR3MemberRes = await removeOrgMemberRoute(
        buildRequest(`/api/v1/org/members/${r3MembershipId}`, {
          method: 'DELETE',
          jar: org1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: r3MembershipId }) },
      );
      expect(removeR3MemberRes.status).toBe(200);

      const r1ReqsAfterR3MemberRemoval = await listEvidenceRequestsRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/evidence-requests`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      const r1ReqsAfterR3Json = (await r1ReqsAfterR3MemberRemoval.json()) as {
        evidenceRequests: Array<{ id: string }>;
      };
      expect(r1ReqsAfterR3Json.evidenceRequests.some((r) => r.id === req3Id)).toBe(false);

      const r1PatchR3ReqAfterRemoval = await patchEvidenceRequestRoute(
        buildRequest(`/api/v1/evidence-requests/${req3Id}`, {
          method: 'PATCH',
          jar: responder1.jar,
          ip: nextTestIp(),
          body: { status: EvidenceRequestStatus.PROVIDED },
        }),
        { params: Promise.resolve({ id: req3Id }) },
      );
      expect(r1PatchR3ReqAfterRemoval.status).toBe(404);

      const r1DownloadR3EvAfterRemoval = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${r3UploadedEvId}/download`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: r3UploadedEvId }) },
      );
      expect(r1DownloadR3EvAfterRemoval.status).toBe(404);

      // 7. Revoking Responder 1 immediately removes Audit A access (404)
      const removeResp1Res = await removeResponderRoute(
        buildRequest(`/api/v1/audits/${auditA.auditId}/responders/${responder1.userId}`, {
          method: 'DELETE',
          jar: org1.jar,
          ip: nextTestIp(),
        }),
        {
          params: Promise.resolve({
            id: auditA.auditId,
            userId: responder1.userId,
          }),
        },
      );
      expect(removeResp1Res.status).toBe(200);

      const postRevokeAuditARes = await getResponderAuditRoute(
        buildRequest(`/api/v1/responder/audits/${auditA.auditId}`, {
          jar: responder1.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditA.auditId }) },
      );
      expect(postRevokeAuditARes.status).toBe(404);

      // 8. Cross-org tenant isolation returns 404 across all new routes
      const crossOrgChecks = await Promise.all([
        listEvidenceRequestsRoute(
          buildRequest(`/api/v1/audits/${crossOrgAudit.auditId}/evidence-requests`, {
            jar: org1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: crossOrgAudit.auditId }) },
        ),
        listRespondersRoute(
          buildRequest(`/api/v1/audits/${crossOrgAudit.auditId}/responders`, {
            jar: org1.jar,
            ip: nextTestIp(),
          }),
          { params: Promise.resolve({ id: crossOrgAudit.auditId }) },
        ),
        patchEvidenceRequestRoute(
          buildRequest(`/api/v1/evidence-requests/${req1Id}`, {
            method: 'PATCH',
            jar: org2.jar,
            ip: nextTestIp(),
            body: { status: EvidenceRequestStatus.REJECTED },
          }),
          { params: Promise.resolve({ id: req1Id }) },
        ),
      ]);
      for (const res of crossOrgChecks) {
        expect(res.status).toBe(404);
      }
    });
  },
);
