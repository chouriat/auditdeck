import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  OrgMemberRoleSchema,
  TargetType,
  type OrgMemberRole,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { startS3TestServer, type RunningS3TestServer } from '../e2e/helpers/s3-test-server';
import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import {
  DELETE as deleteAssetRoute,
  PATCH as updateAssetRoute,
} from '../src/app/api/v1/assets/[id]/route';
import {
  GET as listAuditeeAssetsRoute,
  POST as createAuditeeAssetRoute,
} from '../src/app/api/v1/auditees/[id]/assets/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as setAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { PATCH as updateAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { GET as previewReportRoute } from '../src/app/api/v1/audits/[id]/report/preview/route';
import { POST as publishReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import { GET as getAuditRiskMatrixRoute } from '../src/app/api/v1/audits/[id]/risk-matrix/route';
import { POST as createActionsFromRisksRoute } from '../src/app/api/v1/audits/[id]/risks/actions/route';
import {
  GET as listAuditRisksRoute,
  POST as createAuditRiskRoute,
} from '../src/app/api/v1/audits/[id]/risks/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteOrgMemberRoute } from '../src/app/api/v1/org/members/route';
import {
  DELETE as deleteRiskRoute,
  PATCH as updateRiskRoute,
} from '../src/app/api/v1/risks/[id]/route';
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
import { waitForAllInFlightReportPdfJobsForTesting } from '../src/server/services/reports';
import { setEvidenceStorageConfigForTesting } from '../src/server/storage/s3';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const TEST_S3_BUCKET = 'evidence';
const TEST_S3_ACCESS_KEY = 'int_t510_s3_access';
const TEST_S3_SECRET_KEY = 'int_t510_s3_secret_value';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.225',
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
  'Task 5.10 Risk register & auditee asset inventory integration (FR-100 / PLAN 5.10)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let s3Server: RunningS3TestServer | null = null;
    let nextIpOctet = 65;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 65 : nextIpOctet + 1;
      return `203.0.113.${octet}`;
    }

    beforeAll(async () => {
      process.env.APP_NAME ??= 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 'r'.repeat(48);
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

      resetAuthForTesting();
      setEmailSenderForTesting(memoryEmailSender);
    });

    beforeEach(() => {
      sentEmails.length = 0;
      resetAuthRateLimitersForTesting();
    });

    afterAll(async () => {
      await waitForAllInFlightReportPdfJobsForTesting();
      setEvidenceStorageConfigForTesting(null);
      if (s3Server) {
        await s3Server.close();
        s3Server = null;
      }
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();
      await disconnectDatabase();
    });

    async function createOwnerWithMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-t510-${tag}-${suffix}@example.test`;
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

    async function inviteAndSignUpMember(options: {
      readonly ownerJar: TestCookieJar;
      readonly role: OrgMemberRole;
      readonly name: string;
    }) {
      OrgMemberRoleSchema.parse(options.role);
      const suffix = randomUUID().slice(0, 8);
      const email = `member-t510-${options.role.toLowerCase()}-${suffix}@example.test`;
      const password = `MemberPass!${suffix}#2026`;

      const inviteRes = await inviteOrgMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: options.ownerJar,
          ip: nextTestIp(),
          body: { email, role: options.role },
        }),
      );
      expect(inviteRes.status).toBe(201);

      const inviteEmail = [...sentEmails].reverse().find((m) => m.to === email)!;
      const inviteToken = extractInviteTokenFromEmail(inviteEmail.text);

      const jar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            name: options.name,
            email,
            password,
            inviteToken,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      if (options.role === 'LEAD_AUDITOR' || options.role === 'AUDITOR') {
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
        const secret = extractTotpSecret(
          ((await enableRes.json()) as { totpURI: string }).totpURI,
        )!;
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

      const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as { user: { id: string } };
      return { jar, userId: meJson.user.id, email };
    }

    it('enforces ACCEPT by Auditor -> 403, blocks publish when risk above appetite lacks treatment, computes inherent & residual 5x5 matrices, and creates actions from mitigations', async () => {
      const ownerA = await createOwnerWithMfa('risk-a');
      const ownerB = await createOwnerWithMfa('risk-b');
      const assignedAuditor = await inviteAndSignUpMember({
        ownerJar: ownerA.jar,
        role: 'AUDITOR',
        name: 'Assigned Auditor Alex',
      });
      const unassignedAuditor = await inviteAndSignUpMember({
        ownerJar: ownerA.jar,
        role: 'AUDITOR',
        name: 'Unassigned Auditor Uma',
      });

      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            auditeeId: ownerA.me.selfAuditeeId,
            name: 'Core Payments Platform',
            type: TargetType.ORGANIZATION,
            environment: 'production',
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      // Resolve system template version
      const tplListRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: ownerA.jar, ip: nextTestIp() }),
      );
      expect(tplListRes.status).toBe(200);
      const templates = (
        (await tplListRes.json()) as {
          templates: Array<{ id: string; key: string }>;
        }
      ).templates;
      const selectedTpl = templates.find((t) => t.key === 'iso27001-readiness') ?? templates[0]!;
      const tplDetailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${selectedTpl.id}`, {
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: selectedTpl.id }) },
      );
      expect(tplDetailRes.status).toBe(200);
      const templateVersionId = ((await tplDetailRes.json()) as { activeVersion: { id: string } })
        .activeVersion.id;

      // Create INTERNAL x RISK_ASSESSMENT audit (riskAppetite = 9)
      const createAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            title: '2026 Enterprise Risk Assessment',
            auditeeId: ownerA.me.selfAuditeeId,
            targetIds: [targetId],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.RISK_ASSESSMENT],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Internal risk audit team reports directly to Audit Committee.',
            },
            objectiveDetails: {
              RISK_ASSESSMENT: {
                methodology: 'ISO_27005',
                riskAppetite: 9,
              },
            },
            templateVersionIds: [templateVersionId],
            scope: {
              inScope: ['Core Payments Platform'],
              outOfScope: [],
            },
            authorization: {
              name: 'Dana CRO',
              role: 'Chief Risk Officer',
              date: '2026-12-17',
            },
          },
        }),
      );
      expect(createAuditRes.status).toBe(201);
      const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

      // Assign assignedAuditor
      const assignRes = await setAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: { assigneeIds: [assignedAuditor.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignRes.status).toBe(200);

      // Unassigned auditor cannot view or create auditee assets (403)
      const unassignedAssetListRes = await listAuditeeAssetsRoute(
        buildRequest(`/api/v1/auditees/${ownerA.me.selfAuditeeId}/assets`, {
          jar: unassignedAuditor.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: ownerA.me.selfAuditeeId }) },
      );
      expect(unassignedAssetListRes.status).toBe(403);

      // Cross-org asset list -> 404
      const crossOrgAssetListRes = await listAuditeeAssetsRoute(
        buildRequest(`/api/v1/auditees/${ownerA.me.selfAuditeeId}/assets`, {
          jar: ownerB.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: ownerA.me.selfAuditeeId }) },
      );
      expect(crossOrgAssetListRes.status).toBe(404);

      // A Viewer never learns the asset register or an unshared audit's risk register exists (404, PLAN 7.1)
      const viewer = await inviteAndSignUpMember({
        ownerJar: ownerA.jar,
        role: 'VIEWER',
        name: 'Viewer Vic',
      });
      const viewerAssetListRes = await listAuditeeAssetsRoute(
        buildRequest(`/api/v1/auditees/${ownerA.me.selfAuditeeId}/assets`, {
          jar: viewer.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: ownerA.me.selfAuditeeId }) },
      );
      expect(viewerAssetListRes.status).toBe(404);
      const viewerRiskListRes = await listAuditRisksRoute(
        buildRequest(`/api/v1/audits/${auditId}/risks`, { jar: viewer.jar, ip: nextTestIp() }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(viewerRiskListRes.status).toBe(404);

      // Assigned auditor creates an asset on the auditee
      const createAssetRes = await createAuditeeAssetRoute(
        buildRequest(`/api/v1/auditees/${ownerA.me.selfAuditeeId}/assets`, {
          method: 'POST',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: {
            name: 'Customer Billing Database',
            type: 'Database',
            owner: 'Payments Data Team',
            confidentiality: 5,
            integrity: 5,
            availability: 4,
          },
        }),
        { params: Promise.resolve({ id: ownerA.me.selfAuditeeId }) },
      );
      expect(createAssetRes.status).toBe(201);
      const assetId = ((await createAssetRes.json()) as { asset: { id: string } }).asset.id;

      const updateAssetRes = await updateAssetRoute(
        buildRequest(`/api/v1/assets/${assetId}`, {
          method: 'PATCH',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: { availability: 5 },
        }),
        { params: Promise.resolve({ id: assetId }) },
      );
      expect(updateAssetRes.status).toBe(200);

      // PLAN 5.10 Verify #1: ACCEPT by an Auditor role -> 403 on POST
      const auditorAcceptCreateRes = await createAuditRiskRoute(
        buildRequest(`/api/v1/audits/${auditId}/risks`, {
          method: 'POST',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: {
            title: 'Attempted risk acceptance by Auditor',
            assetIds: [assetId],
            threat: 'External attacker',
            vulnerability: 'Missing MFA',
            inherentLikelihood: 4,
            inherentImpact: 4,
            residualLikelihood: 4,
            residualImpact: 4,
            treatment: 'ACCEPT',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(auditorAcceptCreateRes.status).toBe(403);

      // Assigned auditor creates untreated above-appetite risk R-001 (inherent 5x5=25, residual 4x4=16 > 9)
      const createRisk1Res = await createAuditRiskRoute(
        buildRequest(`/api/v1/audits/${auditId}/risks`, {
          method: 'POST',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: {
            title: 'Admin console permits SMS OTP without phishing-resistant MFA',
            assetIds: [assetId],
            threat: 'Credential phishing against payment database administrators',
            vulnerability: 'Legacy admin bastion lacks FIDO2 enforcement',
            existingControls: 'VPN IP allowlist',
            inherentLikelihood: 5,
            inherentImpact: 5,
            residualLikelihood: 4,
            residualImpact: 4,
            treatment: null,
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(createRisk1Res.status).toBe(201);
      const risk1Json = (await createRisk1Res.json()) as {
        risk: { id: string; code: string; aboveAppetite: boolean; residualScore: number };
      };
      expect(risk1Json.risk.code).toBe('R-001');
      expect(risk1Json.risk.residualScore).toBe(16);
      expect(risk1Json.risk.aboveAppetite).toBe(true);

      // PLAN 5.10 Verify #1 (PATCH): ACCEPT by an Auditor role -> 403 on PATCH
      const auditorAcceptPatchRes = await updateRiskRoute(
        buildRequest(`/api/v1/risks/${risk1Json.risk.id}`, {
          method: 'PATCH',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: { treatment: 'ACCEPT' },
        }),
        { params: Promise.resolve({ id: risk1Json.risk.id }) },
      );
      expect(auditorAcceptPatchRes.status).toBe(403);

      // Deleting an asset referenced by R-001 -> 409 CONFLICT
      const deleteReferencedAssetRes = await deleteAssetRoute(
        buildRequest(`/api/v1/assets/${assetId}`, {
          method: 'DELETE',
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: assetId }) },
      );
      expect(deleteReferencedAssetRes.status).toBe(409);

      // Owner creates second risk R-002 (inherent 3x4=12, residual 2x3=6 <= 9, ACCEPT by Owner)
      const createRisk2Res = await createAuditRiskRoute(
        buildRequest(`/api/v1/audits/${auditId}/risks`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            title: 'Read-only reporting replica lag during peak settlement',
            assetIds: [assetId],
            threat: 'Traffic spike during end-of-month billing',
            vulnerability: 'Asynchronous read-replica replication delay',
            inherentLikelihood: 3,
            inherentImpact: 4,
            residualLikelihood: 2,
            residualImpact: 3,
            treatment: 'ACCEPT',
            treatmentDetails: 'Primary ledger unaffected; 60s replica lag within business SLA.',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(createRisk2Res.status).toBe(201);
      const risk2Json = (await createRisk2Res.json()) as {
        risk: {
          id: string;
          code: string;
          aboveAppetite: boolean;
          acceptedById: string | null;
          acceptedAt: string | null;
        };
      };
      expect(risk2Json.risk.code).toBe('R-002');
      expect(risk2Json.risk.aboveAppetite).toBe(false);
      expect(risk2Json.risk.acceptedById).toBe(ownerA.me.user.id);
      expect(risk2Json.risk.acceptedAt).not.toBeNull();

      // Verify GET /api/v1/audits/:id/risks lists both risks and returns riskAppetite
      const listRisksRes = await listAuditRisksRoute(
        buildRequest(`/api/v1/audits/${auditId}/risks`, {
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(listRisksRes.status).toBe(200);
      const listRisksJson = (await listRisksRes.json()) as {
        riskAppetite: number;
        risks: Array<{ code: string }>;
      };
      expect(listRisksJson.riskAppetite).toBe(9);
      expect(listRisksJson.risks.map((r) => r.code)).toEqual(['R-001', 'R-002']);

      // PLAN 5.10 Verify #3: inherent and residual 5x5 matrices show exact counts
      const inherentMatrixRes = await getAuditRiskMatrixRoute(
        buildRequest(`/api/v1/audits/${auditId}/risk-matrix?kind=inherent`, {
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(inherentMatrixRes.status).toBe(200);
      const inherentMatrixJson = (await inherentMatrixRes.json()) as {
        kind: string;
        totalRisks: number;
        aboveAppetiteCount: number;
        matrix: number[][];
      };
      expect(inherentMatrixJson.kind).toBe('inherent');
      expect(inherentMatrixJson.totalRisks).toBe(2);
      expect(inherentMatrixJson.aboveAppetiteCount).toBe(2);
      expect(inherentMatrixJson.matrix[4]![4]).toBe(1); // (5,5)
      expect(inherentMatrixJson.matrix[2]![3]).toBe(1); // (3,4)

      const residualMatrixRes = await getAuditRiskMatrixRoute(
        buildRequest(`/api/v1/audits/${auditId}/risk-matrix?kind=residual`, {
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(residualMatrixRes.status).toBe(200);
      const residualMatrixJson = (await residualMatrixRes.json()) as {
        kind: string;
        totalRisks: number;
        aboveAppetiteCount: number;
        matrix: number[][];
      };
      expect(residualMatrixJson.kind).toBe('residual');
      expect(residualMatrixJson.totalRisks).toBe(2);
      expect(residualMatrixJson.aboveAppetiteCount).toBe(1);
      expect(residualMatrixJson.matrix[3]![3]).toBe(1); // (4,4)
      expect(residualMatrixJson.matrix[1]![2]).toBe(1); // (2,3)

      // Move audit DRAFT -> IN_PROGRESS -> mark all checklist items PASS -> IN_REVIEW
      const startRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: { status: 'IN_PROGRESS' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(startRes.status).toBe(200);

      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditId}/items`, { jar: ownerA.jar, ip: nextTestIp() }),
        { params: Promise.resolve({ id: auditId }) },
      );
      const items = ((await itemsRes.json()) as { items: Array<{ id: string }> }).items;
      for (const item of items) {
        const patchItemRes = await updateAuditItemRoute(
          buildRequest(`/api/v1/audits/${auditId}/items/${item.id}`, {
            method: 'PATCH',
            jar: ownerA.jar,
            ip: nextTestIp(),
            body: { result: 'PASS' },
          }),
          { params: Promise.resolve({ id: auditId, itemId: item.id }) },
        );
        expect(patchItemRes.status).toBe(200);
      }

      const reviewRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: { status: 'IN_REVIEW' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(reviewRes.status).toBe(200);

      // PLAN 5.10 Verify #2: risk above appetite without treatment blocks publish (422)
      const blockedPublishRes = await publishReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(blockedPublishRes.status).toBe(422);
      const blockedJson = (await blockedPublishRes.json()) as {
        error: { fields?: Record<string, string> };
      };
      expect(JSON.stringify(blockedJson)).toContain('R-001');

      // Treat R-001 with MITIGATE and generate remediation actions ("Create actions from mitigations")
      const mitigateR1Res = await updateRiskRoute(
        buildRequest(`/api/v1/risks/${risk1Json.risk.id}`, {
          method: 'PATCH',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: {
            treatment: 'MITIGATE',
            treatmentDetails: 'Enforce WebAuthn hardware security keys on admin bastion.',
            ownerName: 'IAM Engineering',
            dueDate: '2027-02-01',
            status: 'TREATING',
          },
        }),
        { params: Promise.resolve({ id: risk1Json.risk.id }) },
      );
      expect(mitigateR1Res.status).toBe(200);

      const createActionsRes = await createActionsFromRisksRoute(
        buildRequest(`/api/v1/audits/${auditId}/risks/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(createActionsRes.status).toBe(200);
      const createActionsJson = (await createActionsRes.json()) as {
        createdCount: number;
        skippedCoveredRiskCount: number;
        actions: Array<{ title: string; ownerName: string | null }>;
      };
      expect(createActionsJson.createdCount).toBe(1);
      expect(createActionsJson.actions[0]?.title).toContain('[R-001]');
      expect(createActionsJson.actions[0]?.ownerName).toBe('IAM Engineering');

      // Idempotent second call skips already-covered [R-001]
      const secondActionsRes = await createActionsFromRisksRoute(
        buildRequest(`/api/v1/audits/${auditId}/risks/actions`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(secondActionsRes.status).toBe(200);
      expect(
        (
          (await secondActionsRes.json()) as {
            createdCount: number;
            skippedCoveredRiskCount: number;
          }
        ).skippedCoveredRiskCount,
      ).toBe(1);

      // Report preview includes Risk Register, Inherent vs Residual Matrices, and Risk Treatment Plan
      const previewRes = await previewReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/preview`, {
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(previewRes.status).toBe(200);
      const previewJson = (await previewRes.json()) as { markdown: string };
      expect(previewJson.markdown).toContain('Risk Register & Asset Inventory');
      expect(previewJson.markdown).toContain('Customer Billing Database');
      expect(previewJson.markdown).toContain('Inherent vs. Residual Risk Matrices');
      expect(previewJson.markdown).toContain('Risk Treatment Plan');

      // Publish now succeeds!
      const publishRes = await publishReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishRes.status).toBe(200);

      // Cross-org delete on risk -> 404; published audit blocks risk deletion -> 409
      const crossOrgDeleteRes = await deleteRiskRoute(
        buildRequest(`/api/v1/risks/${risk1Json.risk.id}`, {
          method: 'DELETE',
          jar: ownerB.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: risk1Json.risk.id }) },
      );
      expect(crossOrgDeleteRes.status).toBe(404);

      const postPublishDeleteRes = await deleteRiskRoute(
        buildRequest(`/api/v1/risks/${risk1Json.risk.id}`, {
          method: 'DELETE',
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: risk1Json.risk.id }) },
      );
      expect(postPublishDeleteRes.status).toBe(409);

      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditId}/activity`, {
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(activityRes.status).toBe(200);
      const activityActions = (
        (await activityRes.json()) as { entries: Array<{ action: string }> }
      ).entries.map((e) => e.action);
      expect(activityActions).toContain(ActivityAction.RISK_CREATED);
      expect(activityActions).toContain(ActivityAction.RISK_UPDATED);
      expect(activityActions).toContain(ActivityAction.RISK_ACTIONS_CREATED);
    });
  },
);
