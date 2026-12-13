import { createHash, randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  AuditStatus,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { startS3TestServer, type RunningS3TestServer } from '../e2e/helpers/s3-test-server';
import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { GET as listAuditEvidenceRoute } from '../src/app/api/v1/audits/[id]/evidence/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as downloadEvidenceRoute } from '../src/app/api/v1/evidence/[id]/download/route';
import { PATCH as patchEvidenceRoute } from '../src/app/api/v1/evidence/[id]/route';
import { POST as confirmEvidenceRoute } from '../src/app/api/v1/evidence/confirm/route';
import { POST as presignEvidenceRoute } from '../src/app/api/v1/evidence/presign/route';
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
import {
  deriveFinalEvidenceStorageKey,
  verifyEvidenceUploadToken,
} from '../src/server/services/evidence';
import { setEvidenceStorageConfigForTesting } from '../src/server/storage/s3';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const TEST_S3_BUCKET = 'evidence';
const TEST_S3_REGION = 'us-east-1';
const TEST_S3_ACCESS_KEY = 'int_s3_access_key';
const TEST_S3_SECRET_KEY = 'int_s3_secret_key_value';

const canRun = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

// Minimal valid 1x1 transparent PNG (67 bytes)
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.195',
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
  'Task 4.4 Evidence presign/upload/confirm/download, internalOnly toggle, and activity ipHash stripping (FR-33, NFR-1, SPEC §7.3 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let s3Server: RunningS3TestServer;

    let nextIpOctet = 30;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 30 : nextIpOctet + 1;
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
      const { target } = (await targetRes.json()) as { target: { id: string } };

      const tplListRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: owner.jar }),
      );
      expect(tplListRes.status).toBe(200);
      const { templates } = (await tplListRes.json()) as {
        templates: ReadonlyArray<{ id: string; key: string }>;
      };
      const webTpl = templates.find((t) => t.key === 'web-app-security-audit')!;

      const tplDetailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${webTpl.id}`, { jar: owner.jar }),
        { params: { id: webTpl.id } },
      );
      expect(tplDetailRes.status).toBe(200);
      const { activeVersion } = (await tplDetailRes.json()) as {
        activeVersion: { id: string };
      };

      const createAuditRes = await createAuditRoute(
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
            objectiveDetails: {},
            templateVersionIds: [activeVersion.id],
            scope: {
              inScope: ['https://portal.example.test'],
              outOfScope: [],
            },
          },
        }),
      );
      expect(createAuditRes.status).toBe(201);
      const { audit } = (await createAuditRes.json()) as { audit: { id: string } };

      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${audit.id}/items`, { jar: owner.jar }),
        { params: { id: audit.id } },
      );
      expect(itemsRes.status).toBe(200);
      const { items } = (await itemsRes.json()) as {
        items: ReadonlyArray<{ id: string; itemKey: string; evidenceCount: number }>;
      };

      return {
        auditId: audit.id,
        firstItem: items[0]!,
      };
    }

    it('presigns, uploads via SigV4 PUT, confirms magic bytes, toggles internalOnly, issues 60s attachment GET URLs, and strips ipHash from the activity feed', async () => {
      const owner = await createOwnerWithMfa('ev-lifecycle');
      const { auditId, firstItem } = await bootstrapAuditFromWebTemplate(owner);

      // 1. Presign a valid PNG attachment on firstItem
      const pngSha256 = sha256Hex(VALID_PNG_BYTES);
      const presignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: owner.jar,
          ip: '198.51.100.77',
          body: {
            auditId,
            auditItemId: firstItem.id,
            fileName: 'csp-headers.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: pngSha256,
            internalOnly: false,
          },
        }),
      );
      expect(presignRes.status).toBe(200);
      const presigned = (await presignRes.json()) as {
        uploadUrl: string;
        uploadMethod: 'PUT';
        uploadHeaders: Record<string, string>;
        uploadToken: string;
        canonicalContentType: string;
        expiresInSeconds: number;
      };
      expect(presigned.uploadMethod).toBe('PUT');
      expect(presigned.canonicalContentType).toBe('image/png');
      expect(presigned.expiresInSeconds).toBe(300);

      // 2. Direct PUT upload to private SigV4 S3 test server
      const putRes = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: VALID_PNG_BYTES,
      });
      expect(putRes.status).toBe(200);

      // 3. Confirm upload -> server verifies size, SHA-256, and PNG magic bytes
      const confirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          ip: '198.51.100.77',
          body: {
            uploadToken: presigned.uploadToken,
          },
        }),
      );
      expect(confirmRes.status).toBe(201);
      const { evidence: createdPng } = (await confirmRes.json()) as {
        evidence: {
          id: string;
          auditId: string;
          auditItemId: string | null;
          fileName: string;
          contentType: string;
          size: number;
          sha256: string;
          internalOnly: boolean;
        };
      };
      expect(createdPng).toMatchObject({
        auditId,
        auditItemId: firstItem.id,
        fileName: 'csp-headers.png',
        contentType: 'image/png',
        size: VALID_PNG_BYTES.byteLength,
        sha256: pngSha256,
        internalOnly: false,
      });
      expect('storageKey' in createdPng).toBe(false);

      // Replaying the same uploadToken is rejected with 409 CONFLICT
      const replayRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          body: { uploadToken: presigned.uploadToken },
        }),
      );
      expect(replayRes.status).toBe(409);

      // Also upload a valid HAR capture with empty browser contentType
      const harBytes = new TextEncoder().encode(
        JSON.stringify({
          log: {
            version: '1.2',
            creator: { name: 'AuditDeckTest', version: '1.0' },
            entries: [],
          },
        }),
      );
      const harPresignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditId,
            auditItemId: firstItem.id,
            fileName: 'login-flow.har',
            size: harBytes.byteLength,
            sha256: sha256Hex(harBytes),
          },
        }),
      );
      expect(harPresignRes.status).toBe(200);
      const harPresigned = (await harPresignRes.json()) as {
        uploadUrl: string;
        uploadHeaders: Record<string, string>;
        uploadToken: string;
        canonicalContentType: string;
      };
      expect(harPresigned.canonicalContentType).toBe('application/har+json');

      const harPutRes = await fetch(harPresigned.uploadUrl, {
        method: 'PUT',
        headers: harPresigned.uploadHeaders,
        body: harBytes,
      });
      expect(harPutRes.status).toBe(200);

      const harConfirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          body: { uploadToken: harPresigned.uploadToken },
        }),
      );
      expect(harConfirmRes.status).toBe(201);

      // 4. List evidence on item & verify item evidenceCount === 2
      const listEvRes = await listAuditEvidenceRoute(
        buildRequest(`/api/v1/audits/${auditId}/evidence?auditItemId=${firstItem.id}`, {
          jar: owner.jar,
        }),
        { params: { id: auditId } },
      );
      expect(listEvRes.status).toBe(200);
      const { evidence: listedEvidence } = (await listEvRes.json()) as {
        evidence: ReadonlyArray<{ id: string; fileName: string }>;
      };
      expect(listedEvidence.map((e) => e.fileName)).toEqual(['csp-headers.png', 'login-flow.har']);

      const itemsAfterRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditId}/items`, { jar: owner.jar }),
        { params: { id: auditId } },
      );
      const { items: itemsAfter } = (await itemsAfterRes.json()) as {
        items: ReadonlyArray<{ id: string; evidenceCount: number }>;
      };
      expect(itemsAfter.find((i) => i.id === firstItem.id)?.evidenceCount).toBe(2);

      // 5. Toggle `internalOnly` on createdPng (`false` -> `true`)
      const patchRes = await patchEvidenceRoute(
        buildRequest(`/api/v1/evidence/${createdPng.id}`, {
          method: 'PATCH',
          jar: owner.jar,
          ip: '198.51.100.77',
          body: { internalOnly: true },
        }),
        { params: { id: createdPng.id } },
      );
      expect(patchRes.status).toBe(200);
      const { evidence: toggledPng } = (await patchRes.json()) as {
        evidence: { id: string; internalOnly: boolean };
      };
      expect(toggledPng.internalOnly).toBe(true);

      // 6. Download via authorized route -> 60s presigned GET with Content-Disposition: attachment
      const downloadRes = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${createdPng.id}/download`, {
          jar: owner.jar,
          ip: '198.51.100.77',
        }),
        { params: { id: createdPng.id } },
      );
      expect(downloadRes.status).toBe(200);
      const downloadPayload = (await downloadRes.json()) as {
        downloadUrl: string;
        fileName: string;
        contentType: string;
        expiresInSeconds: number;
      };
      expect(downloadPayload.expiresInSeconds).toBe(60);
      expect(downloadPayload.fileName).toBe('csp-headers.png');
      expect(downloadPayload.contentType).toBe('image/png');
      expect(downloadPayload.downloadUrl).toContain('X-Amz-Expires=60');

      const signedGetRes = await fetch(downloadPayload.downloadUrl);
      expect(signedGetRes.status).toBe(200);
      expect(signedGetRes.headers.get('content-disposition')).toBe(
        'attachment; filename="csp-headers.png"',
      );
      expect(signedGetRes.headers.get('content-type')).toBe('image/png');
      const downloadedBytes = new Uint8Array(await signedGetRes.arrayBuffer());
      expect(Buffer.from(downloadedBytes).equals(Buffer.from(VALID_PNG_BYTES))).toBe(true);

      // 7. Verify DB `ActivityLog` stores `ipHash` for forensics, while `/api/v1/audits/:id/activity` strips `ipHash`!
      const rawDbLogs = await getRepositories().activity.list(owner.orgId, {
        auditId,
        limit: 50,
      });
      const rawUploadLog = rawDbLogs.find((l) => l.action === ActivityAction.EVIDENCE_UPLOADED)!;
      expect(rawUploadLog).toBeDefined();
      expect((rawUploadLog.meta as Record<string, unknown>)['ipHash']).toMatch(/^[0-9a-f]{16}$/);

      const activityApiRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditId}/activity`, { jar: owner.jar }),
        { params: { id: auditId } },
      );
      expect(activityApiRes.status).toBe(200);
      const { entries: activityFeed } = (await activityApiRes.json()) as {
        entries: ReadonlyArray<{ action: string; meta: Record<string, unknown> }>;
      };
      expect(activityFeed.map((e) => e.action)).toEqual(
        expect.arrayContaining([
          ActivityAction.EVIDENCE_UPLOADED,
          ActivityAction.EVIDENCE_UPDATED,
          ActivityAction.EVIDENCE_DOWNLOADED,
        ]),
      );
      for (const entry of activityFeed) {
        expect(Object.hasOwn(entry.meta, 'ipHash')).toBe(false);
        expect(JSON.stringify(entry.meta)).not.toContain('ipHash');
      }
    });

    it('rejects an .png upload that is really HTML, purges the unconfirmed object from S3, and rejects size/SHA-256/extension mismatches (PLAN 4.4 Verify)', async () => {
      const owner = await createOwnerWithMfa('ev-magic');
      const { auditId, firstItem } = await bootstrapAuditFromWebTemplate(owner);

      // Disallowed `.html` extension rejected at presign (422)
      const htmlExtRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditId,
            auditItemId: firstItem.id,
            fileName: 'exploit.html',
            contentType: 'text/html',
            size: 32,
            sha256: 'a'.repeat(64),
          },
        }),
      );
      expect(htmlExtRes.status).toBe(422);

      // PLAN 4.4 Verify: `.png` with `image/png` whose uploaded bytes are actually HTML -> rejected at confirm (422) & deleted from S3!
      const fakePngHtmlBytes = new TextEncoder().encode(
        '<!DOCTYPE html><html><body><script>alert(document.domain)</script></body></html>',
      );
      const fakePresignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditId,
            auditItemId: firstItem.id,
            fileName: 'disguised.png',
            contentType: 'image/png',
            size: fakePngHtmlBytes.byteLength,
            sha256: sha256Hex(fakePngHtmlBytes),
          },
        }),
      );
      expect(fakePresignRes.status).toBe(200);
      const fakePresigned = (await fakePresignRes.json()) as {
        uploadUrl: string;
        uploadHeaders: Record<string, string>;
        uploadToken: string;
      };

      const decodedToken = verifyEvidenceUploadToken(fakePresigned.uploadToken);
      const putFakeRes = await fetch(fakePresigned.uploadUrl, {
        method: 'PUT',
        headers: fakePresigned.uploadHeaders,
        body: fakePngHtmlBytes,
      });
      expect(putFakeRes.status).toBe(200);
      expect(s3Server.hasObject(decodedToken.storageKey)).toBe(true);

      const confirmFakeRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          body: { uploadToken: fakePresigned.uploadToken },
        }),
      );
      expect(confirmFakeRes.status).toBe(422);
      const fakeErrJson = (await confirmFakeRes.json()) as {
        error: { code: string; message: string; fields?: Record<string, string> };
      };
      expect(fakeErrJson.error.code).toBe('VALIDATION_ERROR');
      expect(fakeErrJson.error.message).toMatch(/PNG magic-byte/i);

      // Unconfirmed HTML payload was purged from private S3 storage!
      expect(s3Server.hasObject(decodedToken.storageKey)).toBe(false);

      // Confirming when object was never uploaded -> 422
      const unuploadedPresignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditId,
            fileName: 'missing.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
          },
        }),
      );
      const unuploaded = (await unuploadedPresignRes.json()) as { uploadToken: string };
      const confirmMissingRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          body: { uploadToken: unuploaded.uploadToken },
        }),
      );
      expect(confirmMissingRes.status).toBe(422);

      // SHA-256 mismatch -> 422 & purged from S3
      const wrongHashPresignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditId,
            fileName: 'tampered.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: 'f'.repeat(64),
          },
        }),
      );
      const wrongHashPresigned = (await wrongHashPresignRes.json()) as {
        uploadUrl: string;
        uploadHeaders: Record<string, string>;
        uploadToken: string;
      };
      await fetch(wrongHashPresigned.uploadUrl, {
        method: 'PUT',
        headers: wrongHashPresigned.uploadHeaders,
        body: VALID_PNG_BYTES,
      });
      const wrongHashConfirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          body: { uploadToken: wrongHashPresigned.uploadToken },
        }),
      );
      expect(wrongHashConfirmRes.status).toBe(422);
      expect(
        s3Server.hasObject(verifyEvidenceUploadToken(wrongHashPresigned.uploadToken).storageKey),
      ).toBe(false);
    });

    it('enforces 401/403/404/409 RBAC, MFA, and tenant isolation — viewer cannot download internal evidence (404) (PLAN 4.4 Verify)', async () => {
      const ownerA = await createOwnerWithMfa('ev-rbac-a');
      const ownerNoMfa = await createOwnerWithoutMfa('ev-nomfa');
      const ownerB = await createOwnerWithMfa('ev-rbac-b');

      const auditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'ev-aud');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'ev-view');

      const { auditId: auditAId, firstItem: itemA } = await bootstrapAuditFromWebTemplate(ownerA);
      const { auditId: auditA2Id, firstItem: itemA2 } = await bootstrapAuditFromWebTemplate(ownerA);

      // Upload an internalOnly PNG on Audit A
      const presignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditId: auditAId,
            auditItemId: itemA.id,
            fileName: 'internal-exploit-trace.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
            internalOnly: true,
          },
        }),
      );
      const presigned = (await presignRes.json()) as {
        uploadUrl: string;
        uploadHeaders: Record<string, string>;
        uploadToken: string;
      };
      await fetch(presigned.uploadUrl, {
        method: 'PUT',
        headers: presigned.uploadHeaders,
        body: VALID_PNG_BYTES,
      });
      const confirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: ownerA.jar,
          body: { uploadToken: presigned.uploadToken },
        }),
      );
      expect(confirmRes.status).toBe(201);
      const { evidence: internalEv } = (await confirmRes.json()) as {
        evidence: { id: string; internalOnly: boolean };
      };
      expect(internalEv.internalOnly).toBe(true);

      // 1. Unauthenticated -> 401
      expect(
        (
          await presignEvidenceRoute(
            buildRequest('/api/v1/evidence/presign', { method: 'POST', body: {} }),
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await downloadEvidenceRoute(buildRequest(`/api/v1/evidence/${internalEv.id}/download`), {
            params: { id: internalEv.id },
          })
        ).status,
      ).toBe(401);

      // 2. Owner without MFA -> 403 MFA_REQUIRED
      const noMfaDownload = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${internalEv.id}/download`, { jar: ownerNoMfa.jar }),
        { params: { id: internalEv.id } },
      );
      expect(noMfaDownload.status).toBe(403);
      expect(((await noMfaDownload.json()) as { error: { code: string } }).error.code).toBe(
        'MFA_REQUIRED',
      );

      // 3. VIEWER cannot upload (403) and CANNOT download internal evidence (404!) — both in DRAFT and PUBLISHED!
      const viewerPresign = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: viewerA.jar,
          body: {
            auditId: auditAId,
            fileName: 'viewer.png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
          },
        }),
      );
      expect(viewerPresign.status).toBe(403);

      const viewerDraftDownload = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${internalEv.id}/download`, { jar: viewerA.jar }),
        { params: { id: internalEv.id } },
      );
      expect(viewerDraftDownload.status).toBe(404);

      const viewerPatch = await patchEvidenceRoute(
        buildRequest(`/api/v1/evidence/${internalEv.id}`, {
          method: 'PATCH',
          jar: viewerA.jar,
          body: { internalOnly: false },
        }),
        { params: { id: internalEv.id } },
      );
      expect(viewerPatch.status).toBe(404);

      // 4. Unassigned AUDITOR -> 403; once assigned -> 200 download!
      const unassignedDownload = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${internalEv.id}/download`, { jar: auditorA.jar }),
        { params: { id: internalEv.id } },
      );
      expect(unassignedDownload.status).toBe(403);

      await getRepositories().audits.setAssignees(ownerA.orgId, auditAId, [auditorA.userId]);
      const assignedDownload = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${internalEv.id}/download`, { jar: auditorA.jar }),
        { params: { id: internalEv.id } },
      );
      expect(assignedDownload.status).toBe(200);

      // 5. Wrong-audit auditItemId -> 404; Cross-org Owner B -> 404 on every resource!
      const wrongAuditItemPresign = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditId: auditAId,
            auditItemId: itemA2.id,
            fileName: 'wrong-item.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
          },
        }),
      );
      expect(wrongAuditItemPresign.status).toBe(404);
      expect(auditA2Id).not.toBe(auditAId);

      expect(
        (
          await listAuditEvidenceRoute(
            buildRequest(`/api/v1/audits/${auditAId}/evidence`, { jar: ownerB.jar }),
            { params: { id: auditAId } },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await downloadEvidenceRoute(
            buildRequest(`/api/v1/evidence/${internalEv.id}/download`, { jar: ownerB.jar }),
            { params: { id: internalEv.id } },
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await patchEvidenceRoute(
            buildRequest(`/api/v1/evidence/${internalEv.id}`, {
              method: 'PATCH',
              jar: ownerB.jar,
              body: { internalOnly: false },
            }),
            { params: { id: internalEv.id } },
          )
        ).status,
      ).toBe(404);

      // 6. Transition Audit A to PUBLISHED: Viewer STILL gets 404 on internal evidence, and uploads/edits get 409 CONFLICT!
      await getRepositories().audits.update(ownerA.orgId, auditAId, {
        status: AuditStatus.PUBLISHED,
        publishedAt: new Date(),
      });

      const viewerPublishedInternalDownload = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${internalEv.id}/download`, { jar: viewerA.jar }),
        { params: { id: internalEv.id } },
      );
      expect(viewerPublishedInternalDownload.status).toBe(404);

      const frozenPatch = await patchEvidenceRoute(
        buildRequest(`/api/v1/evidence/${internalEv.id}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          body: { internalOnly: false },
        }),
        { params: { id: internalEv.id } },
      );
      expect(frozenPatch.status).toBe(409);

      const frozenPresign = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditId: auditAId,
            fileName: 'late.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: sha256Hex(VALID_PNG_BYTES),
          },
        }),
      );
      expect(frozenPresign.status).toBe(409);
    });

    it('prevents post-confirm overwrite via the presigned upload URL by promoting verified staging bytes to an immutable final key with If-None-Match: *', async () => {
      const owner = await createOwnerWithMfa('ev-immutable');
      const { auditId, firstItem } = await bootstrapAuditFromWebTemplate(owner);

      const pngSha256 = sha256Hex(VALID_PNG_BYTES);
      const presignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditId,
            auditItemId: firstItem.id,
            fileName: 'immutable-proof.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: pngSha256,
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

      const decodedToken = verifyEvidenceUploadToken(presigned.uploadToken);
      const stagingKey = decodedToken.storageKey;
      const finalKey = deriveFinalEvidenceStorageKey({
        orgId: owner.orgId,
        auditId,
        stagingKey,
      });
      expect(stagingKey.startsWith(`uploads/orgs/${owner.orgId}/audits/${auditId}/`)).toBe(true);
      expect(finalKey.startsWith(`orgs/${owner.orgId}/audits/${auditId}/evidence/`)).toBe(true);
      expect(finalKey).not.toBe(stagingKey);

      // 1. Upload valid PNG to presigned staging URL
      const initialPutRes = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: VALID_PNG_BYTES,
      });
      expect(initialPutRes.status).toBe(200);
      expect(s3Server.hasObject(stagingKey)).toBe(true);
      expect(s3Server.hasObject(finalKey)).toBe(false);

      // 2. Confirm -> promotes verified bytes to finalKey and purges stagingKey
      const confirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          body: { uploadToken: presigned.uploadToken },
        }),
      );
      expect(confirmRes.status).toBe(201);
      const { evidence: confirmed } = (await confirmRes.json()) as {
        evidence: { id: string; sha256: string };
      };
      expect(confirmed.sha256).toBe(pngSha256);
      expect(s3Server.hasObject(stagingKey)).toBe(false);
      expect(s3Server.hasObject(finalKey)).toBe(true);

      const persistedRow = await getRepositories().evidence.getById(owner.orgId, confirmed.id);
      expect(persistedRow.storageKey).toBe(finalKey);

      // 3. Attacker re-PUTs HTML bytes to the still-unexpired presigned upload URL
      const swappedHtmlBytes = new TextEncoder().encode('<html><script>alert(1)</script></html>');
      const swapPutRes = await fetch(presigned.uploadUrl, {
        method: 'PUT',
        headers: presigned.uploadHeaders,
        body: swappedHtmlBytes,
      });
      expect(swapPutRes.status).toBe(200);

      // 4. Download serves the immutable finalKey bytes — equal to the original PNG and matching stored sha256!
      const downloadRes = await downloadEvidenceRoute(
        buildRequest(`/api/v1/evidence/${confirmed.id}/download`, { jar: owner.jar }),
        { params: { id: confirmed.id } },
      );
      expect(downloadRes.status).toBe(200);
      const { downloadUrl } = (await downloadRes.json()) as { downloadUrl: string };
      const servedRes = await fetch(downloadUrl);
      expect(servedRes.status).toBe(200);
      const servedBytes = new Uint8Array(await servedRes.arrayBuffer());
      expect(Buffer.from(servedBytes).equals(Buffer.from(VALID_PNG_BYTES))).toBe(true);
      expect(sha256Hex(servedBytes)).toBe(confirmed.sha256);

      // 5. Confirming the same token a second time returns 409 CONFLICT and cleans up the re-uploaded staging object
      const secondConfirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          body: { uploadToken: presigned.uploadToken },
        }),
      );
      expect(secondConfirmRes.status).toBe(409);
      expect(s3Server.hasObject(stagingKey)).toBe(false);

      // 6. Storage-level 412 PreconditionFailed (when finalKey already exists in S3) is also mapped to 409 CONFLICT
      const racePresignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar: owner.jar,
          body: {
            auditId,
            auditItemId: firstItem.id,
            fileName: 'race-check.png',
            contentType: 'image/png',
            size: VALID_PNG_BYTES.byteLength,
            sha256: pngSha256,
          },
        }),
      );
      const racePresigned = (await racePresignRes.json()) as {
        uploadUrl: string;
        uploadHeaders: Record<string, string>;
        uploadToken: string;
      };
      const raceToken = verifyEvidenceUploadToken(racePresigned.uploadToken);
      const raceFinalKey = deriveFinalEvidenceStorageKey({
        orgId: owner.orgId,
        auditId,
        stagingKey: raceToken.storageKey,
      });

      await fetch(racePresigned.uploadUrl, {
        method: 'PUT',
        headers: racePresigned.uploadHeaders,
        body: VALID_PNG_BYTES,
      });
      s3Server.putRawObjectForTesting(raceFinalKey, VALID_PNG_BYTES, 'image/png');

      const raceConfirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar: owner.jar,
          body: { uploadToken: racePresigned.uploadToken },
        }),
      );
      expect(raceConfirmRes.status).toBe(409);
      expect(s3Server.hasObject(raceToken.storageKey)).toBe(false);
    });
  },
);
