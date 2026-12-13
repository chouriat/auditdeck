import { createHash } from 'node:crypto';

import { beforeAll, describe, expect, it } from 'vitest';

import {
  buildEvidenceUploadStagingKey,
  deriveFinalEvidenceStorageKey,
  signEvidenceUploadToken,
  verifyEvidenceUploadToken,
} from '../src/server/services/evidence';
import {
  buildS3ObjectTarget,
  createPresignedGetObjectUrl,
  createPresignedPutObjectUrl,
  deleteStoredObjectBestEffort,
  getStoredObjectBounded,
  putStoredObject,
} from '../src/server/storage/s3';

describe('AWS SigV4 S3 presigning, bounded reader, and upload token HMAC (PLAN 4.4 / NFR-1)', () => {
  beforeAll(() => {
    process.env.APP_NAME ??= 'AuditDeck';
    process.env.APP_URL ??= 'http://127.0.0.1:3000';
    process.env.BETTER_AUTH_URL ??= 'http://127.0.0.1:3000';
    process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
    process.env.DATABASE_URL ??= 'postgresql://postgres@127.0.0.1:5432/auditdeck';
    process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
    process.env.S3_REGION ??= 'us-east-1';
    process.env.S3_BUCKET ??= 'evidence';
    process.env.S3_ACCESS_KEY_ID ??= 'AKIAEXAMPLE123456';
    process.env.S3_SECRET_ACCESS_KEY ??= 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY';
    process.env.S3_FORCE_PATH_STYLE ??= 'true';
    process.env.SMTP_HOST ??= '127.0.0.1';
    process.env.SMTP_PORT ??= '1025';
    process.env.EMAIL_FROM ??= 'noreply@example.test';
  });

  it('builds deterministic SigV4 presigned PUT and 60s attachment presigned GET URLs for path-style and virtual-hosted buckets', () => {
    const fixedDate = new Date('2026-12-13T18:00:00.000Z');

    const pathTarget = buildS3ObjectTarget(
      {
        endpoint: 'http://127.0.0.1:9000',
        region: 'us-east-1',
        bucket: 'evidence',
        accessKeyId: 'AKIAEXAMPLE123456',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
        forcePathStyle: true,
      },
      'orgs/org_1/audits/aud_1/evidence/uuid_1/headers.png',
    );
    expect(pathTarget).toEqual({
      origin: 'http://127.0.0.1:9000',
      host: '127.0.0.1:9000',
      canonicalUri: '/evidence/orgs/org_1/audits/aud_1/evidence/uuid_1/headers.png',
    });

    const virtualTarget = buildS3ObjectTarget(
      {
        endpoint: 'https://s3.eu-west-1.amazonaws.com',
        region: 'eu-west-1',
        bucket: 'auditdeck-evidence',
        accessKeyId: 'AKIAEXAMPLE123456',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
        forcePathStyle: false,
      },
      'orgs/org_1/audits/aud_1/evidence/uuid_1/headers.png',
    );
    expect(virtualTarget).toEqual({
      origin: 'https://auditdeck-evidence.s3.eu-west-1.amazonaws.com',
      host: 'auditdeck-evidence.s3.eu-west-1.amazonaws.com',
      canonicalUri: '/orgs/org_1/audits/aud_1/evidence/uuid_1/headers.png',
    });

    const putSigned = createPresignedPutObjectUrl({
      storageKey: 'orgs/org_1/audits/aud_1/evidence/uuid_1/headers.png',
      contentType: 'image/png',
      now: fixedDate,
    });
    expect(putSigned.expiresInSeconds).toBe(300);
    expect(putSigned.headers).toEqual({ 'Content-Type': 'image/png' });
    expect(putSigned.url).toContain('X-Amz-Algorithm=AWS4-HMAC-SHA256');
    expect(putSigned.url).toContain('X-Amz-SignedHeaders=content-type%3Bhost');
    expect(putSigned.url).toMatch(/&X-Amz-Signature=[0-9a-f]{64}$/);

    const getSigned = createPresignedGetObjectUrl({
      storageKey: 'orgs/org_1/audits/aud_1/evidence/uuid_1/headers.png',
      responseContentDisposition: 'attachment; filename="headers.png"',
      responseContentType: 'image/png',
      now: fixedDate,
    });
    expect(getSigned.expiresInSeconds).toBe(60);
    expect(getSigned.url).toContain('X-Amz-Expires=60');
    expect(getSigned.url).toContain(
      'response-content-disposition=attachment%3B%20filename%3D%22headers.png%22',
    );
    expect(getSigned.url).toContain('response-content-type=image%2Fpng');
    expect(getSigned.url).toMatch(/&X-Amz-Signature=[0-9a-f]{64}$/);
  });

  it('aborts streaming oversized S3 objects beyond maxBytes and handles 404 + cleanup DELETE cleanly', async () => {
    const notFound = await getStoredObjectBounded('orgs/o/missing.png', 1024, {
      fetchImpl: async () => new Response('Not found', { status: 404 }),
    });
    expect(notFound).toEqual({ status: 'not_found' });

    const oversizedHeader = await getStoredObjectBounded('orgs/o/big.png', 100, {
      fetchImpl: async () =>
        new Response(new Uint8Array(150), {
          status: 200,
          headers: { 'Content-Length': '150' },
        }),
    });
    expect(oversizedHeader).toEqual({ status: 'too_large' });

    // Stream without Content-Length that exceeds maxBytes mid-stream
    const oversizedStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(60));
        controller.enqueue(new Uint8Array(60));
        controller.close();
      },
    });
    const oversizedChunked = await getStoredObjectBounded('orgs/o/chunked.png', 100, {
      fetchImpl: async () => new Response(oversizedStream, { status: 200 }),
    });
    expect(oversizedChunked).toEqual({ status: 'too_large' });

    let deleteMethodCalled = '';
    await deleteStoredObjectBestEffort('orgs/o/bad.png', {
      fetchImpl: async (_url, init) => {
        deleteMethodCalled = init?.method ?? '';
        return new Response(null, { status: 204 });
      },
    });
    expect(deleteMethodCalled).toBe('DELETE');
  });

  it('signs and verifies HMAC upload tokens and rejects tampered or expired tokens', () => {
    const now = 1_800_000_000_000;
    const token = signEvidenceUploadToken({
      v: 1,
      orgId: 'org_abc',
      auditId: 'aud_xyz',
      auditItemId: 'item_1',
      findingId: null,
      storageKey: 'orgs/org_abc/audits/aud_xyz/evidence/u1/proof.png',
      fileName: 'proof.png',
      canonicalContentType: 'image/png',
      size: 67,
      sha256: 'a'.repeat(64),
      internalOnly: true,
      uploadedById: 'usr_1',
      exp: now + 60_000,
    });

    const verified = verifyEvidenceUploadToken(token, now + 5_000);
    expect(verified.orgId).toBe('org_abc');
    expect(verified.internalOnly).toBe(true);

    // Expired token -> 422
    expect(() => verifyEvidenceUploadToken(token, now + 60_001)).toThrow(/expired/i);

    // Tampered signature -> 422
    const tampered = `${token.slice(0, -2)}zz`;
    expect(() => verifyEvidenceUploadToken(tampered, now + 1_000)).toThrow(/signature/i);
  });

  it('signs putStoredObject with real payload SHA-256 + If-None-Match: *, maps 412/409 to already_exists, and derives deterministic final keys from staging keys', async () => {
    const stagingKey = buildEvidenceUploadStagingKey({
      orgId: 'org_abc',
      auditId: 'aud_xyz',
      objectId: 'uuid_42',
      storageSafeFileName: 'proof.png',
    });
    expect(stagingKey).toBe('uploads/orgs/org_abc/audits/aud_xyz/uuid_42/proof.png');

    const finalKey = deriveFinalEvidenceStorageKey({
      orgId: 'org_abc',
      auditId: 'aud_xyz',
      stagingKey,
    });
    expect(finalKey).toBe('orgs/org_abc/audits/aud_xyz/evidence/uuid_42/proof.png');

    expect(() =>
      deriveFinalEvidenceStorageKey({
        orgId: 'org_abc',
        auditId: 'aud_xyz',
        stagingKey: 'orgs/org_abc/audits/aud_xyz/evidence/uuid_42/proof.png',
      }),
    ).toThrow(/staging key/i);

    const payload = new TextEncoder().encode('verified-evidence-payload');
    const payloadSha256 = createHash('sha256').update(payload).digest('hex');
    let capturedHeaders: Record<string, string> = {};

    const created = await putStoredObject({
      storageKey: finalKey,
      bytes: payload,
      contentType: 'text/plain',
      sha256Hex: payloadSha256,
      config: {
        fetchImpl: async (_url, init) => {
          capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
          return new Response(null, { status: 200 });
        },
      },
    });
    expect(created).toEqual({ status: 'created' });
    expect(capturedHeaders['If-None-Match']).toBe('*');
    expect(capturedHeaders['x-amz-content-sha256']).toBe(payloadSha256);
    expect(capturedHeaders['Authorization']).toContain(
      'SignedHeaders=content-type;host;if-none-match;x-amz-content-sha256;x-amz-date',
    );

    const preconditionFailed = await putStoredObject({
      storageKey: finalKey,
      bytes: payload,
      contentType: 'text/plain',
      sha256Hex: payloadSha256,
      config: {
        fetchImpl: async () => new Response('<Error/>', { status: 412 }),
      },
    });
    expect(preconditionFailed).toEqual({ status: 'already_exists' });
  });
});
