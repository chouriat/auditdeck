import 'server-only';

import { createHash, createHmac } from 'node:crypto';

import {
  EVIDENCE_DOWNLOAD_URL_TTL_SECONDS,
  EVIDENCE_UPLOAD_URL_TTL_SECONDS,
  MAX_EVIDENCE_SIZE_BYTES,
} from '@auditdeck/core';

import { env } from '../../env';
import { getSecurityLogger } from '../activity-log';

export interface S3StorageConfig {
  readonly endpoint: string;
  readonly region: string;
  readonly bucket: string;
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly forcePathStyle: boolean;
  readonly fetchImpl?: typeof fetch;
}

const EMPTY_PAYLOAD_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

let testConfigOverride: Partial<S3StorageConfig> | null = null;

export function setEvidenceStorageConfigForTesting(
  override: Partial<S3StorageConfig> | null,
): void {
  testConfigOverride = override;
}

export function resolveS3StorageConfig(explicit?: Partial<S3StorageConfig>): S3StorageConfig {
  return {
    endpoint: explicit?.endpoint ?? testConfigOverride?.endpoint ?? env.S3_ENDPOINT,
    region: explicit?.region ?? testConfigOverride?.region ?? env.S3_REGION,
    bucket: explicit?.bucket ?? testConfigOverride?.bucket ?? env.S3_BUCKET,
    accessKeyId: explicit?.accessKeyId ?? testConfigOverride?.accessKeyId ?? env.S3_ACCESS_KEY_ID,
    secretAccessKey:
      explicit?.secretAccessKey ?? testConfigOverride?.secretAccessKey ?? env.S3_SECRET_ACCESS_KEY,
    forcePathStyle:
      explicit?.forcePathStyle ?? testConfigOverride?.forcePathStyle ?? env.S3_FORCE_PATH_STYLE,
    fetchImpl: explicit?.fetchImpl ?? testConfigOverride?.fetchImpl ?? fetch,
  };
}

export function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

export function deriveAwsSigV4SigningKey(
  secretAccessKey: string,
  dateStamp: string,
  region: string,
  service: string = 's3',
): Buffer {
  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  return hmacSha256(kService, 'aws4_request');
}

export function formatAmzDate(now: Date = new Date()): {
  readonly amzDate: string;
  readonly dateStamp: string;
} {
  const isoCompact = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  return {
    amzDate: isoCompact,
    dateStamp: isoCompact.slice(0, 8),
  };
}

function isIpLiteralHostname(hostname: string): boolean {
  return (
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':') || hostname.startsWith('[')
  );
}

export function buildS3ObjectTarget(
  config: S3StorageConfig,
  storageKey: string,
): {
  readonly origin: string;
  readonly host: string;
  readonly canonicalUri: string;
} {
  const parsed = new URL(config.endpoint);
  const basePath = parsed.pathname.replace(/\/+$/, '');
  const cleanKey = storageKey.replace(/^\/+/, '');
  const encodedKeyPath = cleanKey
    .split('/')
    .filter((segment) => segment.length > 0)
    .map(encodeRfc3986)
    .join('/');

  const useVirtualHost = !config.forcePathStyle && !isIpLiteralHostname(parsed.hostname);
  if (useVirtualHost) {
    const virtualHost = `${config.bucket}.${parsed.host}`;
    return {
      origin: `${parsed.protocol}//${virtualHost}`,
      host: virtualHost,
      canonicalUri: `${basePath}/${encodedKeyPath}`,
    };
  }

  return {
    origin: `${parsed.protocol}//${parsed.host}`,
    host: parsed.host,
    canonicalUri: `${basePath}/${encodeRfc3986(config.bucket)}/${encodedKeyPath}`,
  };
}

export function buildCanonicalQueryString(
  params: ReadonlyArray<readonly [string, string]>,
): string {
  const encodedPairs = params.map(
    ([key, value]) => [encodeRfc3986(key), encodeRfc3986(value)] as const,
  );

  encodedPairs.sort((a, b) => {
    if (a[0] < b[0]) {
      return -1;
    }
    if (a[0] > b[0]) {
      return 1;
    }
    if (a[1] < b[1]) {
      return -1;
    }
    if (a[1] > b[1]) {
      return 1;
    }
    return 0;
  });

  return encodedPairs.map(([k, v]) => `${k}=${v}`).join('&');
}

export function createPresignedPutObjectUrl(options: {
  readonly storageKey: string;
  readonly contentType: string;
  readonly expiresInSeconds?: number;
  readonly now?: Date;
  readonly config?: Partial<S3StorageConfig>;
}): {
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly expiresInSeconds: number;
} {
  const cfg = resolveS3StorageConfig(options.config);
  const expiresInSeconds = options.expiresInSeconds ?? EVIDENCE_UPLOAD_URL_TTL_SECONDS;
  const cleanContentType = options.contentType.trim();
  const { amzDate, dateStamp } = formatAmzDate(options.now);
  const target = buildS3ObjectTarget(cfg, options.storageKey);
  const credentialScope = `${dateStamp}/${cfg.region}/s3/aws4_request`;

  const queryParams: ReadonlyArray<readonly [string, string]> = [
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${cfg.accessKeyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(expiresInSeconds)],
    ['X-Amz-SignedHeaders', 'content-type;host'],
  ];

  const canonicalQuery = buildCanonicalQueryString(queryParams);
  const canonicalHeaders = `content-type:${cleanContentType}\nhost:${target.host}\n`;
  const canonicalRequest = [
    'PUT',
    target.canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    'content-type;host',
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const signingKey = deriveAwsSigV4SigningKey(cfg.secretAccessKey, dateStamp, cfg.region, 's3');
  const signature = createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

  return {
    url: `${target.origin}${target.canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`,
    headers: Object.freeze({
      'Content-Type': cleanContentType,
    }),
    expiresInSeconds,
  };
}

export function createPresignedGetObjectUrl(options: {
  readonly storageKey: string;
  readonly responseContentDisposition: string;
  readonly responseContentType: string;
  readonly expiresInSeconds?: number;
  readonly now?: Date;
  readonly config?: Partial<S3StorageConfig>;
}): {
  readonly url: string;
  readonly expiresInSeconds: number;
} {
  const cfg = resolveS3StorageConfig(options.config);
  const expiresInSeconds = options.expiresInSeconds ?? EVIDENCE_DOWNLOAD_URL_TTL_SECONDS;
  const { amzDate, dateStamp } = formatAmzDate(options.now);
  const target = buildS3ObjectTarget(cfg, options.storageKey);
  const credentialScope = `${dateStamp}/${cfg.region}/s3/aws4_request`;

  const queryParams: ReadonlyArray<readonly [string, string]> = [
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${cfg.accessKeyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(expiresInSeconds)],
    ['X-Amz-SignedHeaders', 'host'],
    ['response-content-disposition', options.responseContentDisposition],
    ['response-content-type', options.responseContentType],
  ];

  const canonicalQuery = buildCanonicalQueryString(queryParams);
  const canonicalHeaders = `host:${target.host}\n`;
  const canonicalRequest = [
    'GET',
    target.canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    'host',
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const signingKey = deriveAwsSigV4SigningKey(cfg.secretAccessKey, dateStamp, cfg.region, 's3');
  const signature = createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

  return {
    url: `${target.origin}${target.canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`,
    expiresInSeconds,
  };
}

function buildSignedServerHeaders(
  method: 'GET' | 'DELETE',
  target: { readonly host: string; readonly canonicalUri: string },
  cfg: S3StorageConfig,
  now: Date = new Date(),
): Record<string, string> {
  const { amzDate, dateStamp } = formatAmzDate(now);
  const credentialScope = `${dateStamp}/${cfg.region}/s3/aws4_request`;
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
  const canonicalHeaders = [
    `host:${target.host}`,
    `x-amz-content-sha256:${EMPTY_PAYLOAD_SHA256}`,
    `x-amz-date:${amzDate}`,
  ].join('\n');

  const canonicalRequest = [
    method,
    target.canonicalUri,
    '',
    `${canonicalHeaders}\n`,
    signedHeaders,
    EMPTY_PAYLOAD_SHA256,
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const signingKey = deriveAwsSigV4SigningKey(cfg.secretAccessKey, dateStamp, cfg.region, 's3');
  const signature = createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

  return {
    Authorization: `AWS4-HMAC-SHA256 Credential=${cfg.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    'x-amz-content-sha256': EMPTY_PAYLOAD_SHA256,
    'x-amz-date': amzDate,
  };
}

export type PutStoredObjectResult =
  { readonly status: 'created' } | { readonly status: 'already_exists' };

/**
 * Writes verified evidence bytes from server memory to the immutable final S3 key, signing the
 * exact payload SHA-256 (`x-amz-content-sha256` != `UNSIGNED-PAYLOAD`) and sending
 * `If-None-Match: *` so an existing final object can never be overwritten (HTTP 412 / 409).
 */
export async function putStoredObject(options: {
  readonly storageKey: string;
  readonly bytes: Uint8Array;
  readonly contentType: string;
  readonly sha256Hex: string;
  readonly ifNoneMatchStar?: boolean;
  readonly now?: Date;
  readonly config?: Partial<S3StorageConfig>;
}): Promise<PutStoredObjectResult> {
  const cfg = resolveS3StorageConfig(options.config);
  const cleanContentType = options.contentType.trim();
  const cleanSha256 = options.sha256Hex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanSha256)) {
    throw new Error('putStoredObject requires a 64-character lowercase hex SHA-256 digest');
  }

  const requireIfNoneMatch = options.ifNoneMatchStar !== false;
  const { amzDate, dateStamp } = formatAmzDate(options.now);
  const target = buildS3ObjectTarget(cfg, options.storageKey);
  const credentialScope = `${dateStamp}/${cfg.region}/s3/aws4_request`;

  const signedHeaders = requireIfNoneMatch
    ? 'content-type;host;if-none-match;x-amz-content-sha256;x-amz-date'
    : 'content-type;host;x-amz-content-sha256;x-amz-date';

  const canonicalHeaderLines = [
    `content-type:${cleanContentType}`,
    `host:${target.host}`,
    ...(requireIfNoneMatch ? ['if-none-match:*'] : []),
    `x-amz-content-sha256:${cleanSha256}`,
    `x-amz-date:${amzDate}`,
  ];

  const canonicalRequest = [
    'PUT',
    target.canonicalUri,
    '',
    `${canonicalHeaderLines.join('\n')}\n`,
    signedHeaders,
    cleanSha256,
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const signingKey = deriveAwsSigV4SigningKey(cfg.secretAccessKey, dateStamp, cfg.region, 's3');
  const signature = createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

  const headers: Record<string, string> = {
    Authorization: `AWS4-HMAC-SHA256 Credential=${cfg.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    'Content-Type': cleanContentType,
    ...(requireIfNoneMatch ? { 'If-None-Match': '*' } : {}),
    'x-amz-content-sha256': cleanSha256,
    'x-amz-date': amzDate,
  };

  const fetchImpl = cfg.fetchImpl ?? fetch;
  const bodyBytes = new Uint8Array(options.bytes);

  const response = await fetchImpl(`${target.origin}${target.canonicalUri}`, {
    method: 'PUT',
    headers,
    body: bodyBytes,
    signal: AbortSignal.timeout(15_000),
  });
  await response.body?.cancel();

  if (response.status === 412 || response.status === 409) {
    return { status: 'already_exists' };
  }

  if (!response.ok) {
    getSecurityLogger().error('s3.put_object_failed', {
      status: response.status,
    });
    throw new Error(`Object storage PUT failed with status ${response.status}`);
  }

  return { status: 'created' };
}

export type StoredObjectReadResult =
  | {
      readonly status: 'ok';
      readonly bytes: Uint8Array;
      readonly contentType: string | null;
    }
  | { readonly status: 'not_found' }
  | { readonly status: 'too_large' };

/**
 * Streams an uploaded S3 object into memory up to `maxBytes` (`25 MB`), aborting immediately
 * if `Content-Length` or the streamed byte count exceeds `maxBytes` so an oversized upload
 * cannot exhaust server memory during `POST /api/v1/evidence/confirm`.
 */
export async function getStoredObjectBounded(
  storageKey: string,
  maxBytes: number = MAX_EVIDENCE_SIZE_BYTES,
  config?: Partial<S3StorageConfig>,
): Promise<StoredObjectReadResult> {
  const cfg = resolveS3StorageConfig(config);
  const target = buildS3ObjectTarget(cfg, storageKey);
  const headers = buildSignedServerHeaders('GET', target, cfg);
  const fetchImpl = cfg.fetchImpl ?? fetch;

  const response = await fetchImpl(`${target.origin}${target.canonicalUri}`, {
    method: 'GET',
    headers,
    signal: AbortSignal.timeout(15_000),
  });

  if (response.status === 404) {
    await response.body?.cancel();
    return { status: 'not_found' };
  }

  if (!response.ok) {
    await response.body?.cancel();
    getSecurityLogger().error('s3.get_object_failed', {
      status: response.status,
    });
    throw new Error(`Object storage GET failed with status ${response.status}`);
  }

  const rawContentLength = response.headers.get('content-length');
  if (rawContentLength !== null) {
    const parsedLength = Number.parseInt(rawContentLength, 10);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      await response.body?.cancel();
      return { status: 'too_large' };
    }
  }

  if (!response.body) {
    return {
      status: 'ok',
      bytes: new Uint8Array(0),
      contentType: response.headers.get('content-type'),
    };
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value && value.byteLength > 0) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel();
          return { status: 'too_large' };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return {
    status: 'ok',
    bytes: combined,
    contentType: response.headers.get('content-type'),
  };
}

/**
 * Best-effort S3 object deletion used when `POST /api/v1/evidence/confirm` rejects an uploaded
 * file (size mismatch, SHA-256 mismatch, or magic-byte spoofing) so unconfirmed files do not
 * remain in private bucket storage.
 */
export async function deleteStoredObjectBestEffort(
  storageKey: string,
  config?: Partial<S3StorageConfig>,
): Promise<void> {
  try {
    const cfg = resolveS3StorageConfig(config);
    const target = buildS3ObjectTarget(cfg, storageKey);
    const headers = buildSignedServerHeaders('DELETE', target, cfg);
    const fetchImpl = cfg.fetchImpl ?? fetch;

    const response = await fetchImpl(`${target.origin}${target.canonicalUri}`, {
      method: 'DELETE',
      headers,
      signal: AbortSignal.timeout(10_000),
    });
    await response.body?.cancel();
  } catch (err) {
    getSecurityLogger().warn('s3.cleanup_delete_failed', {
      errorName: err instanceof Error ? err.name : 'UnknownError',
    });
  }
}
