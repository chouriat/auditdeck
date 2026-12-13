import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import http from 'node:http';

export interface S3TestServerOptions {
  readonly port?: number;
  readonly host?: string;
  readonly region?: string;
  readonly bucket?: string;
  readonly accessKeyId?: string;
  readonly secretAccessKey?: string;
  /** When true (default in E2E), reuses an already-running external MinIO/Silo server on `port`. */
  readonly reuseExternalIfListening?: boolean;
}

export interface RunningS3TestServer {
  readonly endpoint: string;
  readonly port: number;
  readonly isExternal: boolean;
  hasObject(storageKey: string, bucket?: string): boolean;
  putRawObjectForTesting(
    storageKey: string,
    bytes: Uint8Array,
    contentType?: string,
    bucket?: string,
  ): void;
  close(): Promise<void>;
}

interface StoredTestObject {
  readonly bytes: Buffer;
  readonly contentType: string;
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

function deriveSigningKey(secretAccessKey: string, dateStamp: string, region: string): Buffer {
  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, 's3');
  return hmacSha256(kService, 'aws4_request');
}

function parseAmzDateToEpochMs(amzDate: string): number | null {
  const match = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(amzDate);
  if (!match) {
    return null;
  }
  const iso = `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}.000Z`;
  const parsed = Date.parse(iso);
  return Number.isNaN(parsed) ? null : parsed;
}

function buildCanonicalQueryExcludingSignature(rawQuery: string): {
  readonly params: Map<string, string>;
  readonly canonicalQuery: string;
} {
  const params = new Map<string, string>();
  const pairsForSigning: Array<readonly [string, string]> = [];

  if (rawQuery.length > 0) {
    for (const part of rawQuery.split('&')) {
      if (part.length === 0) {
        continue;
      }
      const eqIdx = part.indexOf('=');
      const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
      const rawVal = eqIdx >= 0 ? part.slice(eqIdx + 1) : '';
      const decodedKey = decodeURIComponent(rawKey);
      const decodedVal = decodeURIComponent(rawVal);
      params.set(decodedKey, decodedVal);

      if (decodedKey !== 'X-Amz-Signature') {
        pairsForSigning.push([encodeRfc3986(decodedKey), encodeRfc3986(decodedVal)]);
      }
    }
  }

  pairsForSigning.sort((a, b) => {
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

  return {
    params,
    canonicalQuery: pairsForSigning.map(([k, v]) => `${k}=${v}`).join('&'),
  };
}

function verifyRequestSigV4(options: {
  readonly req: http.IncomingMessage;
  readonly canonicalUri: string;
  readonly rawQuery: string;
  readonly bodyBytes: Buffer;
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly region: string;
}):
  | { readonly ok: true; readonly queryParams: Map<string, string> }
  | { readonly ok: false; readonly reason: string } {
  const method = (options.req.method ?? 'GET').toUpperCase();
  const { params, canonicalQuery } = buildCanonicalQueryExcludingSignature(options.rawQuery);

  const authHeader = options.req.headers['authorization'];
  if (typeof authHeader === 'string' && authHeader.startsWith('AWS4-HMAC-SHA256 ')) {
    const credMatch = /Credential=([^,\s]+)/.exec(authHeader);
    const signedHeadersMatch = /SignedHeaders=([^,\s]+)/.exec(authHeader);
    const sigMatch = /Signature=([0-9a-f]{64})/i.exec(authHeader);
    const amzDate = String(options.req.headers['x-amz-date'] ?? '');
    const contentSha256 = String(options.req.headers['x-amz-content-sha256'] ?? '');

    if (!credMatch || !signedHeadersMatch || !sigMatch || !amzDate || !contentSha256) {
      return { ok: false, reason: 'Missing SigV4 authorization header fields' };
    }

    const dateStamp = amzDate.slice(0, 8);
    const expectedScope = `${dateStamp}/${options.region}/s3/aws4_request`;
    if (credMatch[1] !== `${options.accessKeyId}/${expectedScope}`) {
      return { ok: false, reason: 'Invalid credential scope in Authorization header' };
    }

    if (contentSha256 !== 'UNSIGNED-PAYLOAD' && contentSha256 !== sha256Hex(options.bodyBytes)) {
      return { ok: false, reason: 'Body SHA-256 mismatch' };
    }

    const signedHeaderNames = signedHeadersMatch[1]!.split(';');
    const canonicalHeaderLines: string[] = [];
    for (const hName of signedHeaderNames) {
      const val = options.req.headers[hName.toLowerCase()];
      const strVal = Array.isArray(val) ? val.join(',') : (val ?? '');
      canonicalHeaderLines.push(`${hName.toLowerCase()}:${strVal.trim()}`);
    }

    const canonicalRequest = [
      method,
      options.canonicalUri,
      canonicalQuery,
      `${canonicalHeaderLines.join('\n')}\n`,
      signedHeaderNames.join(';'),
      contentSha256,
    ].join('\n');

    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      expectedScope,
      sha256Hex(canonicalRequest),
    ].join('\n');

    const signingKey = deriveSigningKey(options.secretAccessKey, dateStamp, options.region);
    const expectedSig = createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

    const providedBuf = Buffer.from(sigMatch[1]!.toLowerCase(), 'utf8');
    const expectedBuf = Buffer.from(expectedSig.toLowerCase(), 'utf8');
    if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
      return { ok: false, reason: 'Authorization SignatureDoesNotMatch' };
    }

    return { ok: true, queryParams: params };
  }

  // Query-string presigned URL verification
  const algorithm = params.get('X-Amz-Algorithm');
  const credential = params.get('X-Amz-Credential');
  const amzDate = params.get('X-Amz-Date');
  const expiresRaw = params.get('X-Amz-Expires');
  const signedHeadersRaw = params.get('X-Amz-SignedHeaders');
  const providedSig = params.get('X-Amz-Signature');

  if (
    algorithm !== 'AWS4-HMAC-SHA256' ||
    !credential ||
    !amzDate ||
    !expiresRaw ||
    !signedHeadersRaw ||
    !providedSig
  ) {
    return { ok: false, reason: 'Missing presigned query parameters' };
  }

  const dateStamp = amzDate.slice(0, 8);
  const expectedScope = `${dateStamp}/${options.region}/s3/aws4_request`;
  if (credential !== `${options.accessKeyId}/${expectedScope}`) {
    return { ok: false, reason: 'Presigned credential mismatch' };
  }

  const signedAtMs = parseAmzDateToEpochMs(amzDate);
  const expiresSeconds = Number.parseInt(expiresRaw, 10);
  if (signedAtMs === null || !Number.isFinite(expiresSeconds) || expiresSeconds <= 0) {
    return { ok: false, reason: 'Invalid X-Amz-Date or X-Amz-Expires' };
  }
  if (Date.now() > signedAtMs + expiresSeconds * 1_000) {
    return { ok: false, reason: 'Presigned URL has expired' };
  }

  const signedHeaderNames = signedHeadersRaw.split(';');
  const canonicalHeaderLines: string[] = [];
  for (const hName of signedHeaderNames) {
    const val = options.req.headers[hName.toLowerCase()];
    const strVal = Array.isArray(val) ? val.join(',') : (val ?? '');
    canonicalHeaderLines.push(`${hName.toLowerCase()}:${strVal.trim()}`);
  }

  const canonicalRequest = [
    method,
    options.canonicalUri,
    canonicalQuery,
    `${canonicalHeaderLines.join('\n')}\n`,
    signedHeaderNames.join(';'),
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    expectedScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const signingKey = deriveSigningKey(options.secretAccessKey, dateStamp, options.region);
  const expectedSig = createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

  const providedBuf = Buffer.from(providedSig.toLowerCase(), 'utf8');
  const expectedBuf = Buffer.from(expectedSig.toLowerCase(), 'utf8');
  if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
    return { ok: false, reason: 'Presigned SignatureDoesNotMatch' };
  }

  return { ok: true, queryParams: params };
}

async function isExternalMinioAvailable(host: string, port: number): Promise<boolean> {
  if (port <= 0) {
    return false;
  }
  try {
    const res = await fetch(`http://${host}:${port}/minio/health/live`, {
      signal: AbortSignal.timeout(1_200),
    });
    return res.ok;
  } catch {
    return false;
  }
}

function setCorsHeaders(req: http.IncomingMessage, res: http.ServerResponse): void {
  const origin = req.headers['origin'];
  const requestedHeaders = req.headers['access-control-request-headers'];
  res.setHeader('Access-Control-Allow-Origin', typeof origin === 'string' ? origin : '*');
  res.setHeader('Vary', 'Origin, Access-Control-Request-Headers');
  res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, PUT, DELETE, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    typeof requestedHeaders === 'string' && requestedHeaders.trim().length > 0
      ? requestedHeaders
      : 'Content-Type, Authorization, X-Amz-Date, X-Amz-Content-Sha256',
  );
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
  res.setHeader('Access-Control-Expose-Headers', 'ETag, Content-Length, Content-Type');
}

/**
 * Starts an in-memory S3-compatible HTTP object server with real AWS Signature V4 verification
 * (presigned query URLs + server `Authorization` headers + CORS + `response-content-disposition`).
 *
 * When `reuseExternalIfListening` is `true` and an external MinIO/Silo container is already
 * listening on `127.0.0.1:9000`, delegates cleanly to that container.
 */
export async function startS3TestServer(
  options?: S3TestServerOptions,
): Promise<RunningS3TestServer> {
  const host = options?.host ?? '127.0.0.1';
  const defaultEndpointUrl = process.env.S3_ENDPOINT ?? 'http://127.0.0.1:9000';
  const parsedDefaultPort = Number.parseInt(new URL(defaultEndpointUrl).port || '9000', 10);
  const requestedPort = options?.port ?? parsedDefaultPort;
  const region = options?.region ?? process.env.S3_REGION ?? 'us-east-1';
  const defaultBucket = options?.bucket ?? process.env.S3_BUCKET ?? 'evidence';
  const accessKeyId = options?.accessKeyId ?? process.env.S3_ACCESS_KEY_ID ?? 'ci_s3_test_key';
  const secretAccessKey =
    options?.secretAccessKey ?? process.env.S3_SECRET_ACCESS_KEY ?? 'ci_s3_test_secret';
  const reuseExternal = options?.reuseExternalIfListening ?? true;

  if (reuseExternal && requestedPort > 0 && (await isExternalMinioAvailable(host, requestedPort))) {
    return {
      endpoint: `http://${host}:${requestedPort}`,
      port: requestedPort,
      isExternal: true,
      hasObject() {
        return true;
      },
      putRawObjectForTesting() {
        throw new Error('putRawObjectForTesting is only supported on the in-memory S3 test server');
      },
      async close() {
        // External MinIO/Silo container stays running across tests.
      },
    };
  }

  const objects = new Map<string, StoredTestObject>();

  function mapKey(bucket: string, storageKey: string): string {
    return `${bucket}::${storageKey.replace(/^\/+/, '')}`;
  }

  const server = http.createServer((req, res) => {
    setCorsHeaders(req, res);

    const method = (req.method ?? 'GET').toUpperCase();
    if (method === 'OPTIONS') {
      res.statusCode = 204;
      res.end();
      return;
    }

    const rawUrl = req.url ?? '/';
    const qIdx = rawUrl.indexOf('?');
    const canonicalUri = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const rawQuery = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : '';

    if (canonicalUri === '/minio/health/live') {
      res.statusCode = 200;
      res.end('OK');
      return;
    }

    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });

    req.on('end', () => {
      const bodyBytes = Buffer.concat(chunks);
      const verified = verifyRequestSigV4({
        req,
        canonicalUri,
        rawQuery,
        bodyBytes,
        accessKeyId,
        secretAccessKey,
        region,
      });

      if (!verified.ok) {
        res.statusCode = 403;
        res.setHeader('Content-Type', 'application/xml');
        res.end(`<Error><Code>AccessDenied</Code><Message>${verified.reason}</Message></Error>`);
        return;
      }

      const trimmedPath = canonicalUri.replace(/^\/+/, '');
      const firstSlash = trimmedPath.indexOf('/');
      if (firstSlash <= 0) {
        res.statusCode = 404;
        res.end();
        return;
      }

      const bucket = decodeURIComponent(trimmedPath.slice(0, firstSlash));
      const objectKey = trimmedPath
        .slice(firstSlash + 1)
        .split('/')
        .map(decodeURIComponent)
        .join('/');
      const composite = mapKey(bucket, objectKey);

      if (method === 'PUT') {
        const ifNoneMatch = req.headers['if-none-match'];
        if (
          typeof ifNoneMatch === 'string' &&
          ifNoneMatch.trim() === '*' &&
          objects.has(composite)
        ) {
          res.statusCode = 412;
          res.setHeader('Content-Type', 'application/xml');
          res.end('<Error><Code>PreconditionFailed</Code></Error>');
          return;
        }

        const contentTypeHeader = req.headers['content-type'];
        const contentType =
          typeof contentTypeHeader === 'string' && contentTypeHeader.trim().length > 0
            ? contentTypeHeader.trim()
            : 'application/octet-stream';
        objects.set(composite, {
          bytes: bodyBytes,
          contentType,
        });
        res.statusCode = 200;
        res.setHeader('ETag', `"${sha256Hex(bodyBytes).slice(0, 32)}"`);
        res.end();
        return;
      }

      if (method === 'GET' || method === 'HEAD') {
        const stored = objects.get(composite);
        if (!stored) {
          res.statusCode = 404;
          res.setHeader('Content-Type', 'application/xml');
          res.end('<Error><Code>NoSuchKey</Code></Error>');
          return;
        }

        const overrideType = verified.queryParams.get('response-content-type');
        const overrideDisposition = verified.queryParams.get('response-content-disposition');

        res.statusCode = 200;
        res.setHeader('Content-Type', overrideType || stored.contentType);
        res.setHeader('Content-Length', String(stored.bytes.byteLength));
        res.setHeader('X-Content-Type-Options', 'nosniff');
        if (overrideDisposition) {
          res.setHeader('Content-Disposition', overrideDisposition);
        }
        res.setHeader('ETag', `"${sha256Hex(stored.bytes).slice(0, 32)}"`);

        if (method === 'HEAD') {
          res.end();
        } else {
          res.end(stored.bytes);
        }
        return;
      }

      if (method === 'DELETE') {
        objects.delete(composite);
        res.statusCode = 204;
        res.end();
        return;
      }

      res.statusCode = 405;
      res.end();
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const address = server.address();
  const actualPort = typeof address === 'object' && address !== null ? address.port : requestedPort;

  return {
    endpoint: `http://${host}:${actualPort}`,
    port: actualPort,
    isExternal: false,
    hasObject(storageKey: string, bucket: string = defaultBucket) {
      return objects.has(mapKey(bucket, storageKey));
    },
    putRawObjectForTesting(
      storageKey: string,
      bytes: Uint8Array,
      contentType: string = 'application/octet-stream',
      bucket: string = defaultBucket,
    ) {
      objects.set(mapKey(bucket, storageKey), {
        bytes: Buffer.from(bytes),
        contentType,
      });
    },
    async close() {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    },
  };
}
