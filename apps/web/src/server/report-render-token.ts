import 'server-only';

import { createHmac, timingSafeEqual } from 'node:crypto';

import { env } from '../env';

const RENDER_TOKEN_PURPOSE = 'report-html-render' as const;
const DEFAULT_RENDER_TOKEN_TTL_MS = 60_000;

interface ReportRenderTokenPayload {
  readonly v: 1;
  readonly purpose: typeof RENDER_TOKEN_PURPOSE;
  readonly orgId: string;
  readonly reportId: string;
  readonly exp: number;
}

function computeTokenMac(encodedPayload: string, secret: string): Buffer {
  return createHmac('sha256', secret)
    .update(`auditdeck:${RENDER_TOKEN_PURPOSE}:${encodedPayload}`, 'utf8')
    .digest();
}

/**
 * Signs a short-lived (60 s default) HMAC-SHA256 capability token authorizing headless
 * Chromium to fetch `/api/v1/reports/:id/html` for one exact `(orgId, reportId)` pair.
 */
export function signReportRenderToken(options: {
  readonly orgId: string;
  readonly reportId: string;
  readonly ttlMs?: number;
  readonly now?: Date;
  readonly secret?: string;
}): string {
  const orgId = options.orgId.trim();
  const reportId = options.reportId.trim();
  if (orgId.length === 0 || reportId.length === 0) {
    throw new Error('signReportRenderToken requires non-empty orgId and reportId');
  }
  const nowMs = (options.now ?? new Date()).getTime();
  const ttlMs = options.ttlMs ?? DEFAULT_RENDER_TOKEN_TTL_MS;
  const payload: ReportRenderTokenPayload = {
    v: 1,
    purpose: RENDER_TOKEN_PURPOSE,
    orgId,
    reportId,
    exp: nowMs + ttlMs,
  };

  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const mac = computeTokenMac(encodedPayload, options.secret ?? env.BETTER_AUTH_SECRET);
  return `${encodedPayload}.${mac.toString('base64url')}`;
}

/**
 * Verifies a `renderToken` query parameter in constant time, enforcing exact `expectedReportId`
 * binding and expiration. Returns `{ orgId, reportId }` when valid or `null` otherwise.
 */
export function verifyReportRenderToken(options: {
  readonly token: string | null | undefined;
  readonly expectedReportId: string;
  readonly now?: Date;
  readonly secret?: string;
}): { readonly orgId: string; readonly reportId: string } | null {
  if (!options.token || typeof options.token !== 'string') {
    return null;
  }
  const trimmed = options.token.trim();
  const dotIndex = trimmed.indexOf('.');
  if (dotIndex <= 0 || dotIndex !== trimmed.lastIndexOf('.') || dotIndex >= trimmed.length - 1) {
    return null;
  }

  const encodedPayload = trimmed.slice(0, dotIndex);
  const encodedMac = trimmed.slice(dotIndex + 1);

  let providedMac: Buffer;
  try {
    providedMac = Buffer.from(encodedMac, 'base64url');
  } catch {
    return null;
  }

  const expectedMac = computeTokenMac(encodedPayload, options.secret ?? env.BETTER_AUTH_SECRET);
  if (providedMac.byteLength !== expectedMac.byteLength) {
    return null;
  }
  if (!timingSafeEqual(providedMac, expectedMac)) {
    return null;
  }

  let parsed: unknown;
  try {
    const jsonText = Buffer.from(encodedPayload, 'base64url').toString('utf8');
    parsed = JSON.parse(jsonText) as unknown;
  } catch {
    return null;
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return null;
  }

  const record = parsed as Record<string, unknown>;
  const nowMs = (options.now ?? new Date()).getTime();
  if (
    record['v'] !== 1 ||
    record['purpose'] !== RENDER_TOKEN_PURPOSE ||
    typeof record['orgId'] !== 'string' ||
    record['orgId'].trim().length === 0 ||
    typeof record['reportId'] !== 'string' ||
    record['reportId'] !== options.expectedReportId ||
    typeof record['exp'] !== 'number' ||
    !Number.isFinite(record['exp']) ||
    record['exp'] <= nowMs
  ) {
    return null;
  }

  return {
    orgId: record['orgId'].trim(),
    reportId: record['reportId'],
  };
}
