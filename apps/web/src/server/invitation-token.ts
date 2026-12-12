import 'server-only';

import { createHmac, timingSafeEqual } from 'node:crypto';

import { env } from '../env';

const INVITE_TOKEN_VERSION = 'v1';
const SAFE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export interface InvitationTokenPayload {
  readonly orgId: string;
  readonly invitationId: string;
}

function computeInvitationSignature(orgId: string, invitationId: string, secret: string): string {
  return createHmac('sha256', secret)
    .update(`invite:${INVITE_TOKEN_VERSION}:${orgId}:${invitationId}`)
    .digest('base64url');
}

/**
 * Produces an HMAC-SHA256-authenticated invitation token (`v1.<orgId>.<invitationId>.<sig>`)
 * so `GET /api/v1/org/members` can safely list `invitation.id` without exposing a usable invite
 * link, and every repository lookup remains `orgId`-first.
 */
export function signInvitationToken(
  payload: InvitationTokenPayload,
  secret: string = env.BETTER_AUTH_SECRET,
): string {
  const orgId = payload.orgId.trim();
  const invitationId = payload.invitationId.trim();
  if (!SAFE_ID_PATTERN.test(orgId) || !SAFE_ID_PATTERN.test(invitationId)) {
    throw new Error('Invalid orgId or invitationId for invitation token');
  }

  const sig = computeInvitationSignature(orgId, invitationId, secret);
  return `${INVITE_TOKEN_VERSION}.${orgId}.${invitationId}.${sig}`;
}

/**
 * Verifies the HMAC-SHA256 signature on an invitation token in constant time.
 * Returns `{ orgId, invitationId }` when authentic, or `null` on malformed/tampered tokens.
 */
export function verifyInvitationToken(
  rawToken: string | null | undefined,
  secret: string = env.BETTER_AUTH_SECRET,
): InvitationTokenPayload | null {
  if (!rawToken) {
    return null;
  }

  const trimmed = rawToken.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) {
    return null;
  }

  const [version, orgId, invitationId, providedSig] = parts;
  if (
    version !== INVITE_TOKEN_VERSION ||
    !orgId ||
    !invitationId ||
    !providedSig ||
    !SAFE_ID_PATTERN.test(orgId) ||
    !SAFE_ID_PATTERN.test(invitationId)
  ) {
    return null;
  }

  const expectedSig = computeInvitationSignature(orgId, invitationId, secret);
  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
    return null;
  }

  return { orgId, invitationId };
}
