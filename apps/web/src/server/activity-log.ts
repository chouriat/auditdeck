import 'server-only';

import { createHmac, timingSafeEqual } from 'node:crypto';

import {
  ActivityEntityType,
  type ActivityActionName,
  type ActivityEntityTypeName,
} from '@auditdeck/core';
import {
  findUserOrgScopeByEmail,
  findUserOrgScopeByVerificationIdentifier,
  getRepositories,
  listOrganizationIdsForUser,
} from '@auditdeck/db';

import { env } from '../env';
import { BETTER_AUTH_COOKIE_PREFIX } from './security-headers';

const SENSITIVE_META_KEY_PATTERN =
  /password|secret|token|backup|recovery|totp|otp|cookie|authorization|rawip|ipaddress|email/i;

export interface SecurityLogger {
  warn(event: string, meta: Readonly<Record<string, unknown>>): void;
  error(event: string, meta: Readonly<Record<string, unknown>>): void;
}

const defaultSecurityLogger: SecurityLogger = {
  warn(event, meta) {
    console.warn(JSON.stringify({ level: 'warn', event, ...meta }));
  },
  error(event, meta) {
    console.error(JSON.stringify({ level: 'error', event, ...meta }));
  },
};

let activeSecurityLogger: SecurityLogger = defaultSecurityLogger;

export function getSecurityLogger(): SecurityLogger {
  return activeSecurityLogger;
}

export function setSecurityLoggerForTesting(logger: SecurityLogger | null): void {
  activeSecurityLogger = logger ?? defaultSecurityLogger;
}

/**
 * Computes a keyed HMAC-SHA256 digest (16 hex chars) so emails and client IPs in security logs
 * and `ActivityLog.meta` can be correlated during incident triage without storing PII or secrets.
 */
export function hashForSecurityLog(rawValue: string): string {
  return createHmac('sha256', env.BETTER_AUTH_SECRET)
    .update(rawValue.trim())
    .digest('hex')
    .slice(0, 16);
}

export function sanitizeActivityMeta(
  rawMeta: Readonly<Record<string, unknown>> | undefined,
  clientIp?: string | null,
): Record<string, unknown> | undefined {
  const sanitized: Record<string, unknown> = {};

  if (clientIp && clientIp.trim().length > 0 && clientIp !== 'unknown') {
    sanitized['ipHash'] = hashForSecurityLog(clientIp);
  }

  if (rawMeta) {
    for (const [key, value] of Object.entries(rawMeta)) {
      if (SENSITIVE_META_KEY_PATTERN.test(key) && key !== 'ipHash' && key !== 'emailHash') {
        continue;
      }
      if (value === undefined) {
        continue;
      }
      if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
        const nested = sanitizeActivityMeta(value as Record<string, unknown>);
        if (nested && Object.keys(nested).length > 0) {
          sanitized[key] = nested;
        }
      } else {
        sanitized[key] = value;
      }
    }
  }

  return Object.keys(sanitized).length > 0 ? sanitized : undefined;
}

export interface RecordOrgActivityOptions {
  readonly orgId: string;
  readonly actorId?: string | null;
  readonly action: ActivityActionName;
  readonly entityType: ActivityEntityTypeName;
  readonly entityId: string;
  readonly clientIp?: string | null;
  readonly meta?: Readonly<Record<string, unknown>>;
}

/**
 * Append-only `ActivityLog` writer for a single organization (SPEC §7.3, FR-36, NFR-1 & PLAN 2.4).
 * Failures are caught and reported to `SecurityLogger` so an audit-log glitch never aborts the
 * caller's auth or domain request.
 */
export async function recordOrgActivity(options: RecordOrgActivityOptions): Promise<void> {
  try {
    const cleanMeta = sanitizeActivityMeta(options.meta, options.clientIp);
    await getRepositories().activity.record(options.orgId, {
      actorId: options.actorId ?? null,
      action: options.action,
      entityType: options.entityType,
      entityId: options.entityId,
      ...(cleanMeta !== undefined ? { meta: cleanMeta } : {}),
    });
  } catch (err) {
    getSecurityLogger().error('activity_log.write_failed', {
      action: options.action,
      entityType: options.entityType,
      errorName: err instanceof Error ? err.name : 'UnknownError',
    });
  }
}

export interface RecordUserAuthActivityOptions {
  readonly userId: string;
  readonly orgIds?: readonly string[];
  readonly action: ActivityActionName;
  readonly clientIp?: string | null;
  readonly meta?: Readonly<Record<string, unknown>>;
}

/**
 * Records a user-level auth event (`login`, `logout`, `mfa.*`, `password_reset.*`, `rate_limited`)
 * in **every organization the user belongs to** so each organization's Owner has visibility.
 */
export async function recordUserAuthActivity(
  options: RecordUserAuthActivityOptions,
): Promise<void> {
  try {
    const orgIds = options.orgIds ?? (await listOrganizationIdsForUser(options.userId));
    const uniqueOrgIds = [...new Set(orgIds)];
    for (const orgId of uniqueOrgIds) {
      await recordOrgActivity({
        orgId,
        actorId: options.userId,
        action: options.action,
        entityType: ActivityEntityType.USER,
        entityId: options.userId,
        clientIp: options.clientIp,
        meta: options.meta,
      });
    }
  } catch (err) {
    getSecurityLogger().error('activity_log.user_fanout_failed', {
      action: options.action,
      errorName: err instanceof Error ? err.name : 'UnknownError',
    });
  }
}

/**
 * Records a pre-session failed login or rate-limit hit:
 * - If `email` resolves to an existing user with memberships, writes to every org the user belongs to.
 * - Otherwise (unknown email or anonymous IP throttle), writes a structured warning to `SecurityLogger`
 *   using **hashed** email and IP digests only (never raw email or raw IP).
 */
export async function recordAccountOrAnonymousSecurityEvent(options: {
  readonly email: string | null;
  readonly action: ActivityActionName;
  readonly clientIp: string;
  readonly meta?: Readonly<Record<string, unknown>>;
}): Promise<void> {
  try {
    const normalizedEmail = options.email?.trim().toLowerCase() ?? '';
    if (normalizedEmail.length > 0) {
      const scope = await findUserOrgScopeByEmail(normalizedEmail);
      if (scope && scope.orgIds.length > 0) {
        await recordUserAuthActivity({
          userId: scope.userId,
          orgIds: scope.orgIds,
          action: options.action,
          clientIp: options.clientIp,
          meta: options.meta,
        });
        return;
      }
    }

    const safeMeta = sanitizeActivityMeta(options.meta, options.clientIp) ?? {};
    getSecurityLogger().warn(options.action, {
      ...(normalizedEmail.length > 0 ? { emailHash: hashForSecurityLog(normalizedEmail) } : {}),
      ...safeMeta,
    });
  } catch (err) {
    getSecurityLogger().error('activity_log.security_event_failed', {
      action: options.action,
      errorName: err instanceof Error ? err.name : 'UnknownError',
    });
  }
}

/**
 * Records `auth.password_reset.requested` in each org of an existing user when `email` matches
 * an account; silently no-ops for unknown emails.
 */
export async function recordKnownUserEventByEmail(options: {
  readonly email: string | null;
  readonly action: ActivityActionName;
  readonly clientIp: string;
  readonly meta?: Readonly<Record<string, unknown>>;
}): Promise<void> {
  try {
    const normalizedEmail = options.email?.trim().toLowerCase() ?? '';
    if (normalizedEmail.length === 0) {
      return;
    }
    const scope = await findUserOrgScopeByEmail(normalizedEmail);
    if (scope && scope.orgIds.length > 0) {
      await recordUserAuthActivity({
        userId: scope.userId,
        orgIds: scope.orgIds,
        action: options.action,
        clientIp: options.clientIp,
        meta: options.meta,
      });
    }
  } catch (err) {
    getSecurityLogger().error('activity_log.known_user_event_failed', {
      action: options.action,
      errorName: err instanceof Error ? err.name : 'UnknownError',
    });
  }
}

/**
 * Verifies the HMAC-SHA256 signature on Better Auth's `better-auth.two_factor` challenge cookie
 * and returns the underlying `2fa-<id>` verification identifier when authentic.
 */
export function extractVerifiedTwoFactorIdentifier(
  cookieHeader: string | null | undefined,
  secret: string = env.BETTER_AUTH_SECRET,
  cookiePrefix: string = BETTER_AUTH_COOKIE_PREFIX,
): string | null {
  if (!cookieHeader || cookieHeader.trim().length === 0) {
    return null;
  }

  const twoFactorCookie = `${cookiePrefix}.two_factor`;
  const secureTwoFactorCookie = `__Secure-${twoFactorCookie}`;

  for (const rawPair of cookieHeader.split(';')) {
    const eqIndex = rawPair.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const rawName = rawPair.slice(0, eqIndex).trim();
    if (rawName !== twoFactorCookie && rawName !== secureTwoFactorCookie) {
      continue;
    }

    let decoded: string;
    try {
      decoded = decodeURIComponent(rawPair.slice(eqIndex + 1).trim());
    } catch {
      return null;
    }

    const lastDot = decoded.lastIndexOf('.');
    if (lastDot <= 0) {
      return null;
    }

    const valuePart = decoded.slice(0, lastDot);
    const sigPart = decoded.slice(lastDot + 1);
    const expectedSig = createHmac('sha256', secret).update(valuePart).digest('base64');

    const sigBuf = Buffer.from(sigPart, 'utf8');
    const expectedBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expectedBuf.length || !timingSafeEqual(sigBuf, expectedBuf)) {
      return null;
    }
    return valuePart;
  }

  return null;
}

/**
 * Records a second-factor event (`auth.mfa.challenge_failed` or `auth.rate_limited`) by resolving
 * the user from an active session `userId` or from the verified `better-auth.two_factor` cookie.
 */
export async function recordTwoFactorChallengeEvent(options: {
  readonly sessionUserId?: string | null;
  readonly cookieHeader: string | null;
  readonly action: ActivityActionName;
  readonly clientIp: string;
  readonly meta?: Readonly<Record<string, unknown>>;
}): Promise<void> {
  try {
    if (options.sessionUserId) {
      await recordUserAuthActivity({
        userId: options.sessionUserId,
        action: options.action,
        clientIp: options.clientIp,
        meta: options.meta,
      });
      return;
    }

    const identifier = extractVerifiedTwoFactorIdentifier(options.cookieHeader);
    if (identifier) {
      const scope = await findUserOrgScopeByVerificationIdentifier(identifier);
      if (scope && scope.orgIds.length > 0) {
        await recordUserAuthActivity({
          userId: scope.userId,
          orgIds: scope.orgIds,
          action: options.action,
          clientIp: options.clientIp,
          meta: options.meta,
        });
        return;
      }
    }

    const safeMeta = sanitizeActivityMeta(options.meta, options.clientIp) ?? {};
    getSecurityLogger().warn(options.action, safeMeta);
  } catch (err) {
    getSecurityLogger().error('activity_log.two_factor_event_failed', {
      action: options.action,
      errorName: err instanceof Error ? err.name : 'UnknownError',
    });
  }
}
