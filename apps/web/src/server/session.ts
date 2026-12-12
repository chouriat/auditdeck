import 'server-only';

import { headers as nextHeaders } from 'next/headers';
import { redirect } from 'next/navigation';

import { LEAD_ONLY_ROLES, type Role } from '@auditdeck/core';
import {
  bootstrapOrganizationForNewUser,
  resolveAuthenticatedActor,
  type AuthActorMembership,
  type AuthActorOrganization,
  type AuthActorUser,
} from '@auditdeck/db';

import { getAuth } from './auth';

export interface AuthenticatedActor {
  readonly user: AuthActorUser;
  readonly organization: AuthActorOrganization;
  readonly membership: AuthActorMembership;
  readonly sessionToken: string;
}

/**
 * Mandatory MFA policy (FR-2 & PLAN 2.3):
 * `OWNER` and `LEAD_AUDITOR` accounts MUST have TOTP MFA enabled before accessing
 * workspace pages or `/api/v1/*` endpoints.
 */
export function isRoleRequiringMfa(role: Role): boolean {
  return LEAD_ONLY_ROLES.includes(role);
}

export function isMfaSetupRequired(actor: AuthenticatedActor): boolean {
  return isRoleRequiringMfa(actor.membership.role) && !actor.user.mfaEnabled;
}

/**
 * Resolves the authenticated `User` + active `Organization` + `Membership` from incoming
 * request headers (supporting both web session cookies and `Authorization: Bearer` tokens).
 */
export async function resolveRequestActor(
  requestHeaders: Headers,
): Promise<AuthenticatedActor | null> {
  const rawCookie = requestHeaders.get('cookie')?.trim();
  const rawAuthHeader = requestHeaders.get('authorization')?.trim();
  if ((!rawCookie || rawCookie.length === 0) && (!rawAuthHeader || rawAuthHeader.length === 0)) {
    return null;
  }

  const sessionResult = await getAuth().api.getSession({
    headers: requestHeaders,
  });
  if (!sessionResult?.session || !sessionResult.user) {
    return null;
  }

  const activeOrganizationId = (
    sessionResult.session as { readonly activeOrganizationId?: string | null }
  ).activeOrganizationId;

  const resolved = await resolveAuthenticatedActor({
    userId: sessionResult.user.id,
    activeOrganizationId,
    sessionToken: sessionResult.session.token,
  });
  if (!resolved) {
    return null;
  }

  if (!resolved.organization || !resolved.membership) {
    const bootstrapped = await bootstrapOrganizationForNewUser({
      userId: resolved.user.id,
      userName: resolved.user.name,
    });
    return {
      user: resolved.user,
      organization: bootstrapped.organization,
      membership: bootstrapped.membership,
      sessionToken: sessionResult.session.token,
    };
  }

  return {
    user: resolved.user,
    organization: resolved.organization,
    membership: resolved.membership,
    sessionToken: sessionResult.session.token,
  };
}

/**
 * Reads the current request's authenticated actor inside a Next.js Server Component.
 */
export async function getPageSession(): Promise<AuthenticatedActor | null> {
  const reqHeaders = await nextHeaders();
  return resolveRequestActor(reqHeaders);
}

/**
 * Server Component page guard:
 * - Redirects unauthenticated visitors to `/sign-in`
 * - Redirects `OWNER` and `LEAD_AUDITOR` users without MFA enabled to `/mfa/setup` (PLAN 2.3)
 */
export async function requirePageSession(options?: {
  readonly allowWithoutMfa?: boolean;
}): Promise<AuthenticatedActor> {
  const actor = await getPageSession();
  if (!actor) {
    redirect('/sign-in');
  }
  if (!options?.allowWithoutMfa && isMfaSetupRequired(actor)) {
    redirect('/mfa/setup');
  }
  return actor;
}
