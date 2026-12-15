import { randomBytes } from 'node:crypto';

import { prismaAdapter } from 'better-auth/adapters/prisma';

import { OrgSettingsSchema, type OrgSettings, type Role } from '@auditdeck/core';

import { getSharedPrismaHandle } from './client.js';
import { NotFoundError, RepositoryValidationError } from './errors.js';
import {
  isPrismaErrorWithCode,
  requireId,
  requireOrgId,
  toInputJson,
} from './repositories/_guards.js';

import type { DBAdapterInstance } from 'better-auth';

export interface AuthActorUser {
  readonly id: string;
  readonly email: string;
  readonly name: string;
  readonly mfaEnabled: boolean;
  readonly createdAt: Date;
}

export interface AuthActorOrganization {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly settings: OrgSettings;
  readonly createdAt: Date;
}

export interface AuthActorMembership {
  readonly id: string;
  readonly orgId: string;
  readonly userId: string;
  readonly role: Role;
  readonly createdAt: Date;
}

export interface ResolvedAuthenticatedActor {
  readonly user: AuthActorUser;
  readonly organization: AuthActorOrganization | null;
  readonly membership: AuthActorMembership | null;
}

export interface BootstrapUserOrgInput {
  readonly userId: string;
  readonly userName: string;
  readonly organizationName?: string | undefined;
}

export interface BootstrapUserOrgResult {
  readonly organization: AuthActorOrganization;
  readonly membership: AuthActorMembership;
  readonly created: boolean;
}

function parseOrgSettingsOrDefault(raw: unknown): OrgSettings {
  const parsed = OrgSettingsSchema.safeParse(raw);
  if (parsed.success) {
    return parsed.data;
  }
  return OrgSettingsSchema.parse({});
}

export function slugifyOrganizationName(rawName: string): string {
  const slug = rawName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48)
    .replace(/-+$/g, '');
  return slug.length > 0 ? slug : 'workspace';
}

function randomSlugSuffix(): string {
  return randomBytes(4).toString('hex').slice(0, 6);
}

/**
 * Returns Better Auth's Prisma database adapter bound to the internal `@auditdeck/db`
 * `PrismaClient` singleton without exposing raw `PrismaClient` outside `@auditdeck/db` (SPEC §7.2).
 */
export function getBetterAuthDatabaseAdapter(): DBAdapterInstance {
  const { prisma } = getSharedPrismaHandle();
  return prismaAdapter(prisma, { provider: 'postgresql' });
}

/**
 * Idempotently provisions an initial `Organization`, its `isSelf: true` `Auditee` (FR-92),
 * and an `OWNER` `Membership` for a newly signed-up user who does not yet belong to an org.
 */
export async function bootstrapOrganizationForNewUser(
  input: BootstrapUserOrgInput,
): Promise<BootstrapUserOrgResult> {
  const cleanUserId = requireId(input.userId, 'userId');
  const { prisma } = getSharedPrismaHandle();

  const fallbackName = `${input.userName.trim() || 'Audit'} Workspace`;
  const desiredOrgName = input.organizationName?.trim() || fallbackName;
  const baseSlug = slugifyOrganizationName(desiredOrgName);
  const defaultSettings = OrgSettingsSchema.parse({});

  for (let attempt = 0; attempt < 6; attempt += 1) {
    const candidateSlug = attempt === 0 ? baseSlug : `${baseSlug}-${randomSlugSuffix()}`;

    try {
      return await prisma.$transaction(async (tx) => {
        const existingUser = await tx.user.findUnique({
          where: { id: cleanUserId },
          select: { id: true },
        });
        if (!existingUser) {
          throw new NotFoundError('User not found');
        }

        const existingMembership = await tx.membership.findFirst({
          where: { userId: cleanUserId },
          include: { org: true },
          orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        });
        if (existingMembership) {
          return {
            organization: {
              id: existingMembership.org.id,
              name: existingMembership.org.name,
              slug: existingMembership.org.slug,
              settings: parseOrgSettingsOrDefault(existingMembership.org.settings),
              createdAt: existingMembership.org.createdAt,
            },
            membership: {
              id: existingMembership.id,
              orgId: existingMembership.orgId,
              userId: existingMembership.userId,
              role: existingMembership.role,
              createdAt: existingMembership.createdAt,
            },
            created: false,
          };
        }

        const slugCollision = await tx.organization.findUnique({
          where: { slug: candidateSlug },
          select: { id: true },
        });
        if (slugCollision) {
          throw Object.assign(new Error('Organization slug collision'), { code: 'SLUG_TAKEN' });
        }

        const org = await tx.organization.create({
          data: {
            name: desiredOrgName,
            slug: candidateSlug,
            settings: toInputJson(defaultSettings),
          },
        });

        await tx.auditee.create({
          data: {
            orgId: org.id,
            name: org.name,
            isSelf: true,
          },
        });

        const membership = await tx.membership.create({
          data: {
            orgId: org.id,
            userId: cleanUserId,
            role: 'OWNER',
          },
        });

        return {
          organization: {
            id: org.id,
            name: org.name,
            slug: org.slug,
            settings: defaultSettings,
            createdAt: org.createdAt,
          },
          membership: {
            id: membership.id,
            orgId: membership.orgId,
            userId: membership.userId,
            role: membership.role,
            createdAt: membership.createdAt,
          },
          created: true,
        };
      });
    } catch (err) {
      const isSlugRetry =
        (err instanceof Error && (err as { code?: string }).code === 'SLUG_TAKEN') ||
        isPrismaErrorWithCode(err, 'P2002');
      if (isSlugRetry && attempt < 5) {
        continue;
      }
      throw err;
    }
  }

  throw new Error('Failed to generate a unique organization slug');
}

/**
 * Ensures any `Organization` created via Better Auth's organization endpoints has validated
 * `OrgSettings` defaults and its required `isSelf: true` `Auditee` (FR-92 / PLAN 3.1).
 */
export async function ensureOrganizationBootstrap(orgId: string): Promise<void> {
  const cleanOrgId = requireOrgId(orgId);
  const { prisma } = getSharedPrismaHandle();

  await prisma.$transaction(async (tx) => {
    const org = await tx.organization.findUnique({
      where: { id: cleanOrgId },
    });
    if (!org) {
      throw new NotFoundError('Organization not found');
    }

    const parsedSettings = OrgSettingsSchema.safeParse(org.settings);
    if (!parsedSettings.success) {
      await tx.organization.update({
        where: { id: org.id },
        data: {
          settings: toInputJson(OrgSettingsSchema.parse({})),
        },
      });
    }

    const existingSelfAuditee = await tx.auditee.findFirst({
      where: { orgId: org.id, isSelf: true },
      select: { id: true },
    });
    if (!existingSelfAuditee) {
      await tx.auditee.create({
        data: {
          orgId: org.id,
          name: org.name,
          isSelf: true,
        },
      });
    }
  });
}

/**
 * Sets `activeOrganizationId` on a user's session after verifying the user belongs to `orgId`.
 * Throws `NotFoundError` (HTTP 404) if `orgId` does not exist or the user is not a member.
 */
export async function setSessionActiveOrganization(input: {
  readonly sessionToken: string;
  readonly userId: string;
  readonly orgId: string;
}): Promise<AuthActorOrganization> {
  const cleanOrgId = requireOrgId(input.orgId);
  const cleanUserId = requireId(input.userId, 'userId');
  const cleanToken = input.sessionToken.trim();
  if (cleanToken.length === 0) {
    throw new RepositoryValidationError('sessionToken must not be empty');
  }

  const { prisma } = getSharedPrismaHandle();
  return prisma.$transaction(async (tx) => {
    const membership = await tx.membership.findUnique({
      where: {
        orgId_userId: {
          orgId: cleanOrgId,
          userId: cleanUserId,
        },
      },
      include: { org: true },
    });
    if (!membership) {
      throw new NotFoundError('Organization not found');
    }

    await tx.session.updateMany({
      where: {
        token: cleanToken,
        userId: cleanUserId,
      },
      data: {
        activeOrganizationId: cleanOrgId,
      },
    });

    return {
      id: membership.org.id,
      name: membership.org.name,
      slug: membership.org.slug,
      settings: parseOrgSettingsOrDefault(membership.org.settings),
      createdAt: membership.org.createdAt,
    };
  });
}

/**
 * Resolves the authenticated `User`, their active `Organization`, and their `Membership` role
 * for `handler()` and server page guards.
 */
export async function resolveAuthenticatedActor(input: {
  readonly userId: string;
  readonly activeOrganizationId?: string | null | undefined;
  readonly sessionToken?: string | null | undefined;
}): Promise<ResolvedAuthenticatedActor | null> {
  const cleanUserId = input.userId.trim();
  if (cleanUserId.length === 0) {
    return null;
  }

  const { prisma } = getSharedPrismaHandle();
  const user = await prisma.user.findUnique({
    where: { id: cleanUserId },
    select: {
      id: true,
      email: true,
      name: true,
      mfaEnabled: true,
      createdAt: true,
    },
  });
  if (!user) {
    return null;
  }

  const requestedOrgId = input.activeOrganizationId?.trim();
  let membershipWithOrg =
    requestedOrgId && requestedOrgId.length > 0
      ? await prisma.membership.findUnique({
          where: {
            orgId_userId: {
              orgId: requestedOrgId,
              userId: user.id,
            },
          },
          include: { org: true },
        })
      : null;

  if (!membershipWithOrg) {
    membershipWithOrg = await prisma.membership.findFirst({
      where: { userId: user.id },
      include: { org: true },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });

    const cleanToken = input.sessionToken?.trim();
    if (membershipWithOrg && cleanToken && cleanToken.length > 0) {
      await prisma.session.updateMany({
        where: {
          token: cleanToken,
          userId: user.id,
        },
        data: {
          activeOrganizationId: membershipWithOrg.orgId,
        },
      });
    }
  }

  if (!membershipWithOrg) {
    return {
      user,
      organization: null,
      membership: null,
    };
  }

  return {
    user,
    organization: {
      id: membershipWithOrg.org.id,
      name: membershipWithOrg.org.name,
      slug: membershipWithOrg.org.slug,
      settings: parseOrgSettingsOrDefault(membershipWithOrg.org.settings),
      createdAt: membershipWithOrg.org.createdAt,
    },
    membership: {
      id: membershipWithOrg.id,
      orgId: membershipWithOrg.orgId,
      userId: membershipWithOrg.userId,
      role: membershipWithOrg.role,
      createdAt: membershipWithOrg.createdAt,
    },
  };
}

/**
 * Updates the authenticated user's own display name (`PATCH /api/v1/me`).
 */
export async function updateAuthenticatedUserProfile(input: {
  readonly userId: string;
  readonly name: string;
}): Promise<AuthActorUser> {
  const cleanUserId = requireId(input.userId, 'userId');
  const cleanName = input.name.trim();
  if (cleanName.length === 0) {
    throw new RepositoryValidationError('Name must not be empty', { name: 'Name is required' });
  }

  const { prisma } = getSharedPrismaHandle();
  const existing = await prisma.user.findUnique({
    where: { id: cleanUserId },
    select: { id: true },
  });
  if (!existing) {
    throw new NotFoundError('User not found');
  }

  return prisma.user.update({
    where: { id: cleanUserId },
    data: { name: cleanName },
    select: {
      id: true,
      email: true,
      name: true,
      mfaEnabled: true,
      createdAt: true,
    },
  });
}

export interface UserOrgScope {
  readonly userId: string;
  readonly orgIds: readonly string[];
}

/**
 * Returns every `orgId` that `userId` belongs to so user-level security events
 * (login, logout, MFA changes, password reset, rate limits) can be fanned out to
 * each organization's `ActivityLog` (SPEC NFR-1, §7.3 & PLAN 2.4).
 */
export async function listOrganizationIdsForUser(userId: string): Promise<readonly string[]> {
  const cleanUserId = userId.trim();
  if (cleanUserId.length === 0) {
    return [];
  }

  const { prisma } = getSharedPrismaHandle();
  const memberships = await prisma.membership.findMany({
    where: { userId: cleanUserId },
    select: { orgId: true },
    orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
  });
  return memberships.map((m) => m.orgId);
}

/**
 * Resolves `{ userId, orgIds }` by normalized email address for pre-session auth audit logging
 * (e.g. failed login attempts and per-account rate-limit hits). Returns `null` when unknown.
 */
export async function findUserOrgScopeByEmail(email: string): Promise<UserOrgScope | null> {
  const cleanEmail = email.trim().toLowerCase();
  if (cleanEmail.length === 0) {
    return null;
  }

  const { prisma } = getSharedPrismaHandle();
  const user = await prisma.user.findUnique({
    where: { email: cleanEmail },
    select: {
      id: true,
      memberships: {
        select: { orgId: true },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      },
    },
  });
  if (!user) {
    return null;
  }

  return {
    userId: user.id,
    orgIds: user.memberships.map((m) => m.orgId),
  };
}

/**
 * Resolves `{ userId, orgIds }` from an unexpired Better Auth `Verification` identifier
 * (e.g. `2fa-<id>` during a second-factor sign-in challenge before a session exists).
 */
export async function findUserOrgScopeByVerificationIdentifier(
  identifier: string,
): Promise<UserOrgScope | null> {
  const cleanIdentifier = identifier.trim();
  if (cleanIdentifier.length === 0) {
    return null;
  }

  const { prisma } = getSharedPrismaHandle();
  const verification = await prisma.verification.findFirst({
    where: {
      identifier: cleanIdentifier,
      expiresAt: { gt: new Date() },
    },
    select: { value: true },
  });
  if (!verification) {
    return null;
  }

  const orgIds = await listOrganizationIdsForUser(verification.value);
  return {
    userId: verification.value,
    orgIds,
  };
}

const SHARE_LINK_SHA256_REGEX = /^[0-9a-f]{64}$/i;

/**
 * Resolves `{ orgId }` from a 64-character SHA-256 `ShareLink.tokenHash` for anonymous
 * public share-link access (`/share/[token]`, `/api/v1/share/[token]`) before delegating
 * to `repos.reports.getActiveShareLinkByTokenHash(orgId, tokenHash)` so every repository
 * call remains `orgId`-first (SPEC FR-62, NFR-2 & PLAN 6.4).
 */
export async function findShareLinkOrgScopeByTokenHash(
  tokenHash: string,
): Promise<{ readonly orgId: string } | null> {
  const cleanHash = tokenHash.trim().toLowerCase();
  if (!SHARE_LINK_SHA256_REGEX.test(cleanHash)) {
    return null;
  }

  const { prisma } = getSharedPrismaHandle();
  const row = await prisma.shareLink.findUnique({
    where: { tokenHash: cleanHash },
    select: { orgId: true },
  });
  if (!row) {
    return null;
  }
  return { orgId: row.orgId };
}
