import 'server-only';

import { z } from 'zod';

import {
  type OrgSettings,
  type PermissionAction,
  type PermissionContext,
  type Role,
} from '@auditdeck/core';
import {
  getRepositories,
  setSessionActiveOrganization,
  updateAuthenticatedUserProfile,
} from '@auditdeck/db';

import { isRoleRequiringMfa, type AuthenticatedActor } from '../session';

export const MeQuerySchema = z
  .object({
    orgId: z.string().trim().min(1, 'orgId must not be empty').optional(),
    includeOrgSettings: z.enum(['true', 'false']).optional(),
  })
  .strict();

export type MeQuery = z.infer<typeof MeQuerySchema>;

export const UpdateMeInputSchema = z
  .object({
    name: z.string().trim().min(1, 'Name is required').max(120, 'Name is too long').optional(),
    activeOrgId: z.string().trim().min(1, 'activeOrgId must not be empty').optional(),
  })
  .strict()
  .refine((val) => val.name !== undefined || val.activeOrgId !== undefined, {
    message: 'At least one of name or activeOrgId must be provided',
  });

export type UpdateMeInput = z.infer<typeof UpdateMeInputSchema>;

export interface MeResponseDto {
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
    readonly mfaEnabled: boolean;
    readonly mfaRequired: boolean;
  };
  readonly organization: {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly settings?: OrgSettings;
  };
  readonly membership: {
    readonly id: string;
    readonly orgId: string;
    readonly role: Role;
  };
}

export async function getMeProfile(
  actor: AuthenticatedActor,
  query: MeQuery,
  authorize: (action: PermissionAction, ctx?: PermissionContext) => void,
): Promise<MeResponseDto> {
  const repos = getRepositories();

  let targetOrg = actor.organization;
  let targetMembership = {
    id: actor.membership.id,
    orgId: actor.membership.orgId,
    role: actor.membership.role,
  };

  if (query.orgId && query.orgId !== actor.organization.id) {
    // Scoped by `query.orgId` + `actor.user.id`: throws `NotFoundError` (HTTP 404) if `query.orgId`
    // does not exist or belongs to another tenant where `actor.user` is not a member (SPEC §10).
    const scopedMembership = await repos.members.getByUserId(query.orgId, actor.user.id);
    const scopedOrg = await repos.members.getOrg(query.orgId);
    targetOrg = {
      id: scopedOrg.id,
      name: scopedOrg.name,
      slug: scopedOrg.slug,
      settings: actor.organization.settings,
      createdAt: scopedOrg.createdAt,
    };
    targetMembership = {
      id: scopedMembership.id,
      orgId: scopedMembership.orgId,
      role: scopedMembership.role,
    };
  }

  let orgSettings: OrgSettings | undefined;
  if (query.includeOrgSettings === 'true') {
    authorize('org.settings.view');
    const orgRecord = await repos.members.getOrg(targetOrg.id);
    orgSettings = orgRecord.settings as OrgSettings;
  }

  return {
    user: {
      id: actor.user.id,
      email: actor.user.email,
      name: actor.user.name,
      mfaEnabled: actor.user.mfaEnabled,
      mfaRequired: isRoleRequiringMfa(targetMembership.role),
    },
    organization: {
      id: targetOrg.id,
      name: targetOrg.name,
      slug: targetOrg.slug,
      ...(orgSettings !== undefined ? { settings: orgSettings } : {}),
    },
    membership: targetMembership,
  };
}

export async function updateMeProfile(
  actor: AuthenticatedActor,
  input: UpdateMeInput,
): Promise<MeResponseDto> {
  const repos = getRepositories();

  let updatedUser = actor.user;
  if (input.name !== undefined) {
    updatedUser = await updateAuthenticatedUserProfile({
      userId: actor.user.id,
      name: input.name,
    });
  }

  let activeOrg = actor.organization;
  let activeMembership = {
    id: actor.membership.id,
    orgId: actor.membership.orgId,
    role: actor.membership.role,
  };

  if (input.activeOrgId !== undefined && input.activeOrgId !== actor.organization.id) {
    // Verifies membership in `input.activeOrgId`; throws `NotFoundError` (HTTP 404) for cross-tenant IDs.
    activeOrg = await setSessionActiveOrganization({
      sessionToken: actor.sessionToken,
      userId: actor.user.id,
      orgId: input.activeOrgId,
    });
    const membership = await repos.members.getByUserId(activeOrg.id, actor.user.id);
    activeMembership = {
      id: membership.id,
      orgId: membership.orgId,
      role: membership.role,
    };
  }

  return {
    user: {
      id: updatedUser.id,
      email: updatedUser.email,
      name: updatedUser.name,
      mfaEnabled: updatedUser.mfaEnabled,
      mfaRequired: isRoleRequiringMfa(activeMembership.role),
    },
    organization: {
      id: activeOrg.id,
      name: activeOrg.name,
      slug: activeOrg.slug,
    },
    membership: activeMembership,
  };
}
