import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  doesMemberRequireMfa,
  OrgSettingsSchema,
  type AuditParty,
  type AuditStatus,
  type InviteMemberInput,
  type OrgMemberRole,
  type OrgSettings,
  type OrgSettingsUpdateInput,
  type Role,
} from '@auditdeck/core';
import { ConflictError, getRepositories, NotFoundError } from '@auditdeck/db';

import { env } from '../../env';
import { recordOrgActivity } from '../activity-log';
import { INVITATION_EXPIRES_IN_SECONDS } from '../auth';
import { buildOrganizationInviteEmail, getEmailSender } from '../email';
import { ForbiddenError } from '../errors';
import { signInvitationToken, verifyInvitationToken } from '../invitation-token';
import { type AuthenticatedActor } from '../session';
import { toScheduledAuditDto, type ScheduledAuditDto } from './follow-ups';

export interface OrganizationSettingsDto {
  readonly organization: {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly createdAt: string;
  };
  readonly settings: OrgSettings;
}

export interface OrganizationMemberDto {
  readonly id: string;
  readonly orgId: string;
  readonly userId: string;
  readonly role: Role;
  readonly createdAt: string;
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
    readonly mfaEnabled: boolean;
    readonly createdAt: string;
  };
}

export interface OrganizationInvitationDto {
  readonly id: string;
  readonly orgId: string;
  readonly email: string;
  readonly role: Role;
  readonly status: string;
  readonly expiresAt: string;
  readonly createdAt: string;
  readonly inviter: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
  };
}

export interface OrganizationMembersListDto {
  readonly members: readonly OrganizationMemberDto[];
  readonly invitations: readonly OrganizationInvitationDto[];
}

export type InspectedInvitationResult =
  | {
      readonly valid: true;
      readonly invitation: {
        readonly id: string;
        readonly orgId: string;
        readonly organizationName: string;
        readonly email: string;
        readonly role: Role;
        readonly expiresAt: string;
        readonly inviterName: string;
        readonly mfaRequiredOnJoin: boolean;
      };
    }
  | {
      readonly valid: false;
      readonly reason: 'invalid_token' | 'expired' | 'already_used' | 'canceled';
    };

const ROLE_DISPLAY_LABELS: Readonly<Record<Role, string>> = Object.freeze({
  OWNER: 'Owner',
  LEAD_AUDITOR: 'Lead Auditor',
  AUDITOR: 'Auditor',
  VIEWER: 'Viewer (Client)',
  AUDITEE_RESPONDER: 'Auditee Responder',
});

export function formatRoleLabel(role: Role): string {
  return ROLE_DISPLAY_LABELS[role] ?? role;
}

function parseOrgSettingsOrDefault(raw: unknown): OrgSettings {
  const parsed = OrgSettingsSchema.safeParse(raw);
  return parsed.success ? parsed.data : OrgSettingsSchema.parse({});
}

function toMemberDto(row: {
  readonly id: string;
  readonly orgId: string;
  readonly userId: string;
  readonly role: Role;
  readonly createdAt: Date;
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
    readonly mfaEnabled: boolean;
    readonly createdAt: Date;
  };
}): OrganizationMemberDto {
  return {
    id: row.id,
    orgId: row.orgId,
    userId: row.userId,
    role: row.role,
    createdAt: row.createdAt.toISOString(),
    user: {
      id: row.user.id,
      email: row.user.email,
      name: row.user.name,
      mfaEnabled: row.user.mfaEnabled,
      createdAt: row.user.createdAt.toISOString(),
    },
  };
}

function toInvitationDto(row: {
  readonly id: string;
  readonly orgId: string;
  readonly email: string;
  readonly role: Role | null;
  readonly status: string;
  readonly expiresAt: Date;
  readonly createdAt: Date;
  readonly inviter: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
  };
}): OrganizationInvitationDto {
  return {
    id: row.id,
    orgId: row.orgId,
    email: row.email,
    role: row.role ?? 'AUDITOR',
    status: row.status,
    expiresAt: row.expiresAt.toISOString(),
    createdAt: row.createdAt.toISOString(),
    inviter: {
      id: row.inviter.id,
      email: row.inviter.email,
      name: row.inviter.name,
    },
  };
}

export interface DashboardAuditSummaryDto {
  readonly id: string;
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
}

export async function listVisibleDashboardAudits(
  actor: AuthenticatedActor,
): Promise<readonly DashboardAuditSummaryDto[]> {
  if (!can(actor.membership.role, 'dashboard.view')) {
    return [];
  }

  const rows = await getRepositories().audits.list(
    actor.organization.id,
    actor.membership.role === 'AUDITOR' ? { assigneeUserId: actor.user.id } : undefined,
  );
  return rows.map((row) => ({
    id: row.id,
    title: row.title,
    status: row.status,
    party: row.party,
    auditee: {
      id: row.auditee.id,
      name: row.auditee.name,
      isSelf: row.auditee.isSelf,
    },
  }));
}

export async function listVisibleDashboardFollowUps(
  actor: AuthenticatedActor,
): Promise<readonly ScheduledAuditDto[]> {
  if (!can(actor.membership.role, 'dashboard.view')) {
    return [];
  }

  const rows = await getRepositories().reports.listScheduledAudits(actor.organization.id, {
    pendingOnly: true,
    ...(actor.membership.role === 'AUDITOR' ? { assigneeUserId: actor.user.id } : {}),
  });
  return rows.map(toScheduledAuditDto);
}

export async function getOrganizationSettings(orgId: string): Promise<OrganizationSettingsDto> {
  const org = await getRepositories().members.getOrg(orgId);
  return {
    organization: {
      id: org.id,
      name: org.name,
      slug: org.slug,
      createdAt: org.createdAt.toISOString(),
    },
    settings: parseOrgSettingsOrDefault(org.settings),
  };
}

export async function updateOrganizationSettings(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly input: OrgSettingsUpdateInput;
}): Promise<OrganizationSettingsDto> {
  const updated = await getRepositories().members.updateOrgSettings(options.orgId, options.input);
  const settings = parseOrgSettingsOrDefault(updated.settings);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.ORG_SETTINGS_UPDATED,
    entityType: ActivityEntityType.ORGANIZATION,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      updatedFields: Object.keys(options.input),
      requireMfaForAllMembers: settings.requireMfaForAllMembers,
      reauditMonths: settings.reauditMonths,
      evidenceRetentionDays: settings.evidenceRetentionDays,
    },
  });

  return {
    organization: {
      id: updated.id,
      name: updated.name,
      slug: updated.slug,
      createdAt: updated.createdAt.toISOString(),
    },
    settings,
  };
}

export async function listOrganizationMembersAndInvitations(
  orgId: string,
): Promise<OrganizationMembersListDto> {
  const repos = getRepositories();
  const [members, invitations] = await Promise.all([
    repos.members.list(orgId),
    repos.members.listPendingInvitations(orgId),
  ]);

  return {
    members: members.map(toMemberDto),
    invitations: invitations.map(toInvitationDto),
  };
}

export async function inviteOrganizationMember(options: {
  readonly orgId: string;
  readonly actor: AuthenticatedActor;
  readonly clientIp: string | null;
  readonly input: InviteMemberInput;
}): Promise<{ readonly invitation: OrganizationInvitationDto }> {
  const expiresAt = new Date(Date.now() + INVITATION_EXPIRES_IN_SECONDS * 1_000);
  const expiresInDays = Math.round(INVITATION_EXPIRES_IN_SECONDS / (60 * 60 * 24));

  const created = await getRepositories().members.createInvitation(options.orgId, {
    email: options.input.email,
    role: options.input.role,
    inviterId: options.actor.user.id,
    expiresAt,
  });

  const signedToken = signInvitationToken({
    orgId: created.orgId,
    invitationId: created.id,
  });
  const baseAppUrl = env.APP_URL.replace(/\/+$/, '');
  const acceptUrl = `${baseAppUrl}/accept-invite?token=${encodeURIComponent(signedToken)}`;

  const emailMessage = buildOrganizationInviteEmail({
    appName: env.APP_NAME,
    recipientEmail: created.email,
    organizationName: created.org.name,
    inviterName: options.actor.user.name,
    roleLabel: formatRoleLabel(created.role ?? 'AUDITOR'),
    acceptUrl,
    expiresInDays,
  });
  await getEmailSender().send(emailMessage);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actor.user.id,
    action: ActivityAction.MEMBER_INVITED,
    entityType: ActivityEntityType.INVITATION,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      role: created.role ?? 'AUDITOR',
    },
  });

  return {
    invitation: toInvitationDto(created),
  };
}

export async function changeOrganizationMemberRole(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly membershipId: string;
  readonly role: OrgMemberRole;
}): Promise<{ readonly member: OrganizationMemberDto }> {
  const repos = getRepositories();
  const previous = await repos.members.getById(options.orgId, options.membershipId);
  const updated = await repos.members.updateRole(options.orgId, options.membershipId, options.role);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.MEMBER_ROLE_CHANGED,
    entityType: ActivityEntityType.MEMBERSHIP,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      targetUserId: updated.userId,
      previousRole: previous.role,
      role: updated.role,
    },
  });

  return {
    member: toMemberDto(updated),
  };
}

export async function removeOrganizationMember(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly membershipId: string;
}): Promise<{ readonly deleted: true }> {
  const removed = await getRepositories().members.remove(options.orgId, options.membershipId);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.MEMBER_REMOVED,
    entityType: ActivityEntityType.MEMBERSHIP,
    entityId: removed.id,
    clientIp: options.clientIp,
    meta: {
      targetUserId: removed.userId,
      removedRole: removed.role,
    },
  });

  return { deleted: true };
}

export async function cancelOrganizationInvitation(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly invitationId: string;
}): Promise<{ readonly canceled: true }> {
  const canceled = await getRepositories().members.cancelInvitation(
    options.orgId,
    options.invitationId,
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.MEMBER_INVITE_CANCELED,
    entityType: ActivityEntityType.INVITATION,
    entityId: canceled.id,
    clientIp: options.clientIp,
    meta: {
      role: canceled.role ?? 'AUDITOR',
    },
  });

  return { canceled: true };
}

export async function inspectInvitationByToken(
  rawToken: string | null | undefined,
): Promise<InspectedInvitationResult> {
  const verified = verifyInvitationToken(rawToken);
  if (!verified) {
    return { valid: false, reason: 'invalid_token' };
  }

  let invitation;
  try {
    invitation = await getRepositories().members.getInvitationById(
      verified.orgId,
      verified.invitationId,
    );
  } catch (err) {
    if (err instanceof NotFoundError) {
      return { valid: false, reason: 'invalid_token' };
    }
    throw err;
  }

  if (invitation.status === 'canceled') {
    return { valid: false, reason: 'canceled' };
  }
  if (invitation.status !== 'pending') {
    return { valid: false, reason: 'already_used' };
  }
  if (invitation.expiresAt.getTime() <= Date.now()) {
    return { valid: false, reason: 'expired' };
  }

  const assignedRole: Role = invitation.role ?? 'AUDITOR';
  const orgSettings = parseOrgSettingsOrDefault(invitation.org.settings);

  return {
    valid: true,
    invitation: {
      id: invitation.id,
      orgId: invitation.orgId,
      organizationName: invitation.org.name,
      email: invitation.email,
      role: assignedRole,
      expiresAt: invitation.expiresAt.toISOString(),
      inviterName: invitation.inviter.name,
      mfaRequiredOnJoin: doesMemberRequireMfa(assignedRole, orgSettings),
    },
  };
}

export async function acceptOrganizationInvitation(options: {
  readonly rawToken: string;
  readonly actor: AuthenticatedActor;
  readonly clientIp: string | null;
}): Promise<{
  readonly member: OrganizationMemberDto;
  readonly organization: {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
  };
  readonly mfaSetupRequired: boolean;
}> {
  const verified = verifyInvitationToken(options.rawToken);
  if (!verified) {
    throw new NotFoundError('Invitation not found');
  }

  const invitation = await getRepositories().members.getInvitationById(
    verified.orgId,
    verified.invitationId,
  );
  if (invitation.status === 'canceled') {
    throw new NotFoundError('Invitation not found');
  }
  if (invitation.status !== 'pending') {
    throw new ConflictError('Invitation has already been accepted');
  }
  if (invitation.expiresAt.getTime() <= Date.now()) {
    throw new ConflictError('Invitation has expired');
  }

  if (options.actor.user.email.trim().toLowerCase() !== invitation.email.trim().toLowerCase()) {
    throw new ForbiddenError('This invitation was sent to a different email address');
  }

  const accepted = await getRepositories().members.acceptInvitation(verified.orgId, {
    invitationId: verified.invitationId,
    userId: options.actor.user.id,
    sessionToken: options.actor.sessionToken,
  });

  await recordOrgActivity({
    orgId: accepted.organization.id,
    actorId: options.actor.user.id,
    action: ActivityAction.MEMBER_JOINED,
    entityType: ActivityEntityType.MEMBERSHIP,
    entityId: accepted.membership.id,
    clientIp: options.clientIp,
    meta: {
      role: accepted.membership.role,
      invitationId: accepted.invitationId,
    },
  });

  const orgSettings = parseOrgSettingsOrDefault(accepted.organization.settings);
  const mfaSetupRequired =
    doesMemberRequireMfa(accepted.membership.role, orgSettings) && !options.actor.user.mfaEnabled;

  return {
    member: toMemberDto(accepted.membership),
    organization: {
      id: accepted.organization.id,
      name: accepted.organization.name,
      slug: accepted.organization.slug,
    },
    mfaSetupRequired,
  };
}
