import {
  OrgMemberRoleSchema,
  OrgSettingsSchema,
  RoleSchema,
  type OrgMemberRole,
  type OrgSettings,
  type OrgSettingsUpdateInput,
  type Role,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  assertOrgExists,
  isPrismaErrorWithCode,
  requireAuditInOrg,
  requireId,
  requireMemberUserInOrg,
  requireOrgId,
  toInputJson,
} from './_guards.js';

export type AddMemberInput =
  | {
      readonly userId: string;
      readonly role: Role;
    }
  | {
      readonly email: string;
      readonly name: string;
      readonly role: Role;
    };

export interface CreateInvitationRepoInput {
  readonly email: string;
  readonly role: OrgMemberRole;
  readonly inviterId: string;
  readonly expiresAt: Date;
}

export interface InviteAuditResponderRepoInput {
  readonly email: string;
  readonly inviterId: string;
  readonly expiresAt: Date;
}

export interface AcceptInvitationRepoInput {
  readonly invitationId: string;
  readonly userId: string;
  readonly sessionToken?: string | null | undefined;
  readonly now?: Date | undefined;
}

const MEMBER_USER_SELECT = {
  id: true,
  email: true,
  name: true,
  mfaEnabled: true,
  createdAt: true,
} as const;

const INVITER_USER_SELECT = {
  id: true,
  email: true,
  name: true,
} as const;

export function createMembersRepository(db: PrismaClient) {
  return {
    async getOrg(orgId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const org = await db.organization.findUnique({
        where: { id: cleanOrgId },
      });
      if (!org) {
        throw new NotFoundError('Organization not found');
      }
      return org;
    },

    async updateOrgSettings(
      orgId: string,
      rawSettings: OrgSettingsUpdateInput | Partial<OrgSettings>,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      return db.$transaction(async (tx) => {
        const existing = await tx.organization.findUnique({
          where: { id: cleanOrgId },
        });
        if (!existing) {
          throw new NotFoundError('Organization not found');
        }

        const currentSettings =
          typeof existing.settings === 'object' && existing.settings !== null
            ? (existing.settings as Record<string, unknown>)
            : {};
        const merged = {
          ...currentSettings,
          ...rawSettings,
          ...(rawSettings.slaDays !== undefined
            ? {
                slaDays: {
                  ...(typeof currentSettings['slaDays'] === 'object' &&
                  currentSettings['slaDays'] !== null
                    ? (currentSettings['slaDays'] as Record<string, unknown>)
                    : {}),
                  ...rawSettings.slaDays,
                },
              }
            : {}),
        };

        const parsed = OrgSettingsSchema.safeParse(merged);
        if (!parsed.success) {
          throw new RepositoryValidationError(
            parsed.error.issues[0]?.message ?? 'Invalid organization settings',
          );
        }

        return tx.organization.update({
          where: { id: existing.id },
          data: {
            settings: toInputJson(parsed.data),
          },
        });
      });
    },

    async list(orgId: string) {
      const cleanOrgId = requireOrgId(orgId);
      return db.membership.findMany({
        where: { orgId: cleanOrgId },
        include: {
          user: {
            select: MEMBER_USER_SELECT,
          },
        },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
    },

    async getById(orgId: string, membershipId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanMembershipId = requireId(membershipId, 'membershipId');
      const membership = await db.membership.findFirst({
        where: { id: cleanMembershipId, orgId: cleanOrgId },
        include: {
          user: {
            select: MEMBER_USER_SELECT,
          },
        },
      });
      if (!membership) {
        throw new NotFoundError('Member not found');
      }
      return membership;
    },

    async getByUserId(orgId: string, userId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanUserId = requireId(userId, 'userId');
      const membership = await db.membership.findUnique({
        where: {
          orgId_userId: {
            orgId: cleanOrgId,
            userId: cleanUserId,
          },
        },
        include: {
          user: {
            select: MEMBER_USER_SELECT,
          },
        },
      });
      if (!membership) {
        throw new NotFoundError('Member not found');
      }
      return membership;
    },

    async addMember(orgId: string, input: AddMemberInput) {
      const cleanOrgId = requireOrgId(orgId);
      const parsedRole = RoleSchema.safeParse(input.role);
      if (!parsedRole.success) {
        throw new RepositoryValidationError('Invalid role');
      }

      try {
        return await db.$transaction(async (tx) => {
          await assertOrgExists(tx, cleanOrgId);

          let userId: string;
          if ('userId' in input) {
            const cleanUserId = requireId(input.userId, 'userId');
            const existingUser = await tx.user.findUnique({
              where: { id: cleanUserId },
              select: { id: true },
            });
            if (!existingUser) {
              throw new NotFoundError('User not found');
            }
            userId = existingUser.id;
          } else {
            const email = input.email.trim().toLowerCase();
            const name = input.name.trim();
            if (email.length === 0 || name.length === 0) {
              throw new RepositoryValidationError('Member email and name must not be empty');
            }
            const user = await tx.user.upsert({
              where: { email },
              create: { email, name },
              update: {},
              select: { id: true },
            });
            userId = user.id;
          }

          return tx.membership.create({
            data: {
              orgId: cleanOrgId,
              userId,
              role: parsedRole.data,
            },
            include: {
              user: {
                select: MEMBER_USER_SELECT,
              },
            },
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('User is already a member of this organization');
        }
        throw err;
      }
    },

    async updateRole(orgId: string, membershipId: string, nextRole: Role) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanMembershipId = requireId(membershipId, 'membershipId');
      const parsedRole = RoleSchema.safeParse(nextRole);
      if (!parsedRole.success) {
        throw new RepositoryValidationError('Invalid role');
      }

      return db.$transaction(async (tx) => {
        const existing = await tx.membership.findFirst({
          where: { id: cleanMembershipId, orgId: cleanOrgId },
        });
        if (!existing) {
          throw new NotFoundError('Member not found');
        }

        if (existing.role === 'AUDITEE_RESPONDER') {
          throw new ConflictError(
            'Audit-scoped responder accounts cannot be converted to organization-wide roles',
          );
        }

        if (existing.role === 'OWNER' && parsedRole.data !== 'OWNER') {
          const ownerCount = await tx.membership.count({
            where: { orgId: cleanOrgId, role: 'OWNER' },
          });
          if (ownerCount <= 1) {
            throw new ConflictError('Cannot demote the last Owner of the organization');
          }
        }

        if (existing.role === 'VIEWER' && parsedRole.data !== 'VIEWER') {
          await tx.$executeRaw(Prisma.sql`
            UPDATE "Audit"
            SET "sharedWithViewerIds" = array_remove("sharedWithViewerIds", ${existing.userId})
            WHERE "orgId" = ${cleanOrgId}
              AND ${existing.userId} = ANY("sharedWithViewerIds")
          `);
        }

        return tx.membership.update({
          where: { id: existing.id },
          data: { role: parsedRole.data },
          include: {
            user: {
              select: MEMBER_USER_SELECT,
            },
          },
        });
      });
    },

    async remove(
      orgId: string,
      membershipId: string,
    ): Promise<{ readonly id: string; readonly userId: string; readonly role: Role }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanMembershipId = requireId(membershipId, 'membershipId');

      return db.$transaction(async (tx) => {
        const existing = await tx.membership.findFirst({
          where: { id: cleanMembershipId, orgId: cleanOrgId },
        });
        if (!existing) {
          throw new NotFoundError('Member not found');
        }

        if (existing.role === 'AUDITEE_RESPONDER') {
          const responderUser = await tx.user.findUnique({
            where: { id: existing.userId },
            select: { name: true, email: true },
          });
          if (responderUser) {
            await tx.evidenceRequest.updateMany({
              where: {
                orgId: cleanOrgId,
                requestedFromUserId: existing.userId,
                requestedFromName: null,
              },
              data: {
                requestedFromName: responderUser.name || responderUser.email,
              },
            });
          }
          await tx.evidenceRequest.updateMany({
            where: {
              orgId: cleanOrgId,
              requestedFromUserId: existing.userId,
            },
            data: {
              requestedFromUserId: null,
            },
          });
          await tx.auditResponder.deleteMany({
            where: {
              userId: existing.userId,
              audit: { orgId: cleanOrgId },
            },
          });
        }

        if (existing.role === 'OWNER') {
          const ownerCount = await tx.membership.count({
            where: { orgId: cleanOrgId, role: 'OWNER' },
          });
          if (ownerCount <= 1) {
            throw new ConflictError('Cannot remove the last Owner of the organization');
          }
        }

        await tx.$executeRaw(Prisma.sql`
          UPDATE "Audit"
          SET "sharedWithViewerIds" = array_remove("sharedWithViewerIds", ${existing.userId})
          WHERE "orgId" = ${cleanOrgId}
            AND ${existing.userId} = ANY("sharedWithViewerIds")
        `);
        await tx.membership.delete({ where: { id: existing.id } });
        await tx.session.updateMany({
          where: {
            userId: existing.userId,
            activeOrganizationId: cleanOrgId,
          },
          data: {
            activeOrganizationId: null,
          },
        });

        return {
          id: existing.id,
          userId: existing.userId,
          role: existing.role,
        };
      });
    },

    async listPendingInvitations(orgId: string, now: Date = new Date()) {
      const cleanOrgId = requireOrgId(orgId);
      return db.invitation.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: null,
          status: 'pending',
          expiresAt: { gt: now },
        },
        include: {
          inviter: {
            select: INVITER_USER_SELECT,
          },
        },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
    },

    async getInvitationById(orgId: string, invitationId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanInvitationId = requireId(invitationId, 'invitationId');
      const invitation = await db.invitation.findFirst({
        where: {
          id: cleanInvitationId,
          orgId: cleanOrgId,
        },
        include: {
          org: {
            select: {
              id: true,
              name: true,
              slug: true,
              settings: true,
            },
          },
          audit: {
            select: {
              id: true,
              title: true,
              deletedAt: true,
            },
          },
          inviter: {
            select: INVITER_USER_SELECT,
          },
        },
      });
      if (!invitation) {
        throw new NotFoundError('Invitation not found');
      }
      if (
        invitation.auditId !== null &&
        (!invitation.audit || invitation.audit.deletedAt !== null)
      ) {
        throw new NotFoundError('Invitation not found');
      }
      return invitation;
    },

    async createInvitation(orgId: string, input: CreateInvitationRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanInviterId = requireId(input.inviterId, 'inviterId');
      const cleanEmail = input.email.trim().toLowerCase();
      if (cleanEmail.length === 0) {
        throw new RepositoryValidationError('Invitation email must not be empty', {
          email: 'Email is required',
        });
      }

      const parsedRole = OrgMemberRoleSchema.safeParse(input.role);
      if (!parsedRole.success) {
        throw new RepositoryValidationError('Invalid organization member role', {
          role: 'Invalid role',
        });
      }

      if (Number.isNaN(input.expiresAt.getTime()) || input.expiresAt.getTime() <= Date.now()) {
        throw new RepositoryValidationError('Invitation expiresAt must be in the future');
      }

      return db.$transaction(async (tx) => {
        await assertOrgExists(tx, cleanOrgId);
        await requireMemberUserInOrg(tx, cleanOrgId, cleanInviterId, 'inviterId');

        const existingMember = await tx.membership.findFirst({
          where: {
            orgId: cleanOrgId,
            user: {
              email: cleanEmail,
            },
          },
          select: { id: true },
        });
        if (existingMember) {
          throw new ConflictError('User is already a member of this organization');
        }

        // Supersede any older org-wide pending invitation for this email so stale links expire.
        await tx.invitation.updateMany({
          where: {
            orgId: cleanOrgId,
            auditId: null,
            email: cleanEmail,
            status: 'pending',
          },
          data: {
            status: 'canceled',
          },
        });

        return tx.invitation.create({
          data: {
            orgId: cleanOrgId,
            email: cleanEmail,
            role: parsedRole.data,
            status: 'pending',
            expiresAt: input.expiresAt,
            inviterId: cleanInviterId,
          },
          include: {
            org: {
              select: {
                id: true,
                name: true,
                slug: true,
              },
            },
            inviter: {
              select: INVITER_USER_SELECT,
            },
          },
        });
      });
    },

    async cancelInvitation(orgId: string, invitationId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanInvitationId = requireId(invitationId, 'invitationId');

      return db.$transaction(async (tx) => {
        const existing = await tx.invitation.findFirst({
          where: {
            id: cleanInvitationId,
            orgId: cleanOrgId,
          },
        });
        if (!existing) {
          throw new NotFoundError('Invitation not found');
        }
        if (existing.status !== 'pending') {
          throw new ConflictError('Only pending invitations can be canceled');
        }

        return tx.invitation.update({
          where: { id: existing.id },
          data: { status: 'canceled' },
        });
      });
    },

    async inviteAuditResponder(
      orgId: string,
      auditId: string,
      input: InviteAuditResponderRepoInput,
      options?: { readonly disallowClosedOrArchived?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const cleanInviterId = requireId(input.inviterId, 'inviterId');
      const cleanEmail = input.email.trim().toLowerCase();
      if (cleanEmail.length === 0) {
        throw new RepositoryValidationError('Responder email must not be empty', {
          email: 'Email is required',
        });
      }
      if (Number.isNaN(input.expiresAt.getTime()) || input.expiresAt.getTime() <= Date.now()) {
        throw new RepositoryValidationError('Invitation expiresAt must be in the future');
      }

      return db.$transaction(async (tx) => {
        const lockedAudits = await tx.$queryRaw<
          Array<{
            id: string;
            title: string;
            status: string;
          }>
        >(Prisma.sql`
          SELECT "id", "title", "status"::text AS "status"
          FROM "Audit"
          WHERE "id" = ${cleanAuditId}
            AND "orgId" = ${cleanOrgId}
            AND "deletedAt" IS NULL
          FOR UPDATE
        `);
        const lockedAudit = lockedAudits[0];
        if (!lockedAudit) {
          throw new NotFoundError('Audit not found');
        }
        await requireAuditInOrg(tx, cleanOrgId, lockedAudit.id);

        if (
          options?.disallowClosedOrArchived !== false &&
          (lockedAudit.status === 'CLOSED' || lockedAudit.status === 'ARCHIVED')
        ) {
          throw new ConflictError(
            `Cannot invite auditee responders while audit is ${lockedAudit.status}`,
          );
        }

        await requireMemberUserInOrg(tx, cleanOrgId, cleanInviterId, 'inviterId');
        const org = await tx.organization.findUniqueOrThrow({
          where: { id: cleanOrgId },
          select: { id: true, name: true, slug: true },
        });

        const existingMember = await tx.membership.findFirst({
          where: {
            orgId: cleanOrgId,
            user: {
              email: cleanEmail,
            },
          },
          include: {
            user: {
              select: MEMBER_USER_SELECT,
            },
          },
        });

        if (existingMember) {
          if (existingMember.role !== 'AUDITEE_RESPONDER') {
            throw new ConflictError(
              'This email belongs to an existing organization member; auditee responder accounts are external and audit-scoped',
            );
          }

          const existingOnAudit = await tx.auditResponder.findUnique({
            where: {
              auditId_userId: {
                auditId: lockedAudit.id,
                userId: existingMember.userId,
              },
            },
          });
          if (existingOnAudit) {
            throw new ConflictError('This auditee responder is already attached to this audit');
          }

          await tx.auditResponder.create({
            data: {
              auditId: lockedAudit.id,
              userId: existingMember.userId,
            },
          });
          await tx.invitation.updateMany({
            where: {
              orgId: cleanOrgId,
              auditId: lockedAudit.id,
              email: cleanEmail,
              status: 'pending',
            },
            data: {
              status: 'canceled',
            },
          });

          return {
            kind: 'attached' as const,
            responder: {
              userId: existingMember.user.id,
              name: existingMember.user.name,
              email: existingMember.user.email,
            },
            audit: {
              id: lockedAudit.id,
              title: lockedAudit.title,
            },
            org,
          };
        }

        // Supersede older pending invitations for this exact (orgId, auditId, email)
        await tx.invitation.updateMany({
          where: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
            email: cleanEmail,
            role: 'AUDITEE_RESPONDER',
            status: 'pending',
          },
          data: {
            status: 'canceled',
          },
        });

        const invitation = await tx.invitation.create({
          data: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
            email: cleanEmail,
            role: 'AUDITEE_RESPONDER',
            status: 'pending',
            expiresAt: input.expiresAt,
            inviterId: cleanInviterId,
          },
          include: {
            org: {
              select: {
                id: true,
                name: true,
                slug: true,
              },
            },
            inviter: {
              select: INVITER_USER_SELECT,
            },
          },
        });

        return {
          kind: 'invited' as const,
          invitation,
          audit: {
            id: lockedAudit.id,
            title: lockedAudit.title,
          },
          org,
        };
      });
    },

    async acceptInvitation(orgId: string, input: AcceptInvitationRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanInvitationId = requireId(input.invitationId, 'invitationId');
      const cleanUserId = requireId(input.userId, 'userId');
      const now = input.now ?? new Date();

      try {
        return await db.$transaction(async (tx) => {
          const user = await tx.user.findUnique({
            where: { id: cleanUserId },
            select: MEMBER_USER_SELECT,
          });
          if (!user) {
            throw new NotFoundError('User not found');
          }

          const invitation = await tx.invitation.findFirst({
            where: {
              id: cleanInvitationId,
              orgId: cleanOrgId,
            },
            include: {
              org: true,
              audit: {
                select: {
                  id: true,
                  deletedAt: true,
                },
              },
            },
          });
          if (!invitation || invitation.status === 'canceled') {
            throw new NotFoundError('Invitation not found');
          }
          if (
            invitation.auditId !== null &&
            (!invitation.audit || invitation.audit.deletedAt !== null)
          ) {
            throw new NotFoundError('Invitation not found');
          }
          if (invitation.status !== 'pending') {
            throw new ConflictError('Invitation has already been accepted');
          }
          if (invitation.expiresAt.getTime() <= now.getTime()) {
            throw new ConflictError('Invitation has expired');
          }

          const cleanUserEmail = user.email.trim().toLowerCase();
          if (cleanUserEmail !== invitation.email.trim().toLowerCase()) {
            throw new RepositoryValidationError(
              'Invitation email does not match authenticated user',
            );
          }

          const assignedRole: Role = invitation.role ?? 'AUDITOR';
          const existingMembership = await tx.membership.findUnique({
            where: {
              orgId_userId: {
                orgId: cleanOrgId,
                userId: cleanUserId,
              },
            },
            include: {
              user: {
                select: MEMBER_USER_SELECT,
              },
            },
          });

          if (existingMembership) {
            if (
              assignedRole !== 'AUDITEE_RESPONDER' ||
              existingMembership.role !== 'AUDITEE_RESPONDER'
            ) {
              throw new ConflictError('User is already a member of this organization');
            }
          }

          const claimed = await tx.invitation.updateMany({
            where: {
              id: invitation.id,
              orgId: cleanOrgId,
              status: 'pending',
              expiresAt: { gt: now },
            },
            data: {
              status: 'accepted',
            },
          });
          if (claimed.count !== 1) {
            throw new ConflictError('Invitation has already been accepted');
          }

          const membership =
            existingMembership ??
            (await tx.membership.create({
              data: {
                orgId: cleanOrgId,
                userId: cleanUserId,
                role: assignedRole,
              },
              include: {
                user: {
                  select: MEMBER_USER_SELECT,
                },
              },
            }));

          if (assignedRole === 'AUDITEE_RESPONDER') {
            const targetAuditIds = new Set<string>();
            if (invitation.auditId !== null) {
              targetAuditIds.add(invitation.auditId);
            }

            // Also claim any other pending audit-scoped responder invites for this email in the same org
            const siblingInvites = await tx.invitation.findMany({
              where: {
                orgId: cleanOrgId,
                email: cleanUserEmail,
                role: 'AUDITEE_RESPONDER',
                status: 'pending',
                expiresAt: { gt: now },
                auditId: { not: null },
                audit: {
                  orgId: cleanOrgId,
                  deletedAt: null,
                },
              },
              select: {
                id: true,
                auditId: true,
              },
            });

            if (siblingInvites.length > 0) {
              await tx.invitation.updateMany({
                where: {
                  id: { in: siblingInvites.map((s) => s.id) },
                  orgId: cleanOrgId,
                  status: 'pending',
                },
                data: {
                  status: 'accepted',
                },
              });
              for (const sibling of siblingInvites) {
                if (sibling.auditId) {
                  targetAuditIds.add(sibling.auditId);
                }
              }
            }

            for (const responderAuditId of targetAuditIds) {
              await tx.auditResponder.upsert({
                where: {
                  auditId_userId: {
                    auditId: responderAuditId,
                    userId: cleanUserId,
                  },
                },
                create: {
                  auditId: responderAuditId,
                  userId: cleanUserId,
                },
                update: {},
              });
            }
          }

          const cleanToken = input.sessionToken?.trim();
          if (cleanToken && cleanToken.length > 0) {
            await tx.session.updateMany({
              where: {
                token: cleanToken,
                userId: cleanUserId,
              },
              data: {
                activeOrganizationId: cleanOrgId,
              },
            });
          }

          return {
            membership,
            organization: invitation.org,
            invitationId: invitation.id,
          };
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('User is already a member of this organization');
        }
        throw err;
      }
    },
  };
}

export type MembersRepository = ReturnType<typeof createMembersRepository>;
