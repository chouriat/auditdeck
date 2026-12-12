import { OrgSettingsSchema, RoleSchema, type OrgSettings, type Role } from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { type PrismaClient } from '../generated/prisma/client.js';
import {
  assertOrgExists,
  isPrismaErrorWithCode,
  requireId,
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

const MEMBER_USER_SELECT = {
  id: true,
  email: true,
  name: true,
  mfaEnabled: true,
  createdAt: true,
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

    async updateOrgSettings(orgId: string, rawSettings: Partial<OrgSettings>) {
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

        if (existing.role === 'OWNER' && parsedRole.data !== 'OWNER') {
          const ownerCount = await tx.membership.count({
            where: { orgId: cleanOrgId, role: 'OWNER' },
          });
          if (ownerCount <= 1) {
            throw new ConflictError('Cannot demote the last Owner of the organization');
          }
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

    async remove(orgId: string, membershipId: string): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanMembershipId = requireId(membershipId, 'membershipId');

      await db.$transaction(async (tx) => {
        const existing = await tx.membership.findFirst({
          where: { id: cleanMembershipId, orgId: cleanOrgId },
        });
        if (!existing) {
          throw new NotFoundError('Member not found');
        }

        if (existing.role === 'OWNER') {
          const ownerCount = await tx.membership.count({
            where: { orgId: cleanOrgId, role: 'OWNER' },
          });
          if (ownerCount <= 1) {
            throw new ConflictError('Cannot remove the last Owner of the organization');
          }
        }

        await tx.membership.delete({ where: { id: existing.id } });
      });
    },
  };
}

export type MembersRepository = ReturnType<typeof createMembersRepository>;
