import {
  normalizeTargetIdentifiersForType,
  TargetIdentifiersSchema,
  TargetInputSchema,
  type TargetInput,
  type TargetType,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  assertOrgExists,
  isPrismaErrorWithCode,
  requireAuditeeInOrg,
  requireId,
  requireOrgId,
  requireTargetInOrg,
  toInputJson,
} from './_guards.js';

export interface CreateAuditeeInput {
  readonly name: string;
  readonly isSelf?: boolean;
  readonly contacts?: unknown;
}

export interface UpdateAuditeeInput {
  readonly name?: string;
  readonly contacts?: unknown;
}

export interface CreateTargetRepoInput {
  readonly auditeeId: string;
  readonly name: string;
  readonly type: TargetType;
  readonly identifiers?: Partial<TargetInput['identifiers']>;
  readonly environment: string;
  readonly techStack?: TargetInput['techStack'];
  readonly ownerContact?: TargetInput['ownerContact'];
}

export interface UpdateTargetRepoInput {
  readonly auditeeId?: string;
  readonly name?: string;
  readonly type?: TargetType;
  readonly identifiers?: Partial<TargetInput['identifiers']>;
  readonly environment?: string;
  readonly techStack?: TargetInput['techStack'] | null;
  readonly ownerContact?: TargetInput['ownerContact'] | null;
}

export interface CreateAssetInput {
  readonly auditeeId: string;
  readonly name: string;
  readonly type: string;
  readonly owner?: string | null;
  readonly confidentiality: number;
  readonly integrity: number;
  readonly availability: number;
}

export interface UpdateAssetInput {
  readonly name?: string;
  readonly type?: string;
  readonly owner?: string | null;
  readonly confidentiality?: number;
  readonly integrity?: number;
  readonly availability?: number;
}

function validateCia(value: number, label: string): number {
  if (!Number.isInteger(value) || value < 1 || value > 5) {
    throw new RepositoryValidationError(`${label} must be an integer between 1 and 5`, {
      [label]: 'Must be an integer between 1 and 5',
    });
  }
  return value;
}

export function createTargetsRepository(db: PrismaClient) {
  return {
    async listAuditees(orgId: string) {
      const cleanOrgId = requireOrgId(orgId);
      return db.auditee.findMany({
        where: { orgId: cleanOrgId },
        include: {
          _count: {
            select: {
              targets: true,
              audits: true,
            },
          },
        },
        orderBy: [{ isSelf: 'desc' }, { name: 'asc' }],
      });
    },

    async getAuditeeById(orgId: string, auditeeId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditeeId = requireId(auditeeId, 'auditeeId');
      const auditee = await db.auditee.findFirst({
        where: { id: cleanAuditeeId, orgId: cleanOrgId },
        include: {
          _count: {
            select: {
              targets: true,
              audits: true,
            },
          },
        },
      });
      if (!auditee) {
        throw new NotFoundError('Auditee not found');
      }
      return auditee;
    },

    async getSelfAuditee(orgId: string) {
      const cleanOrgId = requireOrgId(orgId);
      return db.auditee.findFirst({
        where: { orgId: cleanOrgId, isSelf: true },
      });
    },

    async createAuditee(orgId: string, input: CreateAuditeeInput) {
      const cleanOrgId = requireOrgId(orgId);
      const name = input.name.trim();
      if (name.length === 0) {
        throw new RepositoryValidationError('Auditee name must not be empty', {
          name: 'Required',
        });
      }

      return db.$transaction(async (tx) => {
        await assertOrgExists(tx, cleanOrgId);

        if (input.isSelf === true) {
          const existingSelf = await tx.auditee.findFirst({
            where: { orgId: cleanOrgId, isSelf: true },
            select: { id: true },
          });
          if (existingSelf) {
            throw new ConflictError('Organization already has an isSelf auditee');
          }
        }

        return tx.auditee.create({
          data: {
            orgId: cleanOrgId,
            name,
            isSelf: input.isSelf === true,
            ...(input.contacts !== undefined && input.contacts !== null
              ? { contacts: toInputJson(input.contacts) }
              : {}),
          },
        });
      });
    },

    async updateAuditee(orgId: string, auditeeId: string, input: UpdateAuditeeInput) {
      const cleanOrgId = requireOrgId(orgId);
      return db.$transaction(async (tx) => {
        const existing = await requireAuditeeInOrg(tx, cleanOrgId, auditeeId);
        const nextName = input.name !== undefined ? input.name.trim() : existing.name;
        if (nextName.length === 0) {
          throw new RepositoryValidationError('Auditee name must not be empty', {
            name: 'Required',
          });
        }

        return tx.auditee.update({
          where: { id: existing.id },
          data: {
            name: nextName,
            ...(input.contacts !== undefined
              ? {
                  contacts: input.contacts === null ? Prisma.DbNull : toInputJson(input.contacts),
                }
              : {}),
          },
        });
      });
    },

    async deleteAuditee(orgId: string, auditeeId: string): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      try {
        await db.$transaction(async (tx) => {
          const existing = await requireAuditeeInOrg(tx, cleanOrgId, auditeeId);
          if (existing.isSelf) {
            throw new ConflictError('Cannot delete the organization self auditee');
          }
          await tx.auditee.delete({ where: { id: existing.id } });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2003')) {
          throw new ConflictError('Cannot delete auditee while targets or audits reference it');
        }
        throw err;
      }
    },

    async list(
      orgId: string,
      filter?: { readonly auditeeId?: string; readonly type?: TargetType },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      return db.target.findMany({
        where: {
          orgId: cleanOrgId,
          ...(filter?.auditeeId !== undefined
            ? { auditeeId: requireId(filter.auditeeId, 'auditeeId') }
            : {}),
          ...(filter?.type !== undefined ? { type: filter.type } : {}),
        },
        include: {
          auditee: {
            select: {
              id: true,
              name: true,
              isSelf: true,
            },
          },
        },
        orderBy: [{ name: 'asc' }, { createdAt: 'asc' }],
      });
    },

    async getById(orgId: string, targetId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanTargetId = requireId(targetId, 'targetId');
      const target = await db.target.findFirst({
        where: { id: cleanTargetId, orgId: cleanOrgId },
        include: {
          auditee: {
            select: {
              id: true,
              name: true,
              isSelf: true,
            },
          },
        },
      });
      if (!target) {
        throw new NotFoundError('Target not found');
      }
      return target;
    },

    async create(orgId: string, input: CreateTargetRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      const parsed = TargetInputSchema.safeParse({
        auditeeId: input.auditeeId,
        name: input.name,
        type: input.type,
        ...(input.identifiers !== undefined ? { identifiers: input.identifiers } : {}),
        environment: input.environment,
        ...(input.techStack !== undefined ? { techStack: input.techStack } : {}),
        ...(input.ownerContact !== undefined ? { ownerContact: input.ownerContact } : {}),
      });
      if (!parsed.success) {
        throw new RepositoryValidationError(parsed.error.issues[0]?.message ?? 'Invalid target');
      }

      const normalizedIdentifiers = normalizeTargetIdentifiersForType(
        parsed.data.type,
        parsed.data.identifiers,
      );

      return db.$transaction(async (tx) => {
        // Cross-tenant guard: auditeeId MUST belong to cleanOrgId
        const auditee = await requireAuditeeInOrg(tx, cleanOrgId, input.auditeeId);

        return tx.target.create({
          data: {
            orgId: cleanOrgId,
            auditeeId: auditee.id,
            name: parsed.data.name,
            type: parsed.data.type,
            identifiers: toInputJson(normalizedIdentifiers),
            environment: parsed.data.environment,
            ...(parsed.data.techStack !== undefined
              ? { techStack: toInputJson(parsed.data.techStack) }
              : {}),
            ...(parsed.data.ownerContact !== undefined
              ? { ownerContact: toInputJson(parsed.data.ownerContact) }
              : {}),
          },
          include: {
            auditee: {
              select: { id: true, name: true, isSelf: true },
            },
          },
        });
      });
    },

    async update(orgId: string, targetId: string, input: UpdateTargetRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanTargetId = requireId(targetId, 'targetId');

      return db.$transaction(async (tx) => {
        // Lock the target row FOR UPDATE so concurrent audit creation (`FOR SHARE`) and auditee
        // reassignment serialize cleanly without racing.
        const lockedTargets = await tx.$queryRaw<Array<{ id: string }>>`
          SELECT "id"
          FROM "Target"
          WHERE "id" = ${cleanTargetId}
            AND "orgId" = ${cleanOrgId}
          FOR UPDATE
        `;
        if (lockedTargets.length === 0) {
          throw new NotFoundError('Target not found');
        }

        const existing = await requireTargetInOrg(tx, cleanOrgId, cleanTargetId);

        let nextAuditeeId = existing.auditeeId;
        if (input.auditeeId !== undefined && input.auditeeId !== existing.auditeeId) {
          const auditee = await requireAuditeeInOrg(tx, cleanOrgId, input.auditeeId);
          const referencingAuditCount = await tx.auditTarget.count({
            where: { targetId: existing.id },
          });
          if (referencingAuditCount > 0) {
            throw new ConflictError(
              'Cannot move target to a different auditee while referenced by an audit',
            );
          }
          nextAuditeeId = auditee.id;
        }

        const nextName = input.name !== undefined ? input.name.trim() : existing.name;
        const nextEnv =
          input.environment !== undefined ? input.environment.trim() : existing.environment;
        if (nextName.length === 0 || nextEnv.length === 0) {
          throw new RepositoryValidationError('Target name and environment must not be empty');
        }

        const nextType = input.type ?? existing.type;
        let nextIdentifiersJson: Prisma.InputJsonValue | undefined;
        if (input.identifiers !== undefined) {
          const parsedIds = TargetIdentifiersSchema.safeParse(input.identifiers);
          if (!parsedIds.success) {
            throw new RepositoryValidationError(
              parsedIds.error.issues[0]?.message ?? 'Invalid target identifiers',
            );
          }
          nextIdentifiersJson = toInputJson(
            normalizeTargetIdentifiersForType(nextType, parsedIds.data),
          );
        } else if (input.type !== undefined) {
          const existingIds = TargetIdentifiersSchema.safeParse(existing.identifiers);
          nextIdentifiersJson = toInputJson(
            normalizeTargetIdentifiersForType(
              nextType,
              existingIds.success ? existingIds.data : {},
            ),
          );
        }

        return tx.target.update({
          where: { id: existing.id },
          data: {
            auditeeId: nextAuditeeId,
            name: nextName,
            ...(input.type !== undefined ? { type: input.type } : {}),
            ...(nextIdentifiersJson !== undefined ? { identifiers: nextIdentifiersJson } : {}),
            environment: nextEnv,
            ...(input.techStack !== undefined
              ? {
                  techStack:
                    input.techStack === null ? Prisma.DbNull : toInputJson(input.techStack),
                }
              : {}),
            ...(input.ownerContact !== undefined
              ? {
                  ownerContact:
                    input.ownerContact === null ? Prisma.DbNull : toInputJson(input.ownerContact),
                }
              : {}),
          },
          include: {
            auditee: {
              select: { id: true, name: true, isSelf: true },
            },
          },
        });
      });
    },

    async delete(orgId: string, targetId: string): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      try {
        await db.$transaction(async (tx) => {
          const existing = await requireTargetInOrg(tx, cleanOrgId, targetId);
          await tx.target.delete({ where: { id: existing.id } });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2003')) {
          throw new ConflictError('Cannot delete target while referenced by an audit');
        }
        throw err;
      }
    },

    async listAssets(orgId: string, auditeeId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const auditee = await requireAuditeeInOrg(db, cleanOrgId, auditeeId);
      return db.asset.findMany({
        where: { orgId: cleanOrgId, auditeeId: auditee.id },
        orderBy: [{ name: 'asc' }, { id: 'asc' }],
      });
    },

    async getAssetById(orgId: string, assetId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAssetId = requireId(assetId, 'assetId');
      const asset = await db.asset.findFirst({
        where: { id: cleanAssetId, orgId: cleanOrgId },
      });
      if (!asset) {
        throw new NotFoundError('Asset not found');
      }
      return asset;
    },

    async hasAuditorAssignmentOnAuditee(
      orgId: string,
      auditeeId: string,
      userId: string,
    ): Promise<boolean> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditeeId = requireId(auditeeId, 'auditeeId');
      const cleanUserId = requireId(userId, 'userId');
      const count = await db.audit.count({
        where: {
          orgId: cleanOrgId,
          auditeeId: cleanAuditeeId,
          deletedAt: null,
          assignees: {
            some: {
              userId: cleanUserId,
            },
          },
        },
      });
      return count > 0;
    },

    async hasResponderAccessOnAuditee(
      orgId: string,
      auditeeId: string,
      userId: string,
    ): Promise<boolean> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditeeId = requireId(auditeeId, 'auditeeId');
      const cleanUserId = requireId(userId, 'userId');
      const count = await db.audit.count({
        where: {
          orgId: cleanOrgId,
          auditeeId: cleanAuditeeId,
          deletedAt: null,
          responders: {
            some: {
              userId: cleanUserId,
            },
          },
        },
      });
      return count > 0;
    },

    async createAsset(orgId: string, input: CreateAssetInput) {
      const cleanOrgId = requireOrgId(orgId);
      const name = input.name.trim();
      const type = input.type.trim();
      if (name.length === 0 || type.length === 0) {
        throw new RepositoryValidationError('Asset name and type must not be empty');
      }
      const confidentiality = validateCia(input.confidentiality, 'confidentiality');
      const integrity = validateCia(input.integrity, 'integrity');
      const availability = validateCia(input.availability, 'availability');

      return db.$transaction(async (tx) => {
        // Cross-tenant guard: auditeeId MUST belong to cleanOrgId
        const auditee = await requireAuditeeInOrg(tx, cleanOrgId, input.auditeeId);
        return tx.asset.create({
          data: {
            orgId: cleanOrgId,
            auditeeId: auditee.id,
            name,
            type,
            owner: input.owner?.trim() || null,
            confidentiality,
            integrity,
            availability,
          },
        });
      });
    },

    async updateAsset(orgId: string, assetId: string, input: UpdateAssetInput) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAssetId = requireId(assetId, 'assetId');

      return db.$transaction(async (tx) => {
        const existing = await tx.asset.findFirst({
          where: { id: cleanAssetId, orgId: cleanOrgId },
        });
        if (!existing) {
          throw new NotFoundError('Asset not found');
        }

        return tx.asset.update({
          where: { id: existing.id },
          data: {
            ...(input.name !== undefined ? { name: input.name.trim() } : {}),
            ...(input.type !== undefined ? { type: input.type.trim() } : {}),
            ...(input.owner !== undefined ? { owner: input.owner?.trim() || null } : {}),
            ...(input.confidentiality !== undefined
              ? { confidentiality: validateCia(input.confidentiality, 'confidentiality') }
              : {}),
            ...(input.integrity !== undefined
              ? { integrity: validateCia(input.integrity, 'integrity') }
              : {}),
            ...(input.availability !== undefined
              ? { availability: validateCia(input.availability, 'availability') }
              : {}),
          },
        });
      });
    },

    async deleteAsset(orgId: string, assetId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAssetId = requireId(assetId, 'assetId');
      return db.$transaction(async (tx) => {
        const existing = await tx.asset.findFirst({
          where: { id: cleanAssetId, orgId: cleanOrgId },
        });
        if (!existing) {
          throw new NotFoundError('Asset not found');
        }

        const referencingRiskCount = await tx.riskEntry.count({
          where: {
            orgId: cleanOrgId,
            assetIds: {
              has: existing.id,
            },
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (referencingRiskCount > 0) {
          throw new ConflictError('Cannot delete asset while referenced by a risk entry');
        }

        await tx.asset.delete({
          where: { id: existing.id },
        });
        return existing;
      });
    },
  };
}

export type TargetsRepository = ReturnType<typeof createTargetsRepository>;
