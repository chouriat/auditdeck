import { ActionStatusSchema, type ActionStatus } from '@auditdeck/core';

import { NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  requireAuditInOrg,
  requireFindingsInAudit,
  requireId,
  requireMemberUserInOrg,
  requireOrgId,
  toInputJson,
} from './_guards.js';

export interface ExternalActionOwner {
  readonly name: string;
  readonly email?: string | null;
}

export interface CreateActionRepoInput {
  readonly title: string;
  readonly description?: string | null;
  readonly linkedFindingIds?: readonly string[];
  readonly ownerUserId?: string | null;
  readonly ownerExternal?: ExternalActionOwner | null;
  readonly dueDate: Date | string;
  readonly resources?: string | null;
}

export interface UpdateActionRepoInput {
  readonly title?: string;
  readonly description?: string | null;
  readonly linkedFindingIds?: readonly string[];
  readonly ownerUserId?: string | null;
  readonly ownerExternal?: ExternalActionOwner | null;
  readonly dueDate?: Date | string;
  readonly resources?: string | null;
  readonly status?: ActionStatus;
}

const ACTION_INCLUDE = {
  ownerUser: {
    select: {
      id: true,
      name: true,
    },
  },
  actionFindings: {
    include: {
      finding: {
        select: {
          id: true,
          code: true,
          title: true,
        },
      },
    },
  },
} as const;

type ActionWithRelations = Awaited<ReturnType<PrismaClient['action']['findFirstOrThrow']>> & {
  readonly ownerUser: { readonly id: string; readonly name: string } | null;
  readonly actionFindings: readonly {
    readonly findingId: string;
    readonly finding: {
      readonly id: string;
      readonly code: string;
      readonly title: string;
    };
  }[];
};

function parseDueDate(value: Date | string): Date {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new RepositoryValidationError('Invalid action dueDate');
  }
  return date;
}

function normalizeOwnerExternal(
  raw: ExternalActionOwner | null | undefined,
): ExternalActionOwner | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  const name = raw.name.trim();
  if (name.length === 0) {
    throw new RepositoryValidationError('External owner name must not be empty');
  }
  const email = raw.email?.trim() || null;
  return email !== null ? { name, email } : { name };
}

/**
 * Always hydrates `ownerName` from `ownerUser.name` (or `ownerExternal.name` when no member user is
 * assigned) so callers feeding `buildReportModel` always pass human names, never raw user IDs or
 * email addresses.
 */
function mapActionRecord(row: ActionWithRelations) {
  const ext =
    typeof row.ownerExternal === 'object' &&
    row.ownerExternal !== null &&
    !Array.isArray(row.ownerExternal)
      ? (row.ownerExternal as { readonly name?: unknown; readonly email?: unknown })
      : null;
  const externalName =
    ext && typeof ext.name === 'string' && ext.name.trim().length > 0 ? ext.name.trim() : null;
  const externalEmail =
    ext && typeof ext.email === 'string' && ext.email.trim().length > 0 ? ext.email.trim() : null;

  const typedOwnerExternal: ExternalActionOwner | null =
    externalName !== null
      ? externalEmail !== null
        ? { name: externalName, email: externalEmail }
        : { name: externalName }
      : null;

  return {
    ...row,
    ownerExternal: typedOwnerExternal,
    ownerName: row.ownerUser?.name ?? externalName,
    linkedFindingIds: row.actionFindings.map((af) => af.findingId),
    linkedFindingCodes: row.actionFindings.map((af) => af.finding.code),
  };
}

export function createActionsRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);

      const rows = await db.action.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
        },
        include: ACTION_INCLUDE,
        orderBy: [{ dueDate: 'asc' }, { createdAt: 'asc' }],
      });

      return rows.map((row) => mapActionRecord(row as unknown as ActionWithRelations));
    },

    async getById(orgId: string, actionId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanActionId = requireId(actionId, 'actionId');
      const row = await db.action.findFirst({
        where: {
          id: cleanActionId,
          orgId: cleanOrgId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: ACTION_INCLUDE,
      });
      if (!row) {
        throw new NotFoundError('Action not found');
      }
      return mapActionRecord(row as unknown as ActionWithRelations);
    },

    async create(orgId: string, auditId: string, input: CreateActionRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      const title = input.title.trim();
      if (title.length === 0 || title.length > 300) {
        throw new RepositoryValidationError('Action title must be 1..300 characters');
      }
      const dueDate = parseDueDate(input.dueDate);
      const ownerExternal = normalizeOwnerExternal(input.ownerExternal);
      const hasOwnerUser = input.ownerUserId !== undefined && input.ownerUserId !== null;
      if (hasOwnerUser && ownerExternal !== null) {
        throw new RepositoryValidationError(
          'Action cannot specify both ownerUserId and ownerExternal',
        );
      }

      return db.$transaction(async (tx) => {
        // 1. Cross-tenant guard: auditId MUST belong to cleanOrgId
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);

        // 2. Cross-tenant guard: ownerUserId (if present) MUST be a member of cleanOrgId
        let ownerUserId: string | null = null;
        if (hasOwnerUser) {
          const member = await requireMemberUserInOrg(
            tx,
            cleanOrgId,
            input.ownerUserId!,
            'ownerUserId',
          );
          ownerUserId = member.userId;
        }

        // 3. Cross-audit/cross-tenant guard: linkedFindingIds MUST belong to (cleanOrgId, audit.id)
        const validFindingIds = await requireFindingsInAudit(
          tx,
          cleanOrgId,
          audit.id,
          input.linkedFindingIds ?? [],
        );

        const created = await tx.action.create({
          data: {
            orgId: cleanOrgId,
            auditId: audit.id,
            title,
            description: input.description?.trim() || null,
            ownerUserId,
            ...(ownerExternal !== null ? { ownerExternal: toInputJson(ownerExternal) } : {}),
            dueDate,
            resources: input.resources?.trim() || null,
            status: 'TODO',
            ...(validFindingIds.length > 0
              ? {
                  actionFindings: {
                    create: validFindingIds.map((findingId) => ({ findingId })),
                  },
                }
              : {}),
          },
          include: ACTION_INCLUDE,
        });

        return mapActionRecord(created as unknown as ActionWithRelations);
      });
    },

    async update(orgId: string, actionId: string, input: UpdateActionRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanActionId = requireId(actionId, 'actionId');

      return db.$transaction(async (tx) => {
        const existing = await tx.action.findFirst({
          where: {
            id: cleanActionId,
            orgId: cleanOrgId,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Action not found');
        }

        let nextOwnerUserId = existing.ownerUserId;
        if (input.ownerUserId !== undefined) {
          if (input.ownerUserId === null) {
            nextOwnerUserId = null;
          } else {
            const member = await requireMemberUserInOrg(
              tx,
              cleanOrgId,
              input.ownerUserId,
              'ownerUserId',
            );
            nextOwnerUserId = member.userId;
          }
        }

        const nextOwnerExternal =
          input.ownerExternal !== undefined
            ? normalizeOwnerExternal(input.ownerExternal)
            : existing.ownerExternal;

        if (nextOwnerUserId !== null && nextOwnerExternal !== null) {
          throw new RepositoryValidationError(
            'Action cannot specify both ownerUserId and ownerExternal',
          );
        }

        let nextStatus = existing.status;
        if (input.status !== undefined) {
          const parsedStatus = ActionStatusSchema.safeParse(input.status);
          if (!parsedStatus.success) {
            throw new RepositoryValidationError('Invalid action status');
          }
          nextStatus = parsedStatus.data;
        }

        const nextTitle = input.title !== undefined ? input.title.trim() : existing.title;
        if (nextTitle.length === 0 || nextTitle.length > 300) {
          throw new RepositoryValidationError('Action title must be 1..300 characters');
        }

        if (input.linkedFindingIds !== undefined) {
          const validFindingIds = await requireFindingsInAudit(
            tx,
            cleanOrgId,
            existing.auditId,
            input.linkedFindingIds,
          );
          await tx.actionFinding.deleteMany({ where: { actionId: existing.id } });
          if (validFindingIds.length > 0) {
            await tx.actionFinding.createMany({
              data: validFindingIds.map((findingId) => ({
                actionId: existing.id,
                findingId,
              })),
            });
          }
        }

        const updated = await tx.action.update({
          where: { id: existing.id },
          data: {
            title: nextTitle,
            ...(input.description !== undefined
              ? { description: input.description?.trim() || null }
              : {}),
            ownerUserId: nextOwnerUserId,
            ...(input.ownerExternal !== undefined
              ? {
                  ownerExternal:
                    nextOwnerExternal === null ? Prisma.DbNull : toInputJson(nextOwnerExternal),
                }
              : {}),
            ...(input.dueDate !== undefined ? { dueDate: parseDueDate(input.dueDate) } : {}),
            ...(input.resources !== undefined
              ? { resources: input.resources?.trim() || null }
              : {}),
            status: nextStatus,
          },
          include: ACTION_INCLUDE,
        });

        return mapActionRecord(updated as unknown as ActionWithRelations);
      });
    },

    async delete(orgId: string, actionId: string): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanActionId = requireId(actionId, 'actionId');
      const deleted = await db.action.deleteMany({
        where: { id: cleanActionId, orgId: cleanOrgId },
      });
      if (deleted.count === 0) {
        throw new NotFoundError('Action not found');
      }
    },
  };
}

export type ActionsRepository = ReturnType<typeof createActionsRepository>;
