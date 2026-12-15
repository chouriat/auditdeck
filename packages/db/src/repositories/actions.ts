import {
  ActionStatusSchema,
  DEFAULT_SLA_DAYS,
  draftActionsFromFindings,
  isOpenFindingStatus,
  selectUncoveredFindingsForDrafting,
  type ActionStatus,
  type AuditStatus,
  type FindingStatus,
  type OrgSettings,
  type RiskLevel,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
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

export interface ActionMutationGuardOptions {
  readonly disallowClosedOrArchived?: boolean;
}

export interface UpdateActionGuardOptions {
  readonly statusOnly?: boolean;
}

const ACTION_INCLUDE = {
  ownerUser: {
    select: {
      id: true,
      name: true,
    },
  },
  actionFindings: {
    orderBy: {
      finding: {
        code: 'asc',
      },
    },
    include: {
      finding: {
        select: {
          id: true,
          code: true,
          title: true,
          riskLevel: true,
          riskScore: true,
          status: true,
          internalOnly: true,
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
      readonly riskLevel: RiskLevel;
      readonly riskScore: number;
      readonly status: FindingStatus;
      readonly internalOnly: boolean;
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
    linkedFindings: row.actionFindings.map((af) => ({
      id: af.finding.id,
      code: af.finding.code,
      title: af.finding.title,
      riskLevel: af.finding.riskLevel,
      riskScore: af.finding.riskScore,
      status: af.finding.status,
      internalOnly: af.finding.internalOnly,
    })),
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

    async create(
      orgId: string,
      auditId: string,
      input: CreateActionRepoInput,
      options?: ActionMutationGuardOptions,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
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
        // 1. Cross-tenant guard + `FOR SHARE` row lock on Audit so concurrent close/archive transitions serialize
        const lockedAudits = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT "id", "status"
          FROM "Audit"
          WHERE "id" = ${cleanAuditId}
            AND "orgId" = ${cleanOrgId}
            AND "deletedAt" IS NULL
          FOR SHARE
        `);
        const lockedAudit = lockedAudits[0];
        if (!lockedAudit) {
          throw new NotFoundError('Audit not found');
        }
        if (
          lockedAudit.status === 'ARCHIVED' ||
          (options?.disallowClosedOrArchived && lockedAudit.status === 'CLOSED')
        ) {
          throw new ConflictError(`Cannot create actions while audit is ${lockedAudit.status}`);
        }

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

        // 3. Cross-audit/cross-tenant guard: linkedFindingIds MUST belong to (cleanOrgId, lockedAudit.id)
        const validFindingIds = await requireFindingsInAudit(
          tx,
          cleanOrgId,
          lockedAudit.id,
          input.linkedFindingIds ?? [],
        );

        const created = await tx.action.create({
          data: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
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

    /**
     * Atomically generates Next Steps draft actions for open findings on `auditId` that do not yet
     * have a linked action, holding a `FOR UPDATE` lock on the parent `Audit` row so concurrent
     * `POST /audits/:id/actions/generate` requests never produce duplicate actions (FR-51, PLAN 6.1).
     */
    async generateForAudit(
      orgId: string,
      auditId: string,
      settings: Pick<OrgSettings, 'slaDays'> = { slaDays: DEFAULT_SLA_DAYS },
      now: Date = new Date(),
      options?: ActionMutationGuardOptions,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      return db.$transaction(async (tx) => {
        const lockedAudits = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT "id", "status"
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
        if (
          lockedAudit.status === 'ARCHIVED' ||
          (options?.disallowClosedOrArchived && lockedAudit.status === 'CLOSED')
        ) {
          throw new ConflictError(`Cannot generate actions while audit is ${lockedAudit.status}`);
        }

        const [auditFindings, existingActionLinks] = await Promise.all([
          tx.finding.findMany({
            where: {
              orgId: cleanOrgId,
              auditId: lockedAudit.id,
            },
            orderBy: [{ code: 'asc' }, { createdAt: 'asc' }],
            select: {
              id: true,
              code: true,
              title: true,
              likelihood: true,
              impact: true,
              riskLevel: true,
              status: true,
              remediation: true,
            },
          }),
          tx.actionFinding.findMany({
            where: {
              action: {
                orgId: cleanOrgId,
                auditId: lockedAudit.id,
              },
            },
            select: {
              findingId: true,
            },
          }),
        ]);

        const openFindings = auditFindings.filter((f) => isOpenFindingStatus(f.status));
        const coveredIds = new Set(existingActionLinks.map((link) => link.findingId));
        const skippedCoveredFindingCount = openFindings.filter((f) => coveredIds.has(f.id)).length;
        const uncoveredFindings = selectUncoveredFindingsForDrafting(openFindings, coveredIds);
        const drafts = draftActionsFromFindings(uncoveredFindings, settings, now);

        const createdRows: ReturnType<typeof mapActionRecord>[] = [];
        for (const draft of drafts) {
          const created = await tx.action.create({
            data: {
              orgId: cleanOrgId,
              auditId: lockedAudit.id,
              title: draft.title,
              description: draft.description,
              dueDate: draft.dueDate,
              status: draft.status,
              ...(draft.linkedFindingIds.length > 0
                ? {
                    actionFindings: {
                      create: draft.linkedFindingIds.map((findingId) => ({ findingId })),
                    },
                  }
                : {}),
            },
            include: ACTION_INCLUDE,
          });
          createdRows.push(mapActionRecord(created as unknown as ActionWithRelations));
        }

        const allRows = await tx.action.findMany({
          where: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
          },
          include: ACTION_INCLUDE,
          orderBy: [{ dueDate: 'asc' }, { createdAt: 'asc' }],
        });

        return {
          created: createdRows,
          actions: allRows.map((row) => mapActionRecord(row as unknown as ActionWithRelations)),
          skippedCoveredFindingCount,
        };
      });
    },

    async update(
      orgId: string,
      actionId: string,
      input: UpdateActionRepoInput,
      options?: UpdateActionGuardOptions,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanActionId = requireId(actionId, 'actionId');

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            auditId: string;
            auditStatus: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT act."id", act."auditId", a."status" AS "auditStatus"
          FROM "Action" act
          INNER JOIN "Audit" a ON a."id" = act."auditId"
          WHERE act."id" = ${cleanActionId}
            AND act."orgId" = ${cleanOrgId}
            AND a."orgId" = ${cleanOrgId}
            AND a."deletedAt" IS NULL
          FOR SHARE OF a FOR UPDATE OF act
        `);
        const locked = lockedRows[0];
        if (!locked) {
          throw new NotFoundError('Action not found');
        }
        if (locked.auditStatus === 'ARCHIVED') {
          throw new ConflictError('Cannot update actions while audit is ARCHIVED');
        }
        if (!options?.statusOnly && locked.auditStatus === 'CLOSED') {
          throw new ConflictError('Cannot modify action details while audit is CLOSED');
        }

        const existing = await tx.action.findUnique({
          where: { id: locked.id },
        });
        if (!existing) {
          throw new NotFoundError('Action not found');
        }

        const normalizedInputExternal =
          input.ownerExternal !== undefined ? normalizeOwnerExternal(input.ownerExternal) : null;

        if (
          input.ownerUserId !== undefined &&
          input.ownerUserId !== null &&
          input.ownerExternal !== undefined &&
          normalizedInputExternal !== null
        ) {
          throw new RepositoryValidationError(
            'Action cannot specify both ownerUserId and ownerExternal',
          );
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
        } else if (input.ownerExternal !== undefined && normalizedInputExternal !== null) {
          // Switching to an external owner automatically clears any prior member owner
          nextOwnerUserId = null;
        }

        const shouldClearExternalAutomatically =
          input.ownerUserId !== undefined &&
          input.ownerUserId !== null &&
          input.ownerExternal === undefined;

        const nextOwnerExternal =
          input.ownerExternal !== undefined
            ? normalizedInputExternal
            : shouldClearExternalAutomatically
              ? null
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

        const shouldWriteOwnerExternal =
          input.ownerExternal !== undefined || shouldClearExternalAutomatically;

        const updated = await tx.action.update({
          where: { id: existing.id },
          data: {
            title: nextTitle,
            ...(input.description !== undefined
              ? { description: input.description?.trim() || null }
              : {}),
            ownerUserId: nextOwnerUserId,
            ...(shouldWriteOwnerExternal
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

    async delete(
      orgId: string,
      actionId: string,
      options?: ActionMutationGuardOptions,
    ): Promise<{ readonly id: string; readonly auditId: string; readonly title: string }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanActionId = requireId(actionId, 'actionId');

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            auditId: string;
            title: string;
            auditStatus: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT act."id", act."auditId", act."title", a."status" AS "auditStatus"
          FROM "Action" act
          INNER JOIN "Audit" a ON a."id" = act."auditId"
          WHERE act."id" = ${cleanActionId}
            AND act."orgId" = ${cleanOrgId}
            AND a."orgId" = ${cleanOrgId}
            AND a."deletedAt" IS NULL
          FOR SHARE OF a FOR UPDATE OF act
        `);
        const locked = lockedRows[0];
        if (!locked) {
          throw new NotFoundError('Action not found');
        }
        if (
          locked.auditStatus === 'ARCHIVED' ||
          (options?.disallowClosedOrArchived && locked.auditStatus === 'CLOSED')
        ) {
          throw new ConflictError(`Cannot delete actions while audit is ${locked.auditStatus}`);
        }

        await tx.action.delete({
          where: { id: locked.id },
        });

        return {
          id: locked.id,
          auditId: locked.auditId,
          title: locked.title,
        };
      });
    },
  };
}

export type ActionsRepository = ReturnType<typeof createActionsRepository>;
