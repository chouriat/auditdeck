import { RepositoryValidationError } from '../errors.js';
import { type PrismaClient } from '../generated/prisma/client.js';
import {
  assertOrgExists,
  requireAuditInOrg,
  requireMemberUserInOrg,
  requireOrgId,
  toInputJson,
} from './_guards.js';

export interface RecordActivityInput {
  readonly actorId?: string | null;
  readonly action: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly meta?: unknown;
}

export interface ListActivityFilter {
  readonly auditId?: string;
  readonly entityType?: string;
  readonly entityId?: string;
  readonly limit?: number;
}

const DEFAULT_ACTIVITY_LIMIT = 50;
const MAX_ACTIVITY_LIMIT = 200;

/**
 * Append-only `ActivityLog` repository (SPEC FR-36, NFR-1, §7.3 & PLAN 2.2 / 2.4).
 * Exposes `record` and `list` only — never `update` or `delete`.
 */
export function createActivityRepository(db: PrismaClient) {
  return {
    async record(orgId: string, input: RecordActivityInput) {
      const cleanOrgId = requireOrgId(orgId);
      const action = input.action.trim();
      const entityType = input.entityType.trim();
      const entityId = input.entityId.trim();

      if (action.length === 0 || entityType.length === 0 || entityId.length === 0) {
        throw new RepositoryValidationError(
          'Activity action, entityType, and entityId must not be empty',
        );
      }

      return db.$transaction(async (tx) => {
        await assertOrgExists(tx, cleanOrgId);

        let actorId: string | null = null;
        if (input.actorId !== undefined && input.actorId !== null) {
          // Cross-tenant guard: actorId MUST be a member of cleanOrgId
          const membership = await requireMemberUserInOrg(tx, cleanOrgId, input.actorId, 'actorId');
          actorId = membership.userId;
        }

        return tx.activityLog.create({
          data: {
            orgId: cleanOrgId,
            actorId,
            action,
            entityType,
            entityId,
            ...(input.meta !== undefined && input.meta !== null
              ? { meta: toInputJson(input.meta) }
              : {}),
          },
          include: {
            actor: {
              select: {
                id: true,
                name: true,
              },
            },
          },
        });
      });
    },

    async list(orgId: string, filter?: ListActivityFilter) {
      const cleanOrgId = requireOrgId(orgId);
      const rawLimit = filter?.limit ?? DEFAULT_ACTIVITY_LIMIT;
      if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > MAX_ACTIVITY_LIMIT) {
        throw new RepositoryValidationError(
          `Activity limit must be between 1 and ${MAX_ACTIVITY_LIMIT}`,
        );
      }

      let verifiedAuditId: string | undefined;
      if (filter?.auditId !== undefined) {
        const audit = await requireAuditInOrg(db, cleanOrgId, filter.auditId);
        verifiedAuditId = audit.id;
      }

      return db.activityLog.findMany({
        where: {
          orgId: cleanOrgId,
          ...(filter?.entityType !== undefined ? { entityType: filter.entityType.trim() } : {}),
          ...(filter?.entityId !== undefined ? { entityId: filter.entityId.trim() } : {}),
          ...(verifiedAuditId !== undefined
            ? {
                OR: [
                  {
                    entityType: 'Audit',
                    entityId: verifiedAuditId,
                  },
                  {
                    meta: {
                      path: ['auditId'],
                      equals: verifiedAuditId,
                    },
                  },
                ],
              }
            : {}),
        },
        include: {
          actor: {
            select: {
              id: true,
              name: true,
            },
          },
        },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        take: rawLimit,
      });
    },
  };
}

export type ActivityRepository = ReturnType<typeof createActivityRepository>;
