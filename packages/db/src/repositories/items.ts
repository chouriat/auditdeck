import {
  createCustomAuditItem,
  isAuditChecklistEditable,
  ItemResultSchema,
  type AuditStatus,
  type CustomAuditItemInput,
  type GeneratedAuditItem,
  type ItemResult,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import { syncAuditControlStatusesTx } from './_controls.js';
import {
  isPrismaErrorWithCode,
  requireAuditInOrg,
  requireId,
  requireMemberUserInOrg,
  requireOrgId,
  toInputJson,
} from './_guards.js';

export interface UpdateAuditItemResultInput {
  readonly auditId?: string;
  readonly result?: ItemResult;
  readonly notes?: string | null;
  readonly testedById?: string | null;
  readonly testedAt?: Date | null;
}

const ITEM_TESTED_BY_SELECT = {
  id: true,
  name: true,
} as const;

const ITEM_INCLUDE = {
  testedBy: {
    select: ITEM_TESTED_BY_SELECT,
  },
  _count: {
    select: {
      evidence: true,
      comments: true,
      findingItems: true,
    },
  },
} as const;

/**
 * `AuditItem` has no `orgId` column per SPEC §8, so EVERY query and write in this repository
 * scopes through `audit: { orgId, deletedAt: null }` (and verifies `requireAuditInOrg` inside
 * transactions before writing).
 */
export function createItemsRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);

      return db.auditItem.findMany({
        where: {
          auditId: audit.id,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: ITEM_INCLUDE,
        orderBy: [{ sortOrder: 'asc' }, { itemKey: 'asc' }],
      });
    },

    async getById(orgId: string, itemId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanItemId = requireId(itemId, 'itemId');

      const item = await db.auditItem.findFirst({
        where: {
          id: cleanItemId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: ITEM_INCLUDE,
      });
      if (!item) {
        throw new NotFoundError('Audit item not found');
      }
      return item;
    },

    async createManyForAudit(
      orgId: string,
      auditId: string,
      generatedItems: readonly GeneratedAuditItem[],
    ) {
      const cleanOrgId = requireOrgId(orgId);
      try {
        return await db.$transaction(async (tx) => {
          const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);
          if (generatedItems.length > 0) {
            await tx.auditItem.createMany({
              data: generatedItems.map((item) => ({
                auditId: audit.id,
                templateKey: item.templateKey,
                areaKey: item.areaKey,
                itemKey: item.itemKey,
                title: item.title,
                guidance: toInputJson(item.guidance),
                isCustom: item.isCustom,
                result: item.result,
                sortOrder: item.sortOrder,
              })),
            });
            await syncAuditControlStatusesTx(tx, cleanOrgId, audit.id);
          }

          return tx.auditItem.findMany({
            where: {
              auditId: audit.id,
              audit: { orgId: cleanOrgId, deletedAt: null },
            },
            include: ITEM_INCLUDE,
            orderBy: [{ sortOrder: 'asc' }, { itemKey: 'asc' }],
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('Duplicate item key in audit');
        }
        throw err;
      }
    },

    async createCustom(
      orgId: string,
      auditId: string,
      rawInput: Partial<CustomAuditItemInput> & {
        readonly areaKey: string;
        readonly title: string;
      },
      options?: { readonly requireEditableAudit?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      try {
        return await db.$transaction(async (tx) => {
          // Lock the parent Audit row `FOR UPDATE` so concurrent custom-item creations serialize
          // sequential `CUST-01…` keys without unique-constraint races AND verify editable status
          // inside the transaction.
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
          if (options?.requireEditableAudit && !isAuditChecklistEditable(lockedAudit.status)) {
            throw new ConflictError(
              `Cannot add custom checklist items while audit is ${lockedAudit.status}`,
            );
          }

          const existingItems = await tx.auditItem.findMany({
            where: {
              auditId: lockedAudit.id,
              audit: { orgId: cleanOrgId, deletedAt: null },
            },
            select: {
              itemKey: true,
              sortOrder: true,
            },
          });

          let generated: GeneratedAuditItem;
          try {
            generated = createCustomAuditItem(rawInput, existingItems);
          } catch (err) {
            throw new RepositoryValidationError(
              err instanceof Error ? err.message : 'Invalid custom item input',
            );
          }

          const createdItem = await tx.auditItem.create({
            data: {
              auditId: lockedAudit.id,
              templateKey: generated.templateKey,
              areaKey: generated.areaKey,
              itemKey: generated.itemKey,
              title: generated.title,
              guidance: toInputJson(generated.guidance),
              isCustom: true,
              result: generated.result,
              sortOrder: generated.sortOrder,
            },
            include: ITEM_INCLUDE,
          });
          if (generated.guidance.controls.length > 0) {
            await syncAuditControlStatusesTx(tx, cleanOrgId, lockedAudit.id);
          }
          return createdItem;
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('Duplicate item key in audit');
        }
        throw err;
      }
    },

    async updateResult(
      orgId: string,
      itemId: string,
      input: UpdateAuditItemResultInput,
      options?: { readonly requireEditableAudit?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanItemId = requireId(itemId, 'itemId');
      const cleanAuditId =
        input.auditId !== undefined ? requireId(input.auditId, 'auditId') : undefined;

      return db.$transaction(async (tx) => {
        // 1. Lock the parent Audit row `FOR SHARE` inside the transaction (scoped to `cleanOrgId`
        // and `deletedAt IS NULL`) BEFORE touching `AuditItem`. Concurrent item writes run in
        // parallel with each other (`FOR SHARE` + `FOR SHARE`), while `audits.transitionStatus`
        // (`FOR UPDATE`) and item writes strictly serialize so no item write can land after an
        // audit has transitioned to `PUBLISHED` / `CLOSED` / `ARCHIVED`.
        const lockedAudits =
          cleanAuditId !== undefined
            ? await tx.$queryRaw<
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
              `)
            : await tx.$queryRaw<
                Array<{
                  id: string;
                  status: AuditStatus;
                }>
              >(Prisma.sql`
                SELECT a."id", a."status"
                FROM "Audit" a
                INNER JOIN "AuditItem" ai ON ai."auditId" = a."id"
                WHERE ai."id" = ${cleanItemId}
                  AND a."orgId" = ${cleanOrgId}
                  AND a."deletedAt" IS NULL
                FOR SHARE OF a
              `);

        const lockedAudit = lockedAudits[0];
        if (!lockedAudit) {
          throw new NotFoundError('Audit item not found');
        }

        // 2. Load the item by `id`, `auditId`, and `orgId` before checking editable status so
        // cross-audit or nonexistent item IDs always return 404 NOT_FOUND.
        const existing = await tx.auditItem.findFirst({
          where: {
            id: cleanItemId,
            auditId: lockedAudit.id,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Audit item not found');
        }

        if (options?.requireEditableAudit && !isAuditChecklistEditable(lockedAudit.status)) {
          throw new ConflictError(
            `Cannot update checklist items while audit is ${lockedAudit.status}`,
          );
        }

        let validatedResult = existing.result;
        if (input.result !== undefined) {
          const parsed = ItemResultSchema.safeParse(input.result);
          if (!parsed.success) {
            throw new RepositoryValidationError('Invalid checklist item result');
          }
          validatedResult = parsed.data;
        }

        let nextTestedById = existing.testedById;
        if (input.testedById !== undefined) {
          if (input.testedById === null) {
            nextTestedById = null;
          } else {
            const member = await requireMemberUserInOrg(
              tx,
              cleanOrgId,
              input.testedById,
              'testedById',
            );
            nextTestedById = member.userId;
          }
        } else if (input.result !== undefined && validatedResult === 'NOT_STARTED') {
          nextTestedById = null;
        }

        const nextTestedAt =
          input.testedAt !== undefined
            ? input.testedAt
            : input.result !== undefined
              ? validatedResult === 'NOT_STARTED'
                ? null
                : new Date()
              : existing.testedAt;

        const updatedItem = await tx.auditItem.update({
          where: { id: existing.id },
          data: {
            result: validatedResult,
            ...(input.notes !== undefined ? { notes: input.notes } : {}),
            testedById: nextTestedById,
            testedAt: nextTestedAt,
          },
          include: ITEM_INCLUDE,
        });

        if (input.result !== undefined && validatedResult !== existing.result) {
          await syncAuditControlStatusesTx(tx, cleanOrgId, lockedAudit.id);
        }

        return updatedItem;
      });
    },
  };
}

export type ItemsRepository = ReturnType<typeof createItemsRepository>;
