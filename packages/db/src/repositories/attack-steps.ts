import {
  isAuditChecklistEditable,
  reorderAttackStepIds,
  type AuditStatus,
  type RiskLevel,
} from '@auditdeck/core';

import { ConflictError, NotFoundError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  dedupeTrimmedIds,
  requireAuditInOrg,
  requireFindingsInAudit,
  requireId,
  requireOrgId,
  type DbClientOrTx,
} from './_guards.js';

export interface CreateAttackStepRepoInput {
  readonly description: string;
  readonly at?: Date | null;
  readonly order?: number;
  readonly findingIds?: readonly string[];
  readonly evidenceIds?: readonly string[];
}

export interface UpdateAttackStepRepoInput {
  readonly description?: string;
  readonly at?: Date | null;
  readonly order?: number;
  readonly findingIds?: readonly string[];
  readonly evidenceIds?: readonly string[];
}

export interface AttackStepLinkedFindingRecord {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
}

export interface AttackStepLinkedEvidenceRecord {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface AttackStepRecord {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly order: number;
  readonly at: Date | null;
  readonly description: string;
  readonly findingIds: readonly string[];
  readonly evidenceIds: readonly string[];
  readonly findings: readonly AttackStepLinkedFindingRecord[];
  readonly evidence: readonly AttackStepLinkedEvidenceRecord[];
}

export interface AttackStepMutationOptions {
  readonly requireEditableAudit?: boolean;
}

async function requireEvidenceInAudit(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
  evidenceIds: readonly string[],
): Promise<readonly string[]> {
  const cleanOrgId = requireOrgId(orgId);
  const cleanAuditId = requireId(auditId, 'auditId');
  const uniqueIds = dedupeTrimmedIds(evidenceIds, 'evidenceId');
  if (uniqueIds.length === 0) {
    return [];
  }
  const count = await tx.evidence.count({
    where: {
      id: { in: [...uniqueIds] },
      orgId: cleanOrgId,
      auditId: cleanAuditId,
      audit: {
        orgId: cleanOrgId,
        deletedAt: null,
      },
    },
  });
  if (count !== uniqueIds.length) {
    throw new NotFoundError('Evidence not found in audit');
  }
  return uniqueIds;
}

async function lockAuditForAttackStepsTx(
  tx: Prisma.TransactionClient,
  orgId: string,
  auditId: string,
  requireEditableAudit: boolean,
): Promise<{ readonly id: string; readonly status: AuditStatus }> {
  const rows = await tx.$queryRaw<Array<{ id: string; status: AuditStatus }>>(Prisma.sql`
    SELECT "id", "status"
    FROM "Audit"
    WHERE "id" = ${auditId}
      AND "orgId" = ${orgId}
      AND "deletedAt" IS NULL
    FOR UPDATE
  `);
  const locked = rows[0];
  if (!locked) {
    throw new NotFoundError('Audit not found');
  }
  if (requireEditableAudit && !isAuditChecklistEditable(locked.status)) {
    throw new ConflictError(`Cannot modify attack narrative while audit is ${locked.status}`);
  }
  return locked;
}

async function loadHydratedAttackStepsTx(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
): Promise<readonly AttackStepRecord[]> {
  const rows = await tx.attackStep.findMany({
    where: {
      orgId,
      auditId,
    },
    orderBy: [{ order: 'asc' }, { id: 'asc' }],
  });

  if (rows.length === 0) {
    return [];
  }

  const allFindingIds = [...new Set(rows.flatMap((row) => row.findingIds))];
  const allEvidenceIds = [...new Set(rows.flatMap((row) => row.evidenceIds))];

  const [findingRows, evidenceRows] = await Promise.all([
    allFindingIds.length > 0
      ? tx.finding.findMany({
          where: {
            id: { in: allFindingIds },
            orgId,
            auditId,
          },
          select: {
            id: true,
            code: true,
            title: true,
            riskLevel: true,
          },
        })
      : Promise.resolve([]),
    allEvidenceIds.length > 0
      ? tx.evidence.findMany({
          where: {
            id: { in: allEvidenceIds },
            orgId,
            auditId,
          },
          select: {
            id: true,
            fileName: true,
            contentType: true,
            size: true,
            internalOnly: true,
          },
        })
      : Promise.resolve([]),
  ]);

  const findingById = new Map(findingRows.map((f) => [f.id, f] as const));
  const evidenceById = new Map(evidenceRows.map((e) => [e.id, e] as const));

  return rows.map((row) => {
    const findings = row.findingIds
      .map((id) => findingById.get(id))
      .filter((f): f is NonNullable<typeof f> => f !== undefined);
    const evidence = row.evidenceIds
      .map((id) => evidenceById.get(id))
      .filter((e): e is NonNullable<typeof e> => e !== undefined);
    return {
      id: row.id,
      orgId: row.orgId,
      auditId: row.auditId,
      order: row.order,
      at: row.at,
      description: row.description,
      findingIds: findings.map((f) => f.id),
      evidenceIds: evidence.map((e) => e.id),
      findings,
      evidence,
    };
  });
}

async function applyStepSequenceTx(
  tx: Prisma.TransactionClient,
  orgId: string,
  auditId: string,
  orderedIds: readonly string[],
  currentOrderById: ReadonlyMap<string, number>,
): Promise<void> {
  for (const [idx, stepId] of orderedIds.entries()) {
    const nextOrder = idx + 1;
    if (currentOrderById.get(stepId) !== nextOrder) {
      await tx.attackStep.updateMany({
        where: {
          id: stepId,
          orgId,
          auditId,
        },
        data: {
          order: nextOrder,
        },
      });
    }
  }
}

export function createAttackStepsRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string): Promise<readonly AttackStepRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      return loadHydratedAttackStepsTx(db, cleanOrgId, audit.id);
    },

    async getById(orgId: string, attackStepId: string): Promise<AttackStepRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanStepId = requireId(attackStepId, 'attackStepId');
      const row = await db.attackStep.findFirst({
        where: {
          id: cleanStepId,
          orgId: cleanOrgId,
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
      if (!row) {
        throw new NotFoundError('Attack step not found');
      }
      const steps = await loadHydratedAttackStepsTx(db, cleanOrgId, row.auditId);
      const found = steps.find((step) => step.id === row.id);
      if (!found) {
        throw new NotFoundError('Attack step not found');
      }
      return found;
    },

    async create(
      orgId: string,
      auditId: string,
      input: CreateAttackStepRepoInput,
      options?: AttackStepMutationOptions,
    ): Promise<{ readonly step: AttackStepRecord; readonly steps: readonly AttackStepRecord[] }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      return db.$transaction(async (tx) => {
        await lockAuditForAttackStepsTx(
          tx,
          cleanOrgId,
          cleanAuditId,
          options?.requireEditableAudit === true,
        );

        const validFindingIds = await requireFindingsInAudit(
          tx,
          cleanOrgId,
          cleanAuditId,
          input.findingIds ?? [],
        );
        const validEvidenceIds = await requireEvidenceInAudit(
          tx,
          cleanOrgId,
          cleanAuditId,
          input.evidenceIds ?? [],
        );

        const existingRows = await tx.attackStep.findMany({
          where: {
            orgId: cleanOrgId,
            auditId: cleanAuditId,
          },
          select: {
            id: true,
            order: true,
          },
          orderBy: [{ order: 'asc' }, { id: 'asc' }],
        });

        const initialOrder = existingRows.length + 1;
        const created = await tx.attackStep.create({
          data: {
            orgId: cleanOrgId,
            auditId: cleanAuditId,
            order: initialOrder,
            at: input.at ?? null,
            description: input.description.trim(),
            findingIds: [...validFindingIds],
            evidenceIds: [...validEvidenceIds],
          },
          select: {
            id: true,
            order: true,
          },
        });

        const currentOrderById = new Map<string, number>([
          ...existingRows.map((row) => [row.id, row.order] as const),
          [created.id, created.order],
        ]);
        const currentIds = [...existingRows.map((row) => row.id), created.id];
        const targetSequence =
          input.order !== undefined
            ? reorderAttackStepIds(currentIds, created.id, input.order)
            : currentIds;

        await applyStepSequenceTx(tx, cleanOrgId, cleanAuditId, targetSequence, currentOrderById);

        const steps = await loadHydratedAttackStepsTx(tx, cleanOrgId, cleanAuditId);
        const createdRecord = steps.find((entry) => entry.id === created.id);
        if (!createdRecord) {
          throw new NotFoundError('Attack step not found');
        }
        return {
          step: createdRecord,
          steps,
        };
      });
    },

    async update(
      orgId: string,
      attackStepId: string,
      input: UpdateAttackStepRepoInput,
      options?: AttackStepMutationOptions,
    ): Promise<{
      readonly step: AttackStepRecord;
      readonly steps: readonly AttackStepRecord[];
      readonly previousOrder: number;
    }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanStepId = requireId(attackStepId, 'attackStepId');

      return db.$transaction(async (tx) => {
        const preflight = await tx.attackStep.findFirst({
          where: {
            id: cleanStepId,
            orgId: cleanOrgId,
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
        if (!preflight) {
          throw new NotFoundError('Attack step not found');
        }

        await lockAuditForAttackStepsTx(
          tx,
          cleanOrgId,
          preflight.auditId,
          options?.requireEditableAudit === true,
        );

        const lockedStep = await tx.attackStep.findFirst({
          where: {
            id: cleanStepId,
            orgId: cleanOrgId,
            auditId: preflight.auditId,
          },
        });
        if (!lockedStep) {
          throw new NotFoundError('Attack step not found');
        }

        const validFindingIds =
          input.findingIds !== undefined
            ? await requireFindingsInAudit(tx, cleanOrgId, preflight.auditId, input.findingIds)
            : undefined;
        const validEvidenceIds =
          input.evidenceIds !== undefined
            ? await requireEvidenceInAudit(tx, cleanOrgId, preflight.auditId, input.evidenceIds)
            : undefined;

        if (
          input.description !== undefined ||
          input.at !== undefined ||
          validFindingIds !== undefined ||
          validEvidenceIds !== undefined
        ) {
          await tx.attackStep.updateMany({
            where: {
              id: lockedStep.id,
              orgId: cleanOrgId,
              auditId: preflight.auditId,
            },
            data: {
              ...(input.description !== undefined ? { description: input.description.trim() } : {}),
              ...(input.at !== undefined ? { at: input.at } : {}),
              ...(validFindingIds !== undefined ? { findingIds: [...validFindingIds] } : {}),
              ...(validEvidenceIds !== undefined ? { evidenceIds: [...validEvidenceIds] } : {}),
            },
          });
        }

        const allRows = await tx.attackStep.findMany({
          where: {
            orgId: cleanOrgId,
            auditId: preflight.auditId,
          },
          select: {
            id: true,
            order: true,
          },
          orderBy: [{ order: 'asc' }, { id: 'asc' }],
        });

        const currentIds = allRows.map((row) => row.id);
        const currentOrderById = new Map(allRows.map((row) => [row.id, row.order] as const));
        const targetSequence =
          input.order !== undefined
            ? reorderAttackStepIds(currentIds, lockedStep.id, input.order)
            : currentIds;

        await applyStepSequenceTx(
          tx,
          cleanOrgId,
          preflight.auditId,
          targetSequence,
          currentOrderById,
        );

        const steps = await loadHydratedAttackStepsTx(tx, cleanOrgId, preflight.auditId);
        const updatedRecord = steps.find((entry) => entry.id === lockedStep.id);
        if (!updatedRecord) {
          throw new NotFoundError('Attack step not found');
        }
        return {
          step: updatedRecord,
          steps,
          previousOrder: lockedStep.order,
        };
      });
    },

    async delete(
      orgId: string,
      attackStepId: string,
      options?: AttackStepMutationOptions,
    ): Promise<{
      readonly deletedStep: {
        readonly id: string;
        readonly auditId: string;
        readonly order: number;
      };
      readonly steps: readonly AttackStepRecord[];
    }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanStepId = requireId(attackStepId, 'attackStepId');

      return db.$transaction(async (tx) => {
        const preflight = await tx.attackStep.findFirst({
          where: {
            id: cleanStepId,
            orgId: cleanOrgId,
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
        if (!preflight) {
          throw new NotFoundError('Attack step not found');
        }

        await lockAuditForAttackStepsTx(
          tx,
          cleanOrgId,
          preflight.auditId,
          options?.requireEditableAudit === true,
        );

        const lockedStep = await tx.attackStep.findFirst({
          where: {
            id: cleanStepId,
            orgId: cleanOrgId,
            auditId: preflight.auditId,
          },
          select: {
            id: true,
            auditId: true,
            order: true,
          },
        });
        if (!lockedStep) {
          throw new NotFoundError('Attack step not found');
        }

        await tx.attackStep.deleteMany({
          where: {
            id: lockedStep.id,
            orgId: cleanOrgId,
            auditId: preflight.auditId,
          },
        });

        const remainingRows = await tx.attackStep.findMany({
          where: {
            orgId: cleanOrgId,
            auditId: preflight.auditId,
          },
          select: {
            id: true,
            order: true,
          },
          orderBy: [{ order: 'asc' }, { id: 'asc' }],
        });

        const remainingOrderById = new Map(
          remainingRows.map((row) => [row.id, row.order] as const),
        );
        await applyStepSequenceTx(
          tx,
          cleanOrgId,
          preflight.auditId,
          remainingRows.map((row) => row.id),
          remainingOrderById,
        );

        const steps = await loadHydratedAttackStepsTx(tx, cleanOrgId, preflight.auditId);
        return {
          deletedStep: lockedStep,
          steps,
        };
      });
    },
  };
}

export type AttackStepsRepository = ReturnType<typeof createAttackStepsRepository>;
