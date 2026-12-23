import {
  isAuditEditableForRetest,
  MAX_LONG_TEXT_LENGTH,
  RetestOutcomeSchema,
  SENTENCE_AUDIT_STATUS_LABELS,
  validateRetestItemOutcome,
  type AuditStatus,
  type RetestOutcome,
  type RetestSourceSnapshot,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  dedupeTrimmedIds,
  requireAuditInOrg,
  requireId,
  requireMemberUserInOrg,
  requireOrgId,
  type DbClientOrTx,
} from './_guards.js';
import { parseRetestSourceSnapshot } from './_retest.js';

export interface UpdateRetestItemRepoInput {
  readonly outcome?: RetestOutcome;
  readonly notes?: string | null;
  readonly evidenceIds?: readonly string[];
}

export interface RetestItemLinkedEvidenceRecord {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface RetestItemRecord {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly sourceFindingId: string | null;
  readonly sourceSnapshot: RetestSourceSnapshot;
  readonly outcome: RetestOutcome;
  readonly notes: string | null;
  readonly evidenceIds: readonly string[];
  readonly evidence: readonly RetestItemLinkedEvidenceRecord[];
  readonly testedById: string | null;
  readonly testedBy: { readonly id: string; readonly name: string } | null;
  readonly testedAt: Date | null;
  readonly appliedAt: Date | null;
  readonly createdAt: Date;
}

export interface SourceFindingRetestSummaryRecord {
  readonly id: string;
  readonly auditId: string;
  readonly sourceFindingId: string;
  readonly outcome: RetestOutcome;
  readonly testedAt: Date | null;
  readonly appliedAt: Date | null;
  readonly createdAt: Date;
  readonly audit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
    readonly leadId: string;
    readonly assigneeUserIds: readonly string[];
  };
}

const RETEST_ITEM_INCLUDE = {
  testedBy: {
    select: {
      id: true,
      name: true,
    },
  },
} as const;

type RawRetestItemRow = Prisma.RetestItemGetPayload<{
  include: typeof RETEST_ITEM_INCLUDE;
}>;

async function requireEvidenceInRetestAuditTx(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
  evidenceIds: readonly string[],
): Promise<readonly string[]> {
  if (evidenceIds.some((id) => typeof id === 'string' && id.includes('\u0000'))) {
    const msg = 'Evidence IDs must not contain NUL characters';
    throw new RepositoryValidationError(msg, {
      evidenceIds: msg,
    });
  }
  const uniqueIds = dedupeTrimmedIds(evidenceIds, 'evidenceId');
  if (uniqueIds.length === 0) {
    return [];
  }
  const count = await tx.evidence.count({
    where: {
      id: { in: [...uniqueIds] },
      orgId,
      auditId,
      audit: {
        orgId,
        deletedAt: null,
      },
    },
  });
  if (count !== uniqueIds.length) {
    const msg = 'Evidence must belong to this re-test audit';
    throw new RepositoryValidationError(msg, {
      evidenceIds: msg,
    });
  }
  return uniqueIds;
}

async function hydrateRetestItemsTx(
  tx: DbClientOrTx,
  orgId: string,
  rows: readonly RawRetestItemRow[],
): Promise<readonly RetestItemRecord[]> {
  if (rows.length === 0) {
    return [];
  }

  const allEvidenceIds = new Set<string>();
  const auditIds = new Set<string>();
  for (const row of rows) {
    auditIds.add(row.auditId);
    for (const evId of row.evidenceIds) {
      allEvidenceIds.add(evId);
    }
  }

  const evidenceRows =
    allEvidenceIds.size > 0
      ? await tx.evidence.findMany({
          where: {
            id: { in: [...allEvidenceIds] },
            orgId,
            auditId: { in: [...auditIds] },
          },
          select: {
            id: true,
            auditId: true,
            fileName: true,
            contentType: true,
            size: true,
            internalOnly: true,
          },
        })
      : [];

  const evidenceByKey = new Map(evidenceRows.map((ev) => [`${ev.auditId}:${ev.id}`, ev] as const));

  const hydrated = rows.map((row): RetestItemRecord => {
    const snapshot = parseRetestSourceSnapshot(row.sourceSnapshot);
    const linkedEvidence: RetestItemLinkedEvidenceRecord[] = [];
    for (const evId of row.evidenceIds) {
      const ev = evidenceByKey.get(`${row.auditId}:${evId}`);
      if (ev) {
        linkedEvidence.push({
          id: ev.id,
          fileName: ev.fileName,
          contentType: ev.contentType,
          size: ev.size,
          internalOnly: ev.internalOnly,
        });
      }
    }

    return {
      id: row.id,
      orgId: row.orgId,
      auditId: row.auditId,
      sourceFindingId: row.sourceFindingId,
      sourceSnapshot: snapshot,
      outcome: row.outcome,
      notes: row.notes,
      evidenceIds: [...row.evidenceIds],
      evidence: linkedEvidence,
      testedById: row.testedById,
      testedBy: row.testedBy ?? null,
      testedAt: row.testedAt,
      appliedAt: row.appliedAt,
      createdAt: row.createdAt,
    };
  });

  hydrated.sort((a, b) => {
    const codeCmp = a.sourceSnapshot.code.localeCompare(b.sourceSnapshot.code);
    if (codeCmp !== 0) {
      return codeCmp;
    }
    const createdCmp = a.createdAt.getTime() - b.createdAt.getTime();
    if (createdCmp !== 0) {
      return createdCmp;
    }
    return a.id.localeCompare(b.id);
  });

  return hydrated;
}

export function createRetestItemsRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string): Promise<readonly RetestItemRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      const rows = await db.retestItem.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
        },
        include: RETEST_ITEM_INCLUDE,
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
      return hydrateRetestItemsTx(db, cleanOrgId, rows);
    },

    async getById(orgId: string, retestItemId: string): Promise<RetestItemRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanItemId = requireId(retestItemId, 'retestItemId');
      const row = await db.retestItem.findFirst({
        where: {
          id: cleanItemId,
          orgId: cleanOrgId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: RETEST_ITEM_INCLUDE,
      });
      if (!row) {
        throw new NotFoundError('Re-test item not found');
      }
      const hydrated = await hydrateRetestItemsTx(db, cleanOrgId, [row]);
      return hydrated[0]!;
    },

    async update(
      orgId: string,
      retestItemId: string,
      input: UpdateRetestItemRepoInput,
      options: {
        readonly actorUserId: string;
        readonly now?: Date;
      },
    ): Promise<RetestItemRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanItemId = requireId(retestItemId, 'retestItemId');
      const hasAnyField =
        input.outcome !== undefined || input.notes !== undefined || input.evidenceIds !== undefined;
      if (!hasAnyField) {
        const msg = 'At least one of outcome, notes, or evidenceIds must be provided';
        throw new RepositoryValidationError(msg);
      }

      const now = options.now ?? new Date();

      return db.$transaction(async (tx) => {
        // Lock the parent Audit row `FOR SHARE` and the target RetestItem row `FOR UPDATE`
        // (matching `findings.update`) so concurrent re-test updates on distinct items run in
        // parallel while updates on the same item and audit status transitions serialize.
        const lockedRows = await tx.$queryRaw<
          Array<{
            auditId: string;
            auditStatus: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT a."id" AS "auditId", a."status" AS "auditStatus"
          FROM "Audit" a
          INNER JOIN "RetestItem" ri ON ri."auditId" = a."id"
          WHERE ri."id" = ${cleanItemId}
            AND ri."orgId" = ${cleanOrgId}
            AND a."orgId" = ${cleanOrgId}
            AND a."deletedAt" IS NULL
          FOR SHARE OF a FOR UPDATE OF ri
        `);
        const locked = lockedRows[0];
        if (!locked) {
          throw new NotFoundError('Re-test item not found');
        }

        const existing = await tx.retestItem.findFirst({
          where: {
            id: cleanItemId,
            orgId: cleanOrgId,
            auditId: locked.auditId,
          },
        });
        if (!existing) {
          throw new NotFoundError('Re-test item not found');
        }

        if (!isAuditEditableForRetest(locked.auditStatus)) {
          throw new ConflictError(
            `Re-test results can only be recorded while the audit is ${SENTENCE_AUDIT_STATUS_LABELS.IN_PROGRESS} or ${SENTENCE_AUDIT_STATUS_LABELS.IN_REVIEW} (current status: ${SENTENCE_AUDIT_STATUS_LABELS[locked.auditStatus]})`,
          );
        }

        const actor = await requireMemberUserInOrg(
          tx,
          cleanOrgId,
          options.actorUserId,
          'actorUserId',
        );

        let mergedOutcome: RetestOutcome = existing.outcome;
        if (input.outcome !== undefined) {
          const parsedOutcome = RetestOutcomeSchema.safeParse(input.outcome);
          if (!parsedOutcome.success) {
            throw new RepositoryValidationError('Invalid re-test outcome', {
              outcome: 'Invalid re-test outcome',
            });
          }
          mergedOutcome = parsedOutcome.data;
        }

        let mergedNotes: string | null = existing.notes;
        if (input.notes !== undefined) {
          if (input.notes === null) {
            mergedNotes = null;
          } else {
            if (input.notes.includes('\u0000')) {
              const msg = 'Notes must not contain NUL characters';
              throw new RepositoryValidationError(msg, { notes: msg });
            }
            if (input.notes.length > MAX_LONG_TEXT_LENGTH) {
              const msg = `Notes must not exceed ${MAX_LONG_TEXT_LENGTH} characters`;
              throw new RepositoryValidationError(msg, { notes: msg });
            }
            const trimmed = input.notes.trim();
            mergedNotes = trimmed.length > 0 ? trimmed : null;
          }
        }

        let mergedEvidenceIds: readonly string[] = existing.evidenceIds;
        if (input.evidenceIds !== undefined) {
          mergedEvidenceIds = await requireEvidenceInRetestAuditTx(
            tx,
            cleanOrgId,
            locked.auditId,
            input.evidenceIds,
          );
        } else if (existing.evidenceIds.length > 0) {
          // Ensure previously linked evidence still belongs to the re-test audit when validating FIXED
          mergedEvidenceIds = await requireEvidenceInRetestAuditTx(
            tx,
            cleanOrgId,
            locked.auditId,
            existing.evidenceIds,
          );
        }

        const outcomeCheck = validateRetestItemOutcome({
          outcome: mergedOutcome,
          notes: mergedNotes,
          evidenceIds: mergedEvidenceIds,
        });
        if (!outcomeCheck.ok) {
          throw new RepositoryValidationError(outcomeCheck.message, {
            [outcomeCheck.field]: outcomeCheck.message,
          });
        }

        const outcomeChanged = mergedOutcome !== existing.outcome;
        const nextTestedById =
          mergedOutcome === 'PENDING' ? null : outcomeChanged ? actor.userId : existing.testedById;
        const nextTestedAt =
          mergedOutcome === 'PENDING' ? null : outcomeChanged ? now : existing.testedAt;

        const updated = await tx.retestItem.update({
          where: { id: existing.id },
          data: {
            outcome: mergedOutcome,
            notes: mergedNotes,
            evidenceIds: [...mergedEvidenceIds],
            testedById: nextTestedById,
            testedAt: nextTestedAt,
          },
          include: RETEST_ITEM_INCLUDE,
        });

        const hydrated = await hydrateRetestItemsTx(tx, cleanOrgId, [updated]);
        return hydrated[0]!;
      });
    },

    async listForSourceFindings(
      orgId: string,
      sourceFindingIds: readonly string[],
    ): Promise<readonly SourceFindingRetestSummaryRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const uniqueFindingIds = [
        ...new Set(sourceFindingIds.map((id) => id.trim()).filter((id) => id.length > 0)),
      ];
      if (uniqueFindingIds.length === 0) {
        return [];
      }

      const rows = await db.retestItem.findMany({
        where: {
          orgId: cleanOrgId,
          sourceFindingId: { in: uniqueFindingIds },
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        select: {
          id: true,
          auditId: true,
          sourceFindingId: true,
          outcome: true,
          testedAt: true,
          appliedAt: true,
          createdAt: true,
          audit: {
            select: {
              id: true,
              title: true,
              status: true,
              leadId: true,
              assignees: {
                select: {
                  userId: true,
                },
              },
            },
          },
        },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });

      return rows
        .filter(
          (row): row is typeof row & { sourceFindingId: string } => row.sourceFindingId !== null,
        )
        .map((row) => ({
          id: row.id,
          auditId: row.auditId,
          sourceFindingId: row.sourceFindingId,
          outcome: row.outcome,
          testedAt: row.testedAt,
          appliedAt: row.appliedAt,
          createdAt: row.createdAt,
          audit: {
            id: row.audit.id,
            title: row.audit.title,
            status: row.audit.status,
            leadId: row.audit.leadId,
            assigneeUserIds: row.audit.assignees.map((a) => a.userId),
          },
        }));
    },
  };
}

export type RetestItemsRepository = ReturnType<typeof createRetestItemsRepository>;
