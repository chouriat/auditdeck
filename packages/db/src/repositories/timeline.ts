import { isAuditChecklistEditable, type AuditStatus } from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  dedupeTrimmedIds,
  requireAuditInOrg,
  requireId,
  requireOrgId,
  type DbClientOrTx,
} from './_guards.js';

export interface CreateTimelineEntryRepoInput {
  readonly at: Date | string;
  readonly description: string;
  readonly source?: string | null;
  readonly evidenceIds?: readonly string[];
}

export interface UpdateTimelineEntryRepoInput {
  readonly at?: Date | string;
  readonly description?: string;
  readonly source?: string | null;
  readonly evidenceIds?: readonly string[];
}

export interface TimelineEntryAttachedEvidenceRecord {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly: boolean;
  readonly createdAt: Date;
}

export interface TimelineEntryRecord {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly at: Date;
  readonly description: string;
  readonly source: string | null;
  readonly evidenceIds: readonly string[];
  readonly evidence: readonly TimelineEntryAttachedEvidenceRecord[];
}

function parseTimelineDate(value: Date | string, label: string): Date {
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new RepositoryValidationError(`Invalid ${label}`);
    }
    return value;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new RepositoryValidationError(`${label} is required`);
  }
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    throw new RepositoryValidationError(`Invalid ${label}`);
  }
  return parsed;
}

async function lockEditableAuditForTimelineMutation(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
): Promise<{ readonly id: string; readonly status: AuditStatus }> {
  const locked = await tx.$queryRaw<
    Array<{
      id: string;
      status: AuditStatus;
    }>
  >(Prisma.sql`
    SELECT "id", "status"
    FROM "Audit"
    WHERE "id" = ${auditId}
      AND "orgId" = ${orgId}
      AND "deletedAt" IS NULL
    FOR UPDATE
  `);
  const audit = locked[0];
  if (!audit) {
    throw new NotFoundError('Audit not found');
  }
  if (!isAuditChecklistEditable(audit.status)) {
    throw new ConflictError(`Cannot modify timeline entries while audit is ${audit.status}`);
  }
  return audit;
}

async function requireEvidenceInAudit(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
  evidenceIds: readonly string[],
): Promise<readonly string[]> {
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
    throw new NotFoundError('Evidence not found in audit');
  }
  return uniqueIds;
}

async function hydrateTimelineEntries(
  tx: DbClientOrTx,
  orgId: string,
  rows: readonly {
    readonly id: string;
    readonly orgId: string;
    readonly auditId: string;
    readonly at: Date;
    readonly description: string;
    readonly source: string | null;
    readonly evidenceIds: readonly string[];
  }[],
): Promise<readonly TimelineEntryRecord[]> {
  if (rows.length === 0) {
    return [];
  }

  const allEvidenceIds = [...new Set(rows.flatMap((row) => row.evidenceIds))];
  const evidenceRows =
    allEvidenceIds.length > 0
      ? await tx.evidence.findMany({
          where: {
            orgId,
            id: { in: allEvidenceIds },
          },
          select: {
            id: true,
            fileName: true,
            contentType: true,
            size: true,
            sha256: true,
            internalOnly: true,
            createdAt: true,
          },
        })
      : [];

  const evidenceById = new Map(evidenceRows.map((ev) => [ev.id, ev] as const));

  return rows.map((row) => ({
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    at: row.at,
    description: row.description,
    source: row.source,
    evidenceIds: [...row.evidenceIds],
    evidence: row.evidenceIds
      .map((id) => evidenceById.get(id))
      .filter((ev): ev is TimelineEntryAttachedEvidenceRecord => ev !== undefined),
  }));
}

export function createTimelineRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string): Promise<readonly TimelineEntryRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);

      const rows = await db.timelineEntry.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
        },
        orderBy: [{ at: 'asc' }, { id: 'asc' }],
      });

      return hydrateTimelineEntries(db, cleanOrgId, rows);
    },

    async getById(orgId: string, timelineId: string): Promise<TimelineEntryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanTimelineId = requireId(timelineId, 'timelineId');

      const row = await db.timelineEntry.findFirst({
        where: {
          id: cleanTimelineId,
          orgId: cleanOrgId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
      });
      if (!row) {
        throw new NotFoundError('Timeline entry not found');
      }

      const [hydrated] = await hydrateTimelineEntries(db, cleanOrgId, [row]);
      return hydrated!;
    },

    async create(
      orgId: string,
      auditId: string,
      input: CreateTimelineEntryRepoInput,
    ): Promise<TimelineEntryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const at = parseTimelineDate(input.at, 'at');
      const description = input.description.trim();
      if (description.length === 0) {
        throw new RepositoryValidationError('Timeline entry description must not be empty');
      }

      return db.$transaction(async (tx) => {
        const lockedAudit = await lockEditableAuditForTimelineMutation(
          tx,
          cleanOrgId,
          cleanAuditId,
        );
        const validEvidenceIds = await requireEvidenceInAudit(
          tx,
          cleanOrgId,
          lockedAudit.id,
          input.evidenceIds ?? [],
        );

        const created = await tx.timelineEntry.create({
          data: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
            at,
            description,
            source: input.source?.trim() || null,
            evidenceIds: [...validEvidenceIds],
          },
        });

        const [hydrated] = await hydrateTimelineEntries(tx, cleanOrgId, [created]);
        return hydrated!;
      });
    },

    async update(
      orgId: string,
      timelineId: string,
      input: UpdateTimelineEntryRepoInput,
    ): Promise<TimelineEntryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanTimelineId = requireId(timelineId, 'timelineId');

      return db.$transaction(async (tx) => {
        const existing = await tx.timelineEntry.findFirst({
          where: {
            id: cleanTimelineId,
            orgId: cleanOrgId,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Timeline entry not found');
        }

        const lockedAudit = await lockEditableAuditForTimelineMutation(
          tx,
          cleanOrgId,
          existing.auditId,
        );

        let nextEvidenceIds: readonly string[] | undefined;
        if (input.evidenceIds !== undefined) {
          nextEvidenceIds = await requireEvidenceInAudit(
            tx,
            cleanOrgId,
            lockedAudit.id,
            input.evidenceIds,
          );
        }

        const updated = await tx.timelineEntry.update({
          where: { id: existing.id },
          data: {
            ...(input.at !== undefined ? { at: parseTimelineDate(input.at, 'at') } : {}),
            ...(input.description !== undefined ? { description: input.description.trim() } : {}),
            ...(input.source !== undefined ? { source: input.source?.trim() || null } : {}),
            ...(nextEvidenceIds !== undefined ? { evidenceIds: [...nextEvidenceIds] } : {}),
          },
        });

        const [hydrated] = await hydrateTimelineEntries(tx, cleanOrgId, [updated]);
        return hydrated!;
      });
    },

    async delete(
      orgId: string,
      timelineId: string,
    ): Promise<{ readonly id: string; readonly auditId: string }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanTimelineId = requireId(timelineId, 'timelineId');

      return db.$transaction(async (tx) => {
        const existing = await tx.timelineEntry.findFirst({
          where: {
            id: cleanTimelineId,
            orgId: cleanOrgId,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Timeline entry not found');
        }

        const lockedAudit = await lockEditableAuditForTimelineMutation(
          tx,
          cleanOrgId,
          existing.auditId,
        );

        await tx.timelineEntry.delete({
          where: { id: existing.id },
        });

        return {
          id: existing.id,
          auditId: lockedAudit.id,
        };
      });
    },
  };
}

export type TimelineRepository = ReturnType<typeof createTimelineRepository>;
