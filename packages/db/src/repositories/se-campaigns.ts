import {
  extractSeCampaignApprovalEvidenceId,
  isAuditChecklistEditable,
  normalizeSeCampaignApproval,
  parseStoredSeCampaignApproval,
  parseStoredSeCampaignMetrics,
  type AuditStatus,
  type SeCampaignApproval,
  type SeCampaignMetrics,
  type SeCampaignType,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  requireAuditInOrg,
  requireId,
  requireOrgId,
  toInputJson,
  type DbClientOrTx,
} from './_guards.js';

export interface CreateSeCampaignRepoInput {
  readonly type: SeCampaignType;
  readonly populationSize: number;
  readonly approval?: SeCampaignApproval | null;
  readonly startAt?: Date | null;
  readonly endAt?: Date | null;
  readonly metrics?: SeCampaignMetrics | null;
  readonly notes?: string | null;
}

export interface UpdateSeCampaignRepoInput {
  readonly type?: SeCampaignType;
  readonly populationSize?: number;
  readonly approval?: SeCampaignApproval | null;
  readonly startAt?: Date | null;
  readonly endAt?: Date | null;
  readonly metrics?: SeCampaignMetrics | null;
  readonly notes?: string | null;
}

export interface SeCampaignApprovalEvidenceRecord {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface SeCampaignRecord {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly type: SeCampaignType;
  readonly approval: SeCampaignApproval | null;
  readonly rawApproval: unknown;
  readonly approvalEvidence: SeCampaignApprovalEvidenceRecord | null;
  readonly startAt: Date | null;
  readonly endAt: Date | null;
  readonly populationSize: number;
  readonly metrics: SeCampaignMetrics | null;
  readonly notes: string | null;
}

export interface UpdateSeCampaignRepoOptions {
  readonly requireEditableAudit?: boolean;
  readonly validateInTx?: (existing: SeCampaignRecord) => void;
}

async function requireSingleEvidenceInAuditTx(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
  evidenceId: string | null,
): Promise<void> {
  if (!evidenceId) {
    return;
  }
  const cleanEvidenceId = requireId(evidenceId, 'evidenceId');
  const found = await tx.evidence.findFirst({
    where: {
      id: cleanEvidenceId,
      orgId,
      auditId,
      audit: {
        orgId,
        deletedAt: null,
      },
    },
    select: { id: true },
  });
  if (!found) {
    throw new NotFoundError('Approval evidence document not found in audit');
  }
}

async function lockAuditForSeCampaignsTx(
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
    throw new ConflictError(
      `Cannot modify social engineering campaigns while audit is ${locked.status}`,
    );
  }
  return locked;
}

async function loadHydratedSeCampaignsTx(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
): Promise<readonly SeCampaignRecord[]> {
  const rows = await tx.socialEngineeringCampaign.findMany({
    where: {
      orgId,
      auditId,
    },
    orderBy: [{ startAt: 'asc' }, { id: 'asc' }],
  });

  if (rows.length === 0) {
    return [];
  }

  const parsedApprovals = rows.map((row) => parseStoredSeCampaignApproval(row.approval));
  const evidenceIds = [
    ...new Set(
      parsedApprovals
        .map((approval) => extractSeCampaignApprovalEvidenceId(approval))
        .filter((id): id is string => id !== null),
    ),
  ];

  const evidenceRows =
    evidenceIds.length > 0
      ? await tx.evidence.findMany({
          where: {
            id: { in: evidenceIds },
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
      : [];
  const evidenceById = new Map(evidenceRows.map((row) => [row.id, row] as const));

  return rows.map((row, idx) => {
    const approval = parsedApprovals[idx] ?? null;
    const evId = extractSeCampaignApprovalEvidenceId(approval);
    const approvalEvidence = evId ? (evidenceById.get(evId) ?? null) : null;
    const metrics = parseStoredSeCampaignMetrics(row.metrics);

    return {
      id: row.id,
      orgId: row.orgId,
      auditId: row.auditId,
      type: row.type,
      approval,
      rawApproval: row.approval,
      approvalEvidence,
      startAt: row.startAt,
      endAt: row.endAt,
      populationSize: row.populationSize,
      metrics,
      notes: row.notes,
    };
  });
}

function assertValidCampaignWindowAndMetrics(options: {
  readonly startAt: Date | null;
  readonly endAt: Date | null;
  readonly populationSize: number;
  readonly approval: SeCampaignApproval | null;
  readonly metrics: SeCampaignMetrics | null;
}): void {
  if (
    options.startAt !== null &&
    options.endAt !== null &&
    options.endAt.getTime() < options.startAt.getTime()
  ) {
    const msg = 'endAt must not be earlier than startAt';
    throw new RepositoryValidationError(msg, { endAt: msg });
  }

  if (options.metrics !== null) {
    if (options.approval === null) {
      const msg =
        'Social engineering campaign approval with signed evidence is required before recording metrics';
      throw new RepositoryValidationError(msg, { metrics: msg });
    }
    if (options.metrics.sent > options.populationSize) {
      const msg = 'sent cannot exceed populationSize';
      throw new RepositoryValidationError(msg, { 'metrics.sent': msg });
    }
  }
}

export function createSeCampaignsRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string): Promise<readonly SeCampaignRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      return loadHydratedSeCampaignsTx(db, cleanOrgId, audit.id);
    },

    async getById(orgId: string, campaignId: string): Promise<SeCampaignRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanId = requireId(campaignId, 'seCampaignId');
      const preflight = await db.socialEngineeringCampaign.findFirst({
        where: {
          id: cleanId,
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
        throw new NotFoundError('Social engineering campaign not found');
      }
      const list = await loadHydratedSeCampaignsTx(db, cleanOrgId, preflight.auditId);
      const found = list.find((item) => item.id === preflight.id);
      if (!found) {
        throw new NotFoundError('Social engineering campaign not found');
      }
      return found;
    },

    async create(
      orgId: string,
      auditId: string,
      input: CreateSeCampaignRepoInput,
      options?: { readonly requireEditableAudit?: boolean },
    ): Promise<{
      readonly campaign: SeCampaignRecord;
      readonly campaigns: readonly SeCampaignRecord[];
    }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      return db.$transaction(async (tx) => {
        await lockAuditForSeCampaignsTx(
          tx,
          cleanOrgId,
          cleanAuditId,
          options?.requireEditableAudit === true,
        );

        const normalizedApproval = input.approval
          ? normalizeSeCampaignApproval(input.approval)
          : null;
        await requireSingleEvidenceInAuditTx(
          tx,
          cleanOrgId,
          cleanAuditId,
          extractSeCampaignApprovalEvidenceId(normalizedApproval),
        );

        const startAt = input.startAt ?? null;
        const endAt = input.endAt ?? null;
        const metrics = input.metrics ?? null;

        assertValidCampaignWindowAndMetrics({
          startAt,
          endAt,
          populationSize: input.populationSize,
          approval: normalizedApproval,
          metrics,
        });

        const created = await tx.socialEngineeringCampaign.create({
          data: {
            orgId: cleanOrgId,
            auditId: cleanAuditId,
            type: input.type,
            approval: normalizedApproval ? toInputJson(normalizedApproval) : {},
            startAt,
            endAt,
            populationSize: input.populationSize,
            metrics: metrics
              ? toInputJson({
                  ...metrics,
                  populationSize: input.populationSize,
                })
              : {},
            notes:
              typeof input.notes === 'string' && input.notes.trim().length > 0
                ? input.notes.trim()
                : null,
          },
          select: { id: true },
        });

        const campaigns = await loadHydratedSeCampaignsTx(tx, cleanOrgId, cleanAuditId);
        const createdRecord = campaigns.find((item) => item.id === created.id);
        if (!createdRecord) {
          throw new NotFoundError('Social engineering campaign not found');
        }
        return {
          campaign: createdRecord,
          campaigns,
        };
      });
    },

    async update(
      orgId: string,
      campaignId: string,
      input: UpdateSeCampaignRepoInput,
      options?: UpdateSeCampaignRepoOptions,
    ): Promise<{
      readonly campaign: SeCampaignRecord;
      readonly campaigns: readonly SeCampaignRecord[];
      readonly hadApprovalBefore: boolean;
      readonly hadMetricsBefore: boolean;
    }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanId = requireId(campaignId, 'seCampaignId');

      return db.$transaction(async (tx) => {
        const preflight = await tx.socialEngineeringCampaign.findFirst({
          where: {
            id: cleanId,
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
          throw new NotFoundError('Social engineering campaign not found');
        }

        await lockAuditForSeCampaignsTx(
          tx,
          cleanOrgId,
          preflight.auditId,
          options?.requireEditableAudit === true,
        );

        const beforeList = await loadHydratedSeCampaignsTx(tx, cleanOrgId, preflight.auditId);
        const existing = beforeList.find((item) => item.id === preflight.id);
        if (!existing) {
          throw new NotFoundError('Social engineering campaign not found');
        }

        options?.validateInTx?.(existing);

        const nextApproval =
          input.approval !== undefined
            ? input.approval
              ? normalizeSeCampaignApproval(input.approval)
              : null
            : existing.approval;

        if (input.approval !== undefined) {
          await requireSingleEvidenceInAuditTx(
            tx,
            cleanOrgId,
            preflight.auditId,
            extractSeCampaignApprovalEvidenceId(nextApproval),
          );
        }

        const nextStartAt = input.startAt !== undefined ? input.startAt : existing.startAt;
        const nextEndAt = input.endAt !== undefined ? input.endAt : existing.endAt;
        const nextPopulationSize =
          input.populationSize !== undefined ? input.populationSize : existing.populationSize;
        const nextMetrics = input.metrics !== undefined ? input.metrics : existing.metrics;

        assertValidCampaignWindowAndMetrics({
          startAt: nextStartAt,
          endAt: nextEndAt,
          populationSize: nextPopulationSize,
          approval: nextApproval,
          metrics: nextMetrics,
        });

        await tx.socialEngineeringCampaign.updateMany({
          where: {
            id: existing.id,
            orgId: cleanOrgId,
            auditId: preflight.auditId,
          },
          data: {
            ...(input.type !== undefined ? { type: input.type } : {}),
            ...(input.populationSize !== undefined ? { populationSize: nextPopulationSize } : {}),
            ...(input.approval !== undefined
              ? { approval: nextApproval ? toInputJson(nextApproval) : {} }
              : {}),
            ...(input.startAt !== undefined ? { startAt: nextStartAt } : {}),
            ...(input.endAt !== undefined ? { endAt: nextEndAt } : {}),
            ...(input.metrics !== undefined ||
            (input.populationSize !== undefined && nextMetrics !== null)
              ? {
                  metrics: nextMetrics
                    ? toInputJson({
                        ...nextMetrics,
                        populationSize: nextPopulationSize,
                      })
                    : {},
                }
              : {}),
            ...(input.notes !== undefined
              ? {
                  notes:
                    typeof input.notes === 'string' && input.notes.trim().length > 0
                      ? input.notes.trim()
                      : null,
                }
              : {}),
          },
        });

        const campaigns = await loadHydratedSeCampaignsTx(tx, cleanOrgId, preflight.auditId);
        const updatedRecord = campaigns.find((item) => item.id === existing.id);
        if (!updatedRecord) {
          throw new NotFoundError('Social engineering campaign not found');
        }

        return {
          campaign: updatedRecord,
          campaigns,
          hadApprovalBefore: existing.approval !== null,
          hadMetricsBefore: existing.metrics !== null,
        };
      });
    },

    async delete(
      orgId: string,
      campaignId: string,
      options?: { readonly requireEditableAudit?: boolean },
    ): Promise<{
      readonly deletedCampaign: SeCampaignRecord;
      readonly campaigns: readonly SeCampaignRecord[];
    }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanId = requireId(campaignId, 'seCampaignId');

      return db.$transaction(async (tx) => {
        const preflight = await tx.socialEngineeringCampaign.findFirst({
          where: {
            id: cleanId,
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
          throw new NotFoundError('Social engineering campaign not found');
        }

        await lockAuditForSeCampaignsTx(
          tx,
          cleanOrgId,
          preflight.auditId,
          options?.requireEditableAudit === true,
        );

        const beforeList = await loadHydratedSeCampaignsTx(tx, cleanOrgId, preflight.auditId);
        const existing = beforeList.find((item) => item.id === preflight.id);
        if (!existing) {
          throw new NotFoundError('Social engineering campaign not found');
        }

        await tx.socialEngineeringCampaign.deleteMany({
          where: {
            id: existing.id,
            orgId: cleanOrgId,
            auditId: preflight.auditId,
          },
        });

        const campaigns = await loadHydratedSeCampaignsTx(tx, cleanOrgId, preflight.auditId);
        return {
          deletedCampaign: existing,
          campaigns,
        };
      });
    },
  };
}

export type SeCampaignsRepository = ReturnType<typeof createSeCampaignsRepository>;
