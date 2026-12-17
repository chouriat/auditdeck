import {
  isAuditChecklistEditable,
  type AuditStatus,
  type FindingStatus,
  type RiskLevel,
  type RiskStatus,
  type RiskTreatment,
  type Role,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  dedupeTrimmedIds,
  requireAuditInOrg,
  requireFindingsInAudit,
  requireId,
  requireMemberUserInOrg,
  requireOrgId,
  type DbClientOrTx,
} from './_guards.js';

export interface CreateRiskEntryRepoInput {
  readonly title: string;
  readonly assetIds?: readonly string[];
  readonly threat: string;
  readonly vulnerability: string;
  readonly existingControls?: string | null;
  readonly inherentLikelihood: number;
  readonly inherentImpact: number;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly treatment?: RiskTreatment | null;
  readonly treatmentDetails?: string | null;
  readonly ownerName?: string | null;
  readonly dueDate?: Date | string | null;
  readonly acceptedById?: string | null;
  readonly acceptedByExternal?: string | null;
  readonly acceptedAt?: Date | string | null;
  readonly status?: RiskStatus;
  readonly findingIds?: readonly string[];
}

export interface UpdateRiskEntryRepoInput {
  readonly title?: string;
  readonly assetIds?: readonly string[];
  readonly threat?: string;
  readonly vulnerability?: string;
  readonly existingControls?: string | null;
  readonly inherentLikelihood?: number;
  readonly inherentImpact?: number;
  readonly residualLikelihood?: number;
  readonly residualImpact?: number;
  readonly treatment?: RiskTreatment | null;
  readonly treatmentDetails?: string | null;
  readonly ownerName?: string | null;
  readonly dueDate?: Date | string | null;
  readonly acceptedById?: string | null;
  readonly acceptedByExternal?: string | null;
  readonly acceptedAt?: Date | string | null;
  readonly status?: RiskStatus;
  readonly findingIds?: readonly string[];
}

export interface RiskEntryAssetSummaryRecord {
  readonly id: string;
  readonly name: string;
  readonly type: string;
  readonly owner: string | null;
  readonly confidentiality: number;
  readonly integrity: number;
  readonly availability: number;
}

export interface RiskEntryFindingSummaryRecord {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
  readonly riskScore: number;
  readonly status: FindingStatus;
}

export interface RiskEntryRecord {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly code: string;
  readonly title: string;
  readonly assetIds: readonly string[];
  readonly assets: readonly RiskEntryAssetSummaryRecord[];
  readonly threat: string;
  readonly vulnerability: string;
  readonly existingControls: string | null;
  readonly inherentLikelihood: number;
  readonly inherentImpact: number;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly treatment: RiskTreatment | null;
  readonly treatmentDetails: string | null;
  readonly ownerName: string | null;
  readonly dueDate: Date | null;
  readonly acceptedById: string | null;
  readonly acceptedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly acceptedByRole: Role | null;
  readonly acceptedByExternal: string | null;
  readonly acceptedAt: Date | null;
  readonly status: RiskStatus;
  readonly findingIds: readonly string[];
  readonly findings: readonly RiskEntryFindingSummaryRecord[];
}

const RISK_ENTRY_INCLUDE = {
  acceptedBy: {
    select: {
      id: true,
      name: true,
    },
  },
} as const;

type RawRiskEntryWithApprover = Prisma.RiskEntryGetPayload<{
  include: typeof RISK_ENTRY_INCLUDE;
}>;

function validateScale1To5(value: number, fieldName: string): number {
  if (!Number.isInteger(value) || value < 1 || value > 5) {
    throw new RepositoryValidationError(`${fieldName} must be an integer between 1 and 5`, {
      [fieldName]: 'Must be an integer between 1 and 5',
    });
  }
  return value;
}

function parseOptionalDate(
  value: Date | string | null | undefined,
  fieldName: string,
): Date | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new RepositoryValidationError(`Invalid ${fieldName}`);
    }
    return value;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    throw new RepositoryValidationError(`Invalid ${fieldName}`);
  }
  return parsed;
}

async function lockEditableAuditForRiskMutation(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
): Promise<{ readonly id: string; readonly auditeeId: string; readonly status: AuditStatus }> {
  const locked = await tx.$queryRaw<
    Array<{
      id: string;
      auditeeId: string;
      status: AuditStatus;
    }>
  >(Prisma.sql`
    SELECT "id", "auditeeId", "status"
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
    throw new ConflictError(`Cannot modify risk entries while audit is ${audit.status}`);
  }
  return audit;
}

async function requireAssetsInAuditee(
  tx: DbClientOrTx,
  orgId: string,
  auditeeId: string,
  assetIds: readonly string[],
): Promise<readonly string[]> {
  const uniqueIds = dedupeTrimmedIds(assetIds, 'assetId');
  if (uniqueIds.length === 0) {
    return [];
  }
  const count = await tx.asset.count({
    where: {
      id: { in: [...uniqueIds] },
      orgId,
      auditeeId,
    },
  });
  if (count !== uniqueIds.length) {
    throw new NotFoundError('Asset not found for auditee');
  }
  return uniqueIds;
}

async function requireLeadApproverInOrg(
  tx: DbClientOrTx,
  orgId: string,
  acceptedById: string,
): Promise<string> {
  const membership = await requireMemberUserInOrg(tx, orgId, acceptedById, 'acceptedById');
  if (membership.role !== 'OWNER' && membership.role !== 'LEAD_AUDITOR') {
    throw new RepositoryValidationError(
      'acceptedById must reference an Organization Owner or Lead Auditor',
      {
        acceptedById: 'Must reference an Organization Owner or Lead Auditor',
      },
    );
  }
  return membership.userId;
}

function computeNextRiskCode(existingCodes: readonly string[]): string {
  let maxNumber = 0;
  for (const code of existingCodes) {
    const match = /^R-(\d+)$/.exec(code.trim());
    if (match?.[1]) {
      const parsed = Number.parseInt(match[1], 10);
      if (Number.isFinite(parsed) && parsed > maxNumber) {
        maxNumber = parsed;
      }
    }
  }
  return `R-${String(maxNumber + 1).padStart(3, '0')}`;
}

async function hydrateRiskEntries(
  tx: DbClientOrTx,
  orgId: string,
  rows: readonly RawRiskEntryWithApprover[],
): Promise<readonly RiskEntryRecord[]> {
  if (rows.length === 0) {
    return [];
  }

  const allAssetIds = [...new Set(rows.flatMap((row) => row.assetIds))];
  const allFindingIds = [...new Set(rows.flatMap((row) => row.findingIds))];
  const allAcceptedByIds = [
    ...new Set(rows.map((row) => row.acceptedById).filter((id): id is string => id !== null)),
  ];

  const [assetRows, findingRows, membershipRows] = await Promise.all([
    allAssetIds.length > 0
      ? tx.asset.findMany({
          where: {
            orgId,
            id: { in: allAssetIds },
          },
          select: {
            id: true,
            name: true,
            type: true,
            owner: true,
            confidentiality: true,
            integrity: true,
            availability: true,
          },
        })
      : Promise.resolve([]),
    allFindingIds.length > 0
      ? tx.finding.findMany({
          where: {
            orgId,
            id: { in: allFindingIds },
          },
          select: {
            id: true,
            code: true,
            title: true,
            riskLevel: true,
            riskScore: true,
            status: true,
          },
        })
      : Promise.resolve([]),
    allAcceptedByIds.length > 0
      ? tx.membership.findMany({
          where: {
            orgId,
            userId: { in: allAcceptedByIds },
          },
          select: {
            userId: true,
            role: true,
          },
        })
      : Promise.resolve([]),
  ]);

  const assetById = new Map(assetRows.map((a) => [a.id, a] as const));
  const findingById = new Map(findingRows.map((f) => [f.id, f] as const));
  const roleByUserId = new Map(membershipRows.map((m) => [m.userId, m.role] as const));

  return rows.map((row) => {
    const assets = row.assetIds
      .map((id) => assetById.get(id))
      .filter((a): a is RiskEntryAssetSummaryRecord => a !== undefined);
    const findings = row.findingIds
      .map((id) => findingById.get(id))
      .filter((f): f is RiskEntryFindingSummaryRecord => f !== undefined);
    const acceptedByRole: Role | null =
      row.acceptedById !== null ? (roleByUserId.get(row.acceptedById) ?? null) : null;

    return {
      id: row.id,
      orgId: row.orgId,
      auditId: row.auditId,
      code: row.code,
      title: row.title,
      assetIds: [...row.assetIds],
      assets,
      threat: row.threat,
      vulnerability: row.vulnerability,
      existingControls: row.existingControls,
      inherentLikelihood: row.inherentLikelihood,
      inherentImpact: row.inherentImpact,
      residualLikelihood: row.residualLikelihood,
      residualImpact: row.residualImpact,
      treatment: row.treatment,
      treatmentDetails: row.treatmentDetails,
      ownerName: row.ownerName,
      dueDate: row.dueDate,
      acceptedById: row.acceptedById,
      acceptedBy: row.acceptedBy
        ? {
            id: row.acceptedBy.id,
            name: row.acceptedBy.name,
          }
        : null,
      acceptedByRole,
      acceptedByExternal: row.acceptedByExternal,
      acceptedAt: row.acceptedAt,
      status: row.status,
      findingIds: [...row.findingIds],
      findings,
    };
  });
}

export function createRisksRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string): Promise<readonly RiskEntryRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);

      const rows = await db.riskEntry.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
        },
        include: RISK_ENTRY_INCLUDE,
        orderBy: [{ code: 'asc' }, { id: 'asc' }],
      });

      return hydrateRiskEntries(db, cleanOrgId, rows);
    },

    async getById(orgId: string, riskId: string): Promise<RiskEntryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanRiskId = requireId(riskId, 'riskId');

      const row = await db.riskEntry.findFirst({
        where: {
          id: cleanRiskId,
          orgId: cleanOrgId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: RISK_ENTRY_INCLUDE,
      });
      if (!row) {
        throw new NotFoundError('Risk entry not found');
      }

      const [hydrated] = await hydrateRiskEntries(db, cleanOrgId, [row]);
      return hydrated!;
    },

    async create(
      orgId: string,
      auditId: string,
      input: CreateRiskEntryRepoInput,
    ): Promise<RiskEntryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const title = input.title.trim();
      const threat = input.threat.trim();
      const vulnerability = input.vulnerability.trim();
      if (title.length === 0 || threat.length === 0 || vulnerability.length === 0) {
        throw new RepositoryValidationError(
          'Risk title, threat, and vulnerability must not be empty',
        );
      }

      const inherentLikelihood = validateScale1To5(input.inherentLikelihood, 'inherentLikelihood');
      const inherentImpact = validateScale1To5(input.inherentImpact, 'inherentImpact');
      const residualLikelihood = validateScale1To5(input.residualLikelihood, 'residualLikelihood');
      const residualImpact = validateScale1To5(input.residualImpact, 'residualImpact');
      const dueDate = parseOptionalDate(input.dueDate, 'dueDate');
      const acceptedAt = parseOptionalDate(input.acceptedAt, 'acceptedAt');

      return db.$transaction(async (tx) => {
        const lockedAudit = await lockEditableAuditForRiskMutation(tx, cleanOrgId, cleanAuditId);

        const validAssetIds = await requireAssetsInAuditee(
          tx,
          cleanOrgId,
          lockedAudit.auditeeId,
          input.assetIds ?? [],
        );
        const validFindingIds = await requireFindingsInAudit(
          tx,
          cleanOrgId,
          lockedAudit.id,
          input.findingIds ?? [],
        );

        let acceptedById: string | null = null;
        if (input.acceptedById !== undefined && input.acceptedById !== null) {
          acceptedById = await requireLeadApproverInOrg(tx, cleanOrgId, input.acceptedById);
        }
        const acceptedByExternal = input.acceptedByExternal?.trim() || null;

        const existingRows = await tx.riskEntry.findMany({
          where: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
          },
          select: {
            code: true,
          },
        });
        const nextCode = computeNextRiskCode(existingRows.map((r) => r.code));

        const created = await tx.riskEntry.create({
          data: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
            code: nextCode,
            title,
            assetIds: [...validAssetIds],
            threat,
            vulnerability,
            existingControls: input.existingControls?.trim() || null,
            inherentLikelihood,
            inherentImpact,
            residualLikelihood,
            residualImpact,
            treatment: input.treatment ?? null,
            treatmentDetails: input.treatmentDetails?.trim() || null,
            ownerName: input.ownerName?.trim() || null,
            dueDate,
            acceptedById,
            acceptedByExternal,
            acceptedAt,
            status: input.status ?? 'OPEN',
            findingIds: [...validFindingIds],
          },
          include: RISK_ENTRY_INCLUDE,
        });

        const [hydrated] = await hydrateRiskEntries(tx, cleanOrgId, [created]);
        return hydrated!;
      });
    },

    async update(
      orgId: string,
      riskId: string,
      input: UpdateRiskEntryRepoInput,
    ): Promise<RiskEntryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanRiskId = requireId(riskId, 'riskId');

      return db.$transaction(async (tx) => {
        const existing = await tx.riskEntry.findFirst({
          where: {
            id: cleanRiskId,
            orgId: cleanOrgId,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Risk entry not found');
        }

        const lockedAudit = await lockEditableAuditForRiskMutation(
          tx,
          cleanOrgId,
          existing.auditId,
        );

        let nextAssetIds: readonly string[] | undefined;
        if (input.assetIds !== undefined) {
          nextAssetIds = await requireAssetsInAuditee(
            tx,
            cleanOrgId,
            lockedAudit.auditeeId,
            input.assetIds,
          );
        }

        let nextFindingIds: readonly string[] | undefined;
        if (input.findingIds !== undefined) {
          nextFindingIds = await requireFindingsInAudit(
            tx,
            cleanOrgId,
            lockedAudit.id,
            input.findingIds,
          );
        }

        let nextAcceptedById: string | null | undefined;
        if (input.acceptedById !== undefined) {
          nextAcceptedById =
            input.acceptedById !== null
              ? await requireLeadApproverInOrg(tx, cleanOrgId, input.acceptedById)
              : null;
        }

        const updated = await tx.riskEntry.update({
          where: { id: existing.id },
          data: {
            ...(input.title !== undefined ? { title: input.title.trim() } : {}),
            ...(nextAssetIds !== undefined ? { assetIds: [...nextAssetIds] } : {}),
            ...(input.threat !== undefined ? { threat: input.threat.trim() } : {}),
            ...(input.vulnerability !== undefined
              ? { vulnerability: input.vulnerability.trim() }
              : {}),
            ...(input.existingControls !== undefined
              ? { existingControls: input.existingControls?.trim() || null }
              : {}),
            ...(input.inherentLikelihood !== undefined
              ? {
                  inherentLikelihood: validateScale1To5(
                    input.inherentLikelihood,
                    'inherentLikelihood',
                  ),
                }
              : {}),
            ...(input.inherentImpact !== undefined
              ? { inherentImpact: validateScale1To5(input.inherentImpact, 'inherentImpact') }
              : {}),
            ...(input.residualLikelihood !== undefined
              ? {
                  residualLikelihood: validateScale1To5(
                    input.residualLikelihood,
                    'residualLikelihood',
                  ),
                }
              : {}),
            ...(input.residualImpact !== undefined
              ? { residualImpact: validateScale1To5(input.residualImpact, 'residualImpact') }
              : {}),
            ...(input.treatment !== undefined ? { treatment: input.treatment } : {}),
            ...(input.treatmentDetails !== undefined
              ? { treatmentDetails: input.treatmentDetails?.trim() || null }
              : {}),
            ...(input.ownerName !== undefined
              ? { ownerName: input.ownerName?.trim() || null }
              : {}),
            ...(input.dueDate !== undefined
              ? { dueDate: parseOptionalDate(input.dueDate, 'dueDate') }
              : {}),
            ...(nextAcceptedById !== undefined ? { acceptedById: nextAcceptedById } : {}),
            ...(input.acceptedByExternal !== undefined
              ? { acceptedByExternal: input.acceptedByExternal?.trim() || null }
              : {}),
            ...(input.acceptedAt !== undefined
              ? { acceptedAt: parseOptionalDate(input.acceptedAt, 'acceptedAt') }
              : {}),
            ...(input.status !== undefined ? { status: input.status } : {}),
            ...(nextFindingIds !== undefined ? { findingIds: [...nextFindingIds] } : {}),
          },
          include: RISK_ENTRY_INCLUDE,
        });

        const [hydrated] = await hydrateRiskEntries(tx, cleanOrgId, [updated]);
        return hydrated!;
      });
    },

    async delete(
      orgId: string,
      riskId: string,
    ): Promise<{
      readonly id: string;
      readonly auditId: string;
      readonly code: string;
      readonly title: string;
    }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanRiskId = requireId(riskId, 'riskId');

      return db.$transaction(async (tx) => {
        const existing = await tx.riskEntry.findFirst({
          where: {
            id: cleanRiskId,
            orgId: cleanOrgId,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Risk entry not found');
        }

        const lockedAudit = await lockEditableAuditForRiskMutation(
          tx,
          cleanOrgId,
          existing.auditId,
        );

        await tx.riskEntry.delete({
          where: { id: existing.id },
        });

        return {
          id: existing.id,
          auditId: lockedAudit.id,
          code: existing.code,
          title: existing.title,
        };
      });
    },
  };
}

export type RisksRepository = ReturnType<typeof createRisksRepository>;
