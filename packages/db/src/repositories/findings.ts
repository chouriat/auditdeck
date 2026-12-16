import {
  CapDecisionSchema,
  Cvss4VectorRegex,
  doesFindingEditInvalidateVerification,
  FindingClassificationSchema,
  FindingInputSchema,
  FindingStatusSchema,
  formatManualVerificationCommentBody,
  isAuditChecklistEditable,
  isOpenFindingStatus,
  MAX_LONG_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  OPEN_FINDING_STATUSES,
  riskLevel,
  riskScore,
  type AuditStatus,
  type CapDecision,
  type FindingClassification,
  type FindingStatus,
  type RiskLevel,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  isPrismaErrorWithCode,
  requireAuditInOrg,
  requireId,
  requireItemsInAudit,
  requireMemberUserInOrg,
  requireOrgId,
} from './_guards.js';

/**
 * Note: `riskScore` and `riskLevel` are intentionally OMITTED from both create and update inputs;
 * the repository always computes them via `@auditdeck/core` (`riskScore` / `riskLevel`).
 */
export interface CreateFindingRepoInput {
  readonly code?: string;
  readonly title: string;
  readonly description: string;
  readonly affectedAsset?: string | null;
  readonly areaKey: string;
  readonly linkedItemIds?: readonly string[];
  readonly likelihood: number;
  readonly impact: number;
  readonly cvssVector?: string | null;
  readonly cvssScore?: number | null;
  readonly classification?: FindingClassification | null;
  readonly sharedWithAuditee?: boolean;
  readonly stepsToReproduce?: string | null;
  readonly remediation?: string | null;
  readonly references?: readonly string[];
  readonly internalOnly?: boolean;
}

export interface UpdateFindingRepoInput {
  readonly title?: string;
  readonly description?: string;
  readonly affectedAsset?: string | null;
  readonly areaKey?: string;
  readonly linkedItemIds?: readonly string[];
  readonly likelihood?: number;
  readonly impact?: number;
  readonly cvssVector?: string | null;
  readonly cvssScore?: number | null;
  readonly classification?: FindingClassification | null;
  readonly sharedWithAuditee?: boolean;
  readonly stepsToReproduce?: string | null;
  readonly remediation?: string | null;
  readonly references?: readonly string[];
  readonly status?: FindingStatus;
  readonly manuallyVerified?: boolean;
  readonly verifiedById?: string | null;
  readonly internalOnly?: boolean;
}

export interface CreateCapRepoInput {
  readonly submittedById: string;
  readonly plannedAction: string;
  readonly ownerName: string;
  readonly targetDate: Date | string;
  readonly comment?: string | null;
  readonly decision?: CapDecision;
  readonly decisionComment?: string | null;
  readonly decidedById?: string | null;
}

const FINDING_INCLUDE = {
  verifiedBy: {
    select: {
      id: true,
      name: true,
    },
  },
  findingItems: {
    orderBy: {
      auditItem: {
        sortOrder: 'asc',
      },
    },
    include: {
      auditItem: {
        select: {
          id: true,
          itemKey: true,
          areaKey: true,
          title: true,
        },
      },
    },
  },
  _count: {
    select: {
      evidence: true,
      comments: true,
    },
  },
} as const;

const FINDING_RESPONDER_INCLUDE = {
  _count: {
    select: {
      evidence: {
        where: {
          internalOnly: false,
        },
      },
    },
  },
} as const;

type FindingWithRelations = Awaited<ReturnType<PrismaClient['finding']['findFirstOrThrow']>> & {
  readonly verifiedBy?: { readonly id: string; readonly name: string } | null;
  readonly findingItems?: readonly {
    readonly auditItemId: string;
    readonly auditItem: {
      readonly id: string;
      readonly itemKey: string;
      readonly areaKey: string;
      readonly title: string;
    };
  }[];
  readonly _count?: {
    readonly evidence: number;
    readonly comments?: number;
  };
};

function mapFindingRecord(
  row: FindingWithRelations,
  options?: { readonly responderMode?: boolean },
) {
  const isResponder = options?.responderMode === true;
  const verifiedBy = isResponder ? null : (row.verifiedBy ?? null);
  const findingItems = isResponder ? [] : (row.findingItems ?? []);

  return {
    ...row,
    verifiedBy,
    verifiedByName: verifiedBy?.name ?? null,
    linkedItems: findingItems.map((fi) => ({
      id: fi.auditItem.id,
      itemKey: fi.auditItem.itemKey,
      areaKey: fi.auditItem.areaKey,
      title: fi.auditItem.title,
    })),
    linkedItemIds: findingItems.map((fi) => fi.auditItemId),
    linkedItemKeys: findingItems.map((fi) => fi.auditItem.itemKey),
    evidenceCount: row._count?.evidence ?? 0,
    commentCount: isResponder ? 0 : (row._count?.comments ?? 0),
  };
}

function computeNextFindingCode(existingCodes: readonly string[]): string {
  let maxNum = 0;
  for (const code of existingCodes) {
    const match = /^F-(\d+)$/.exec(code.trim());
    if (match?.[1]) {
      const parsed = Number.parseInt(match[1], 10);
      if (parsed > maxNum) {
        maxNum = parsed;
      }
    }
  }
  return `F-${String(maxNum + 1).padStart(3, '0')}`;
}

export function createFindingsRepository(db: PrismaClient) {
  return {
    async listByAudit(
      orgId: string,
      auditId: string,
      options?: {
        readonly responderMode?: boolean;
        readonly riskLevel?: RiskLevel;
        readonly status?: FindingStatus;
        readonly areaKey?: string;
        readonly linkedItemId?: string;
        readonly likelihood?: number;
        readonly impact?: number;
        readonly openOnly?: boolean;
      },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);

      const statusWhere =
        options?.status !== undefined
          ? options.openOnly && !isOpenFindingStatus(options.status)
            ? { status: { in: [] as FindingStatus[] } }
            : { status: options.status }
          : options?.openOnly
            ? { status: { in: [...OPEN_FINDING_STATUSES] } }
            : {};

      const rows = await db.finding.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
          ...(options?.responderMode
            ? {
                sharedWithAuditee: true,
                internalOnly: false,
              }
            : {}),
          ...(options?.riskLevel !== undefined ? { riskLevel: options.riskLevel } : {}),
          ...statusWhere,
          ...(options?.areaKey !== undefined ? { areaKey: options.areaKey.trim() } : {}),
          ...(options?.likelihood !== undefined ? { likelihood: options.likelihood } : {}),
          ...(options?.impact !== undefined ? { impact: options.impact } : {}),
          ...(options?.linkedItemId !== undefined
            ? {
                findingItems: {
                  some: {
                    auditItemId: requireId(options.linkedItemId, 'linkedItemId'),
                  },
                },
              }
            : {}),
        },
        include: options?.responderMode ? FINDING_RESPONDER_INCLUDE : FINDING_INCLUDE,
        orderBy: [{ riskScore: 'desc' }, { code: 'asc' }],
      });

      return rows.map((row) =>
        mapFindingRecord(row as unknown as FindingWithRelations, {
          responderMode: options?.responderMode === true,
        }),
      );
    },

    async getById(
      orgId: string,
      findingId: string,
      options?: { readonly responderMode?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanFindingId = requireId(findingId, 'findingId');
      const row = await db.finding.findFirst({
        where: {
          id: cleanFindingId,
          orgId: cleanOrgId,
          ...(options?.responderMode
            ? {
                sharedWithAuditee: true,
                internalOnly: false,
              }
            : {}),
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: options?.responderMode ? FINDING_RESPONDER_INCLUDE : FINDING_INCLUDE,
      });
      if (!row) {
        throw new NotFoundError('Finding not found');
      }
      return mapFindingRecord(row as unknown as FindingWithRelations, {
        responderMode: options?.responderMode === true,
      });
    },

    async create(
      orgId: string,
      auditId: string,
      input: CreateFindingRepoInput,
      options?: { readonly requireEditableAudit?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      const parsed = FindingInputSchema.safeParse({
        title: input.title,
        description: input.description,
        ...(input.affectedAsset != null ? { affectedAsset: input.affectedAsset } : {}),
        areaKey: input.areaKey,
        linkedItemIds: input.linkedItemIds ? [...input.linkedItemIds] : [],
        likelihood: input.likelihood,
        impact: input.impact,
        ...(input.cvssVector != null ? { cvssVector: input.cvssVector } : {}),
        ...(input.cvssScore != null ? { cvssScore: input.cvssScore } : {}),
        ...(input.classification != null ? { classification: input.classification } : {}),
        sharedWithAuditee: input.sharedWithAuditee ?? false,
        ...(input.stepsToReproduce != null ? { stepsToReproduce: input.stepsToReproduce } : {}),
        ...(input.remediation != null ? { remediation: input.remediation } : {}),
        references: input.references ? [...input.references] : [],
        internalOnly: input.internalOnly ?? false,
      });
      if (!parsed.success) {
        throw new RepositoryValidationError(
          parsed.error.issues[0]?.message ?? 'Invalid finding input',
        );
      }

      // Always derive riskScore and riskLevel from @auditdeck/core — never trust caller values
      const computedScore = riskScore(parsed.data.likelihood, parsed.data.impact);
      const computedLevel = riskLevel(computedScore);

      try {
        return await db.$transaction(async (tx) => {
          // 1. Cross-tenant guard + `FOR UPDATE` row lock on parent Audit so sequential `F-001`
          // allocation and `audits.transitionStatus` strictly serialize.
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
          const audit = lockedAudits[0];
          if (!audit) {
            throw new NotFoundError('Audit not found');
          }
          if (options?.requireEditableAudit && !isAuditChecklistEditable(audit.status)) {
            throw new ConflictError(`Cannot create findings while audit is ${audit.status}`);
          }

          // 2. Cross-audit/cross-tenant guard: all linkedItemIds MUST belong to this audit
          const validItemIds = await requireItemsInAudit(
            tx,
            cleanOrgId,
            audit.id,
            parsed.data.linkedItemIds,
          );

          let code = input.code?.trim();
          if (!code) {
            const existingCodes = await tx.finding.findMany({
              where: { orgId: cleanOrgId, auditId: audit.id },
              select: { code: true },
            });
            code = computeNextFindingCode(existingCodes.map((r) => r.code));
          }

          const created = await tx.finding.create({
            data: {
              orgId: cleanOrgId,
              auditId: audit.id,
              code,
              title: parsed.data.title,
              description: parsed.data.description,
              affectedAsset: parsed.data.affectedAsset ?? null,
              areaKey: parsed.data.areaKey,
              likelihood: parsed.data.likelihood,
              impact: parsed.data.impact,
              riskScore: computedScore,
              riskLevel: computedLevel,
              cvssVector: parsed.data.cvssVector ?? null,
              cvssScore: parsed.data.cvssScore ?? null,
              classification: parsed.data.classification ?? null,
              sharedWithAuditee: parsed.data.sharedWithAuditee,
              stepsToReproduce: parsed.data.stepsToReproduce ?? null,
              remediation: parsed.data.remediation ?? null,
              references: parsed.data.references,
              status: 'OPEN',
              manuallyVerified: false,
              internalOnly: parsed.data.internalOnly,
              ...(validItemIds.length > 0
                ? {
                    findingItems: {
                      create: validItemIds.map((auditItemId) => ({ auditItemId })),
                    },
                  }
                : {}),
            },
            include: FINDING_INCLUDE,
          });

          return mapFindingRecord(created as unknown as FindingWithRelations);
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('Finding code already exists in this audit');
        }
        throw err;
      }
    },

    async update(
      orgId: string,
      findingId: string,
      input: UpdateFindingRepoInput,
      options?: {
        readonly requireEditableAudit?: boolean;
        readonly validateInTx?: (
          existing: {
            readonly id: string;
            readonly auditId: string;
            readonly code: string;
            readonly status: FindingStatus;
            readonly sharedWithAuditee: boolean;
            readonly internalOnly: boolean;
            readonly likelihood: number;
            readonly impact: number;
            readonly riskLevel: RiskLevel;
            readonly cvssVector: string | null;
            readonly cvssScore: number | null;
          },
          auditStatus: AuditStatus,
        ) => void;
      },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanFindingId = requireId(findingId, 'findingId');

      return db.$transaction(async (tx) => {
        const lockedAudits = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT a."id", a."status"
          FROM "Audit" a
          INNER JOIN "Finding" f ON f."auditId" = a."id"
          WHERE f."id" = ${cleanFindingId}
            AND f."orgId" = ${cleanOrgId}
            AND a."orgId" = ${cleanOrgId}
            AND a."deletedAt" IS NULL
          FOR SHARE OF a FOR UPDATE OF f
        `);
        const lockedAudit = lockedAudits[0];
        if (!lockedAudit) {
          throw new NotFoundError('Finding not found');
        }

        const existing = await tx.finding.findFirst({
          where: {
            id: cleanFindingId,
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Finding not found');
        }

        if (options?.requireEditableAudit && !isAuditChecklistEditable(lockedAudit.status)) {
          throw new ConflictError(`Cannot update findings while audit is ${lockedAudit.status}`);
        }

        options?.validateInTx?.(existing, lockedAudit.status);

        const nextLikelihood = input.likelihood ?? existing.likelihood;
        const nextImpact = input.impact ?? existing.impact;
        let computedScore: number;
        try {
          computedScore = riskScore(nextLikelihood, nextImpact);
        } catch (err) {
          throw new RepositoryValidationError(
            err instanceof Error ? err.message : 'Invalid likelihood or impact',
          );
        }
        const computedLevel = riskLevel(computedScore);

        const nextCvssVector =
          input.cvssVector !== undefined ? input.cvssVector?.trim() || null : existing.cvssVector;
        if (
          nextCvssVector !== null &&
          (nextCvssVector.length > MAX_SHORT_TEXT_LENGTH || !Cvss4VectorRegex.test(nextCvssVector))
        ) {
          throw new RepositoryValidationError('cvssVector must be a valid CVSS:4.0/... vector', {
            cvssVector: 'cvssVector must be a valid CVSS:4.0/... vector',
          });
        }

        const nextCvssScore =
          input.cvssScore !== undefined
            ? input.cvssScore
            : nextCvssVector === null
              ? null
              : existing.cvssScore;
        if (
          nextCvssScore !== null &&
          (Number.isNaN(nextCvssScore) || nextCvssScore < 0 || nextCvssScore > 10)
        ) {
          throw new RepositoryValidationError('cvssScore must be between 0 and 10', {
            cvssScore: 'cvssScore must be between 0 and 10',
          });
        }
        if (nextCvssScore !== null && nextCvssVector === null) {
          throw new RepositoryValidationError(
            'cvssVector is required whenever cvssScore is provided',
            { cvssVector: 'cvssVector is required whenever cvssScore is provided' },
          );
        }

        let nextStatus = existing.status;
        if (input.status !== undefined) {
          const parsedStatus = FindingStatusSchema.safeParse(input.status);
          if (!parsedStatus.success) {
            throw new RepositoryValidationError('Invalid finding status');
          }
          nextStatus = parsedStatus.data;
        }

        let nextClassification = existing.classification;
        if (input.classification !== undefined) {
          if (input.classification === null) {
            nextClassification = null;
          } else {
            const parsedClass = FindingClassificationSchema.safeParse(input.classification);
            if (!parsedClass.success) {
              throw new RepositoryValidationError('Invalid finding classification');
            }
            nextClassification = parsedClass.data;
          }
        }

        let nextVerifiedById = existing.verifiedById;
        if (input.verifiedById !== undefined) {
          if (input.verifiedById === null) {
            nextVerifiedById = null;
          } else {
            const verifier = await requireMemberUserInOrg(
              tx,
              cleanOrgId,
              input.verifiedById,
              'verifiedById',
            );
            nextVerifiedById = verifier.userId;
          }
        }

        if (input.linkedItemIds !== undefined) {
          const validItemIds = await requireItemsInAudit(
            tx,
            cleanOrgId,
            existing.auditId,
            input.linkedItemIds,
          );
          await tx.findingItem.deleteMany({ where: { findingId: existing.id } });
          if (validItemIds.length > 0) {
            await tx.findingItem.createMany({
              data: validItemIds.map((auditItemId) => ({
                findingId: existing.id,
                auditItemId,
              })),
            });
          }
        }

        const nextTitle = input.title !== undefined ? input.title.trim() : existing.title;
        const nextDescription =
          input.description !== undefined ? input.description.trim() : existing.description;
        const nextAreaKey = input.areaKey !== undefined ? input.areaKey.trim() : existing.areaKey;
        if (nextTitle.length === 0 || nextDescription.length === 0 || nextAreaKey.length === 0) {
          throw new RepositoryValidationError(
            'Finding title, description, and areaKey must not be empty',
          );
        }

        const nextAffectedAsset =
          input.affectedAsset !== undefined
            ? input.affectedAsset?.trim() || null
            : existing.affectedAsset;
        const nextStepsToReproduce =
          input.stepsToReproduce !== undefined
            ? input.stepsToReproduce?.trim() || null
            : existing.stepsToReproduce;

        const invalidatedByClaimChange =
          existing.manuallyVerified &&
          input.manuallyVerified === undefined &&
          input.verifiedById === undefined &&
          doesFindingEditInvalidateVerification(
            {
              title: existing.title,
              description: existing.description,
              affectedAsset: existing.affectedAsset,
              areaKey: existing.areaKey,
              likelihood: existing.likelihood,
              impact: existing.impact,
              stepsToReproduce: existing.stepsToReproduce,
            },
            {
              title: nextTitle,
              description: nextDescription,
              affectedAsset: nextAffectedAsset,
              areaKey: nextAreaKey,
              likelihood: nextLikelihood,
              impact: nextImpact,
              stepsToReproduce: nextStepsToReproduce,
            },
          );

        const nextManuallyVerified =
          input.manuallyVerified !== undefined
            ? input.manuallyVerified
            : invalidatedByClaimChange
              ? false
              : existing.manuallyVerified;
        if (invalidatedByClaimChange) {
          nextVerifiedById = null;
        }

        const updated = await tx.finding.update({
          where: { id: existing.id },
          data: {
            title: nextTitle,
            description: nextDescription,
            affectedAsset: nextAffectedAsset,
            areaKey: nextAreaKey,
            likelihood: nextLikelihood,
            impact: nextImpact,
            riskScore: computedScore,
            riskLevel: computedLevel,
            cvssVector: nextCvssVector,
            cvssScore: nextCvssScore,
            classification: nextClassification,
            ...(input.sharedWithAuditee !== undefined
              ? { sharedWithAuditee: input.sharedWithAuditee }
              : {}),
            stepsToReproduce: nextStepsToReproduce,
            ...(input.remediation !== undefined
              ? { remediation: input.remediation?.trim() || null }
              : {}),
            ...(input.references !== undefined
              ? { references: input.references.map((r) => r.trim()).filter((r) => r.length > 0) }
              : {}),
            status: nextStatus,
            manuallyVerified: nextManuallyVerified,
            verifiedById: nextVerifiedById,
            ...(input.internalOnly !== undefined ? { internalOnly: input.internalOnly } : {}),
          },
          include: FINDING_INCLUDE,
        });

        return mapFindingRecord(updated as unknown as FindingWithRelations);
      });
    },

    async verify(
      orgId: string,
      findingId: string,
      input: {
        readonly verifiedById: string;
        readonly note?: string | null;
      },
      options?: { readonly requireEditableAudit?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanFindingId = requireId(findingId, 'findingId');
      const cleanNote = typeof input.note === 'string' ? input.note.trim() : '';
      if (cleanNote.length > MAX_LONG_TEXT_LENGTH) {
        throw new RepositoryValidationError(
          `Verification note must not exceed ${MAX_LONG_TEXT_LENGTH} characters`,
          { note: `Verification note must not exceed ${MAX_LONG_TEXT_LENGTH} characters` },
        );
      }

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            auditId: string;
            auditStatus: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT a."id" AS "auditId", a."status" AS "auditStatus"
          FROM "Audit" a
          INNER JOIN "Finding" f ON f."auditId" = a."id"
          WHERE f."id" = ${cleanFindingId}
            AND f."orgId" = ${cleanOrgId}
            AND a."orgId" = ${cleanOrgId}
            AND a."deletedAt" IS NULL
          FOR SHARE OF a FOR UPDATE OF f
        `);
        const locked = lockedRows[0];
        if (!locked) {
          throw new NotFoundError('Finding not found');
        }

        if (options?.requireEditableAudit && !isAuditChecklistEditable(locked.auditStatus)) {
          throw new ConflictError(`Cannot verify findings while audit is ${locked.auditStatus}`);
        }

        const verifier = await requireMemberUserInOrg(
          tx,
          cleanOrgId,
          input.verifiedById,
          'verifiedById',
        );

        const createdComment =
          cleanNote.length > 0
            ? await tx.comment.create({
                data: {
                  orgId: cleanOrgId,
                  auditId: locked.auditId,
                  auditItemId: null,
                  findingId: cleanFindingId,
                  authorId: verifier.userId,
                  body: formatManualVerificationCommentBody(cleanNote),
                },
                include: {
                  author: {
                    select: {
                      id: true,
                      name: true,
                    },
                  },
                  auditItem: {
                    select: {
                      id: true,
                      itemKey: true,
                      areaKey: true,
                    },
                  },
                  finding: {
                    select: {
                      id: true,
                      code: true,
                    },
                  },
                },
              })
            : null;

        const updated = await tx.finding.update({
          where: { id: cleanFindingId },
          data: {
            manuallyVerified: true,
            verifiedById: verifier.userId,
          },
          include: FINDING_INCLUDE,
        });

        return {
          finding: mapFindingRecord(updated as unknown as FindingWithRelations),
          comment: createdComment,
        };
      });
    },

    async delete(
      orgId: string,
      findingId: string,
      options?: { readonly requireEditableAudit?: boolean },
    ): Promise<{ readonly id: string; readonly auditId: string; readonly code: string }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanFindingId = requireId(findingId, 'findingId');
      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            auditId: string;
            auditStatus: AuditStatus;
            findingCode: string;
          }>
        >(Prisma.sql`
          SELECT a."id" AS "auditId", a."status" AS "auditStatus", f."code" AS "findingCode"
          FROM "Audit" a
          INNER JOIN "Finding" f ON f."auditId" = a."id"
          WHERE f."id" = ${cleanFindingId}
            AND f."orgId" = ${cleanOrgId}
            AND a."orgId" = ${cleanOrgId}
            AND a."deletedAt" IS NULL
          FOR SHARE OF a FOR UPDATE OF f
        `);
        const locked = lockedRows[0];
        if (!locked) {
          throw new NotFoundError('Finding not found');
        }
        if (options?.requireEditableAudit && !isAuditChecklistEditable(locked.auditStatus)) {
          throw new ConflictError(`Cannot delete findings while audit is ${locked.auditStatus}`);
        }
        const deleted = await tx.finding.deleteMany({
          where: { id: cleanFindingId, orgId: cleanOrgId, auditId: locked.auditId },
        });
        if (deleted.count === 0) {
          throw new NotFoundError('Finding not found');
        }
        return {
          id: cleanFindingId,
          auditId: locked.auditId,
          code: locked.findingCode,
        };
      });
    },

    async createCorrectiveActionPlan(orgId: string, findingId: string, input: CreateCapRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanFindingId = requireId(findingId, 'findingId');
      const cleanSubmittedById = requireId(input.submittedById, 'submittedById');
      const plannedAction = input.plannedAction.trim();
      if (plannedAction.length === 0 || plannedAction.length > MAX_LONG_TEXT_LENGTH) {
        throw new RepositoryValidationError('plannedAction is required', {
          plannedAction: 'plannedAction is required',
        });
      }
      const ownerName = input.ownerName.trim();
      if (ownerName.length === 0 || ownerName.length > MAX_SHORT_TEXT_LENGTH) {
        throw new RepositoryValidationError('ownerName is required', {
          ownerName: 'ownerName is required',
        });
      }
      const targetDate =
        input.targetDate instanceof Date ? input.targetDate : new Date(input.targetDate);
      if (Number.isNaN(targetDate.getTime())) {
        throw new RepositoryValidationError('Invalid CAP targetDate', {
          targetDate: 'Invalid targetDate',
        });
      }
      const decisionParsed =
        input.decision !== undefined ? CapDecisionSchema.safeParse(input.decision) : null;
      if (decisionParsed !== null && !decisionParsed.success) {
        throw new RepositoryValidationError('Invalid CAP decision');
      }
      const decision: CapDecision = decisionParsed ? decisionParsed.data : 'PENDING';
      const comment =
        input.comment !== undefined && input.comment !== null ? input.comment.trim() || null : null;
      const decisionComment =
        input.decisionComment !== undefined && input.decisionComment !== null
          ? input.decisionComment.trim() || null
          : null;

      return db.$transaction(async (tx) => {
        const finding = await tx.finding.findFirst({
          where: {
            id: cleanFindingId,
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
        if (!finding) {
          throw new NotFoundError('Finding not found');
        }

        const [submitterMember, submitterResponder] = await Promise.all([
          tx.membership.findUnique({
            where: {
              orgId_userId: {
                orgId: cleanOrgId,
                userId: cleanSubmittedById,
              },
            },
            select: { userId: true },
          }),
          tx.auditResponder.findUnique({
            where: {
              auditId_userId: {
                auditId: finding.auditId,
                userId: cleanSubmittedById,
              },
            },
            select: { userId: true },
          }),
        ]);
        if (!submitterMember && !submitterResponder) {
          throw new NotFoundError('Submitting user not found in organization or audit');
        }

        let cleanDecidedById: string | null = null;
        if (input.decidedById !== undefined && input.decidedById !== null) {
          const decider = await requireMemberUserInOrg(
            tx,
            cleanOrgId,
            input.decidedById,
            'decidedById',
          );
          cleanDecidedById = decider.userId;
        }

        return tx.correctiveActionPlan.create({
          data: {
            orgId: cleanOrgId,
            findingId: finding.id,
            submittedById: cleanSubmittedById,
            plannedAction,
            ownerName,
            targetDate,
            comment,
            decision,
            decisionComment,
            decidedById: cleanDecidedById,
          },
        });
      });
    },
  };
}

export type FindingsRepository = ReturnType<typeof createFindingsRepository>;
