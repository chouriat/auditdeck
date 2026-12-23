import {
  buildActionFromAcceptedCap,
  CapDecisionOutcomeSchema,
  CapDecisionSchema,
  CweIdSchema,
  doesFindingEditInvalidateVerification,
  FindingClassificationSchema,
  FindingInputSchema,
  FindingLocationSchema,
  FindingStatusSchema,
  formatManualVerificationCommentBody,
  isAuditAcceptingCaps,
  isAuditChecklistEditable,
  isOpenFindingStatus,
  MAX_FINDING_LOCATIONS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  OPEN_FINDING_STATUSES,
  parseCvss4Vector,
  redactHttpProof,
  riskLevel,
  riskScore,
  scoreCvss4,
  type AuditStatus,
  type CapDecision,
  type CapDecisionOutcome,
  type FindingClassification,
  type FindingLocation,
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
  toInputJson,
} from './_guards.js';

/**
 * Note: `riskScore`, `riskLevel`, and `cvssScore` are intentionally OMITTED from both create and
 * update inputs; the repository always computes them via `@auditdeck/core` (`riskScore` /
 * `riskLevel` / `scoreCvss4`).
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
  readonly cweId?: string | null;
  readonly affectedLocations?: readonly FindingLocation[];
  readonly proofRequest?: string | null;
  readonly proofResponse?: string | null;
  readonly classification?: FindingClassification | null;
  readonly sharedWithAuditee?: boolean;
  readonly stepsToReproduce?: string | null;
  readonly remediation?: string | null;
  readonly references?: readonly string[];
  readonly internalOnly?: boolean;
  /** Scanner rule that produced the finding (PLAN 8.2). */
  readonly scannerFingerprint?: string | null;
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
  readonly cweId?: string | null;
  readonly affectedLocations?: readonly FindingLocation[];
  readonly proofRequest?: string | null;
  readonly proofResponse?: string | null;
  readonly classification?: FindingClassification | null;
  readonly sharedWithAuditee?: boolean;
  readonly stepsToReproduce?: string | null;
  readonly remediation?: string | null;
  /** Marks `remediation` as an AI draft (FR-82). A remediation edit without it clears the mark. */
  readonly remediationIsAiDraft?: boolean;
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

export interface ListCapGuardOptions {
  readonly responderUserId?: string;
}

export interface CreateCapGuardOptions {
  readonly responderUserId?: string;
  readonly requireSharedPublicFinding?: boolean;
  readonly disallowClosedOrArchived?: boolean;
  readonly disallowDuplicateActiveCap?: boolean;
}

export interface DecideCapRepoInput {
  readonly decidedById: string;
  readonly decision: CapDecisionOutcome;
  readonly decisionComment?: string | null;
}

export interface DecideCapGuardOptions {
  readonly disallowClosedOrArchived?: boolean;
}

const CAP_INCLUDE = {
  finding: {
    select: {
      id: true,
      auditId: true,
      code: true,
      title: true,
      riskLevel: true,
      riskScore: true,
      classification: true,
      status: true,
      sharedWithAuditee: true,
      internalOnly: true,
    },
  },
  submittedBy: {
    select: {
      id: true,
      name: true,
    },
  },
  decidedBy: {
    select: {
      id: true,
      name: true,
    },
  },
} as const;

const CAP_CREATED_ACTION_INCLUDE = {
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

export function parseStoredFindingLocations(raw: unknown): readonly FindingLocation[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const parsed: FindingLocation[] = [];
  for (const item of raw) {
    const res = FindingLocationSchema.safeParse(item);
    if (res.success) {
      parsed.push(res.data);
    }
  }
  return parsed;
}

function normalizeProofField(
  raw: string | null | undefined,
  fieldName: 'proofRequest' | 'proofResponse',
): string | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  if (raw.includes('\u0000')) {
    const msg = `${fieldName} must not contain NUL characters`;
    throw new RepositoryValidationError(msg, { [fieldName]: msg });
  }
  if (raw.length > MAX_LONG_TEXT_LENGTH) {
    const msg = `${fieldName} must not exceed ${MAX_LONG_TEXT_LENGTH} characters`;
    throw new RepositoryValidationError(msg, { [fieldName]: msg });
  }
  if (raw.trim().length === 0) {
    return null;
  }
  const redacted = redactHttpProof(raw);
  if (redacted.length > MAX_LONG_TEXT_LENGTH) {
    const msg = `${fieldName} must not exceed ${MAX_LONG_TEXT_LENGTH} characters after header redaction`;
    throw new RepositoryValidationError(msg, { [fieldName]: msg });
  }
  return redacted;
}

function mapFindingRecord(
  row: FindingWithRelations,
  options?: { readonly responderMode?: boolean },
) {
  const isResponder = options?.responderMode === true;
  const verifiedBy = isResponder ? null : (row.verifiedBy ?? null);
  const findingItems = isResponder ? [] : (row.findingItems ?? []);

  return {
    ...row,
    affectedLocations: parseStoredFindingLocations(row.affectedLocations),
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
    /** Codes, titles and scanner fingerprints of an audit's findings, for import de-duplication. */
    async listDedupKeysByAudit(orgId: string, auditId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      return db.finding.findMany({
        where: { orgId: cleanOrgId, auditId: audit.id },
        select: { code: true, title: true, scannerFingerprint: true },
        orderBy: { code: 'asc' },
      });
    },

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
        ...(input.cvssVector != null && input.cvssVector.trim().length > 0
          ? { cvssVector: input.cvssVector }
          : {}),
        ...(input.cweId != null && input.cweId.trim().length > 0 ? { cweId: input.cweId } : {}),
        affectedLocations: input.affectedLocations ? [...input.affectedLocations] : [],
        ...(input.proofRequest != null ? { proofRequest: input.proofRequest } : {}),
        ...(input.proofResponse != null ? { proofResponse: input.proofResponse } : {}),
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

      // Always derive riskScore, riskLevel, and cvssScore from @auditdeck/core — never trust caller values
      const computedScore = riskScore(parsed.data.likelihood, parsed.data.impact);
      const computedLevel = riskLevel(computedScore);
      const cleanCvssVector = parsed.data.cvssVector ?? null;
      const computedCvssScore = cleanCvssVector !== null ? scoreCvss4(cleanCvssVector) : null;
      const cleanProofRequest = normalizeProofField(parsed.data.proofRequest, 'proofRequest');
      const cleanProofResponse = normalizeProofField(parsed.data.proofResponse, 'proofResponse');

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
              cvssVector: cleanCvssVector,
              cvssScore: computedCvssScore,
              cweId: parsed.data.cweId ?? null,
              affectedLocations: toInputJson(parsed.data.affectedLocations),
              proofRequest: cleanProofRequest,
              proofResponse: cleanProofResponse,
              classification: parsed.data.classification ?? null,
              sharedWithAuditee: parsed.data.sharedWithAuditee,
              stepsToReproduce: parsed.data.stepsToReproduce ?? null,
              remediation: parsed.data.remediation ?? null,
              references: parsed.data.references,
              status: 'OPEN',
              manuallyVerified: false,
              internalOnly: parsed.data.internalOnly,
              scannerFingerprint: input.scannerFingerprint?.trim().slice(0, 200) || null,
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

        // When `input.cvssVector !== undefined`, strictly validate and recompute `cvssScore`.
        // When `input.cvssVector === undefined`, still recompute `cvssScore` if the stored
        // vector is a valid CVSS 4.0 vector (fixing pre-10.3 hand-typed scores), while leaving
        // legacy malformed vectors untouched so unrelated edits do not fail unless the profile
        // requires CVSS (enforced via `options.validateInTx`; FR-112).
        let nextCvssVector = existing.cvssVector;
        let nextCvssScore = existing.cvssScore;
        if (input.cvssVector !== undefined) {
          const candidateVector = input.cvssVector?.trim() || null;
          if (candidateVector === null) {
            nextCvssVector = null;
            nextCvssScore = null;
          } else {
            if (candidateVector.length > MAX_SHORT_TEXT_LENGTH) {
              const msg = `cvssVector must not exceed ${MAX_SHORT_TEXT_LENGTH} characters`;
              throw new RepositoryValidationError(msg, { cvssVector: msg });
            }
            const parsedVector = parseCvss4Vector(candidateVector);
            if (!parsedVector.ok) {
              throw new RepositoryValidationError(parsedVector.message, {
                cvssVector: parsedVector.message,
              });
            }
            nextCvssVector = candidateVector;
            nextCvssScore = scoreCvss4(candidateVector);
          }
        } else if (existing.cvssVector !== null) {
          const trimmedExisting = existing.cvssVector.trim();
          if (trimmedExisting.length === 0) {
            nextCvssVector = null;
            nextCvssScore = null;
          } else if (
            trimmedExisting.length <= MAX_SHORT_TEXT_LENGTH &&
            parseCvss4Vector(trimmedExisting).ok
          ) {
            nextCvssVector = trimmedExisting;
            nextCvssScore = scoreCvss4(trimmedExisting);
          }
        }

        let nextCweId = existing.cweId;
        if (input.cweId !== undefined) {
          const candidateCwe = input.cweId?.trim() || null;
          if (candidateCwe === null) {
            nextCweId = null;
          } else {
            const parsedCwe = CweIdSchema.safeParse(candidateCwe);
            if (!parsedCwe.success) {
              const msg = parsedCwe.error.issues[0]?.message ?? 'Invalid CWE identifier';
              throw new RepositoryValidationError(msg, { cweId: msg });
            }
            nextCweId = parsedCwe.data;
          }
        }

        const existingLocations = parseStoredFindingLocations(existing.affectedLocations);
        let nextAffectedLocations: readonly FindingLocation[] = existingLocations;
        if (input.affectedLocations !== undefined) {
          if (input.affectedLocations.length > MAX_FINDING_LOCATIONS) {
            const msg = `affectedLocations must contain at most ${MAX_FINDING_LOCATIONS} entries`;
            throw new RepositoryValidationError(msg, { affectedLocations: msg });
          }
          const validatedLocations: FindingLocation[] = [];
          for (const rawLoc of input.affectedLocations) {
            const parsedLoc = FindingLocationSchema.safeParse(rawLoc);
            if (!parsedLoc.success) {
              const msg = parsedLoc.error.issues[0]?.message ?? 'Invalid affected location';
              throw new RepositoryValidationError(msg, { affectedLocations: msg });
            }
            validatedLocations.push(parsedLoc.data);
          }
          nextAffectedLocations = validatedLocations;
        }

        const nextProofRequest =
          input.proofRequest !== undefined
            ? normalizeProofField(input.proofRequest, 'proofRequest')
            : existing.proofRequest;
        const nextProofResponse =
          input.proofResponse !== undefined
            ? normalizeProofField(input.proofResponse, 'proofResponse')
            : existing.proofResponse;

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
              affectedLocations: existingLocations,
              proofRequest: existing.proofRequest,
              proofResponse: existing.proofResponse,
            },
            {
              title: nextTitle,
              description: nextDescription,
              affectedAsset: nextAffectedAsset,
              areaKey: nextAreaKey,
              likelihood: nextLikelihood,
              impact: nextImpact,
              stepsToReproduce: nextStepsToReproduce,
              affectedLocations: nextAffectedLocations,
              proofRequest: nextProofRequest,
              proofResponse: nextProofResponse,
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
            cweId: nextCweId,
            ...(input.affectedLocations !== undefined
              ? { affectedLocations: toInputJson(nextAffectedLocations) }
              : {}),
            proofRequest: nextProofRequest,
            proofResponse: nextProofResponse,
            classification: nextClassification,
            ...(input.sharedWithAuditee !== undefined
              ? { sharedWithAuditee: input.sharedWithAuditee }
              : {}),
            stepsToReproduce: nextStepsToReproduce,
            ...(input.remediation !== undefined
              ? {
                  remediation: input.remediation?.trim() || null,
                  // Re-saving the form with the draft unchanged keeps the mark; any edit clears it.
                  remediationIsAiDraft:
                    input.remediationIsAiDraft ??
                    (existing.remediationIsAiDraft &&
                      (input.remediation?.trim() || null) === existing.remediation),
                }
              : input.remediationIsAiDraft !== undefined
                ? { remediationIsAiDraft: input.remediationIsAiDraft }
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

    async listCorrectiveActionPlansByFinding(
      orgId: string,
      findingId: string,
      options?: ListCapGuardOptions,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanFindingId = requireId(findingId, 'findingId');
      const cleanResponderId =
        options?.responderUserId !== undefined
          ? requireId(options.responderUserId, 'responderUserId')
          : undefined;

      const finding = await db.finding.findFirst({
        where: {
          id: cleanFindingId,
          orgId: cleanOrgId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
            ...(cleanResponderId !== undefined
              ? {
                  responders: {
                    some: { userId: cleanResponderId },
                  },
                }
              : {}),
          },
          ...(cleanResponderId !== undefined
            ? {
                sharedWithAuditee: true,
                internalOnly: false,
              }
            : {}),
        },
        select: {
          id: true,
        },
      });
      if (!finding) {
        throw new NotFoundError('Finding not found');
      }

      return db.correctiveActionPlan.findMany({
        where: {
          orgId: cleanOrgId,
          findingId: finding.id,
        },
        include: CAP_INCLUDE,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
    },

    async listCorrectiveActionPlansByAudit(
      orgId: string,
      auditId: string,
      options?: ListCapGuardOptions,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      const cleanResponderId =
        options?.responderUserId !== undefined
          ? requireId(options.responderUserId, 'responderUserId')
          : undefined;

      if (cleanResponderId !== undefined) {
        const responder = await db.auditResponder.findUnique({
          where: {
            auditId_userId: {
              auditId: audit.id,
              userId: cleanResponderId,
            },
          },
          select: { userId: true },
        });
        if (!responder) {
          throw new NotFoundError('Audit not found');
        }
      }

      return db.correctiveActionPlan.findMany({
        where: {
          orgId: cleanOrgId,
          finding: {
            orgId: cleanOrgId,
            auditId: audit.id,
            ...(cleanResponderId !== undefined
              ? {
                  sharedWithAuditee: true,
                  internalOnly: false,
                }
              : {}),
          },
        },
        include: CAP_INCLUDE,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
    },

    async getCorrectiveActionPlanById(orgId: string, capId: string, options?: ListCapGuardOptions) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanCapId = requireId(capId, 'capId');
      const cleanResponderId =
        options?.responderUserId !== undefined
          ? requireId(options.responderUserId, 'responderUserId')
          : undefined;

      const row = await db.correctiveActionPlan.findFirst({
        where: {
          id: cleanCapId,
          orgId: cleanOrgId,
          finding: {
            orgId: cleanOrgId,
            ...(cleanResponderId !== undefined
              ? {
                  sharedWithAuditee: true,
                  internalOnly: false,
                }
              : {}),
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
              ...(cleanResponderId !== undefined
                ? {
                    responders: {
                      some: { userId: cleanResponderId },
                    },
                  }
                : {}),
            },
          },
        },
        include: CAP_INCLUDE,
      });

      if (!row) {
        throw new NotFoundError('Corrective action plan not found');
      }
      return row;
    },

    async createCorrectiveActionPlan(
      orgId: string,
      findingId: string,
      input: CreateCapRepoInput,
      options?: CreateCapGuardOptions,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanFindingId = requireId(findingId, 'findingId');
      const cleanSubmittedById = requireId(input.submittedById, 'submittedById');
      const cleanResponderId =
        options?.responderUserId !== undefined
          ? requireId(options.responderUserId, 'responderUserId')
          : undefined;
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
        const lockedRows = await tx.$queryRaw<
          Array<{
            auditId: string;
            auditStatus: AuditStatus;
            findingId: string;
            sharedWithAuditee: boolean;
            internalOnly: boolean;
          }>
        >(Prisma.sql`
          SELECT
            a."id" AS "auditId",
            a."status" AS "auditStatus",
            f."id" AS "findingId",
            f."sharedWithAuditee" AS "sharedWithAuditee",
            f."internalOnly" AS "internalOnly"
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

        if (cleanResponderId !== undefined) {
          const responder = await tx.auditResponder.findUnique({
            where: {
              auditId_userId: {
                auditId: locked.auditId,
                userId: cleanResponderId,
              },
            },
            select: { userId: true },
          });
          if (!responder || !locked.sharedWithAuditee || locked.internalOnly) {
            throw new NotFoundError('Finding not found');
          }
        }

        if (
          options?.requireSharedPublicFinding &&
          (!locked.sharedWithAuditee || locked.internalOnly)
        ) {
          throw new ConflictError(
            'Corrective action plans can only be submitted on findings shared with the auditee',
          );
        }

        if (options?.disallowClosedOrArchived && !isAuditAcceptingCaps(locked.auditStatus)) {
          throw new ConflictError(
            `Cannot submit corrective action plans while audit is ${locked.auditStatus}`,
          );
        }

        if (options?.disallowDuplicateActiveCap) {
          const existingCaps = await tx.correctiveActionPlan.findMany({
            where: {
              orgId: cleanOrgId,
              findingId: locked.findingId,
            },
            select: {
              decision: true,
            },
          });
          if (existingCaps.some((entry) => entry.decision === 'ACCEPTED')) {
            throw new ConflictError(
              'An accepted corrective action plan already exists for this finding',
            );
          }
          if (existingCaps.some((entry) => entry.decision === 'PENDING')) {
            throw new ConflictError(
              'A corrective action plan is already pending review for this finding',
            );
          }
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
                auditId: locked.auditId,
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
            findingId: locked.findingId,
            submittedById: cleanSubmittedById,
            plannedAction,
            ownerName,
            targetDate,
            comment,
            decision,
            decisionComment,
            decidedById: cleanDecidedById,
          },
          include: CAP_INCLUDE,
        });
      });
    },

    async decideCorrectiveActionPlan(
      orgId: string,
      capId: string,
      input: DecideCapRepoInput,
      options?: DecideCapGuardOptions,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanCapId = requireId(capId, 'capId');
      const cleanDecidedById = requireId(input.decidedById, 'decidedById');
      const decisionParsed = CapDecisionOutcomeSchema.safeParse(input.decision);
      if (!decisionParsed.success) {
        throw new RepositoryValidationError('CAP decision must be ACCEPTED or REJECTED', {
          decision: 'CAP decision must be ACCEPTED or REJECTED',
        });
      }
      const decision = decisionParsed.data;
      const decisionComment =
        input.decisionComment !== undefined && input.decisionComment !== null
          ? input.decisionComment.trim() || null
          : null;
      if (decisionComment !== null && decisionComment.length > MAX_LONG_TEXT_LENGTH) {
        throw new RepositoryValidationError('decisionComment exceeds maximum length', {
          decisionComment: 'decisionComment exceeds maximum length',
        });
      }

      return db.$transaction(async (tx) => {
        const decider = await requireMemberUserInOrg(
          tx,
          cleanOrgId,
          cleanDecidedById,
          'decidedById',
        );

        const lockedRows = await tx.$queryRaw<
          Array<{
            capId: string;
            currentDecision: CapDecision;
            plannedAction: string;
            ownerName: string;
            targetDate: Date;
            comment: string | null;
            findingId: string;
            findingCode: string;
            findingTitle: string;
            auditId: string;
            auditStatus: AuditStatus;
            auditeeName: string;
          }>
        >(Prisma.sql`
          SELECT
            cap."id" AS "capId",
            cap."decision" AS "currentDecision",
            cap."plannedAction" AS "plannedAction",
            cap."ownerName" AS "ownerName",
            cap."targetDate" AS "targetDate",
            cap."comment" AS "comment",
            f."id" AS "findingId",
            f."code" AS "findingCode",
            f."title" AS "findingTitle",
            a."id" AS "auditId",
            a."status" AS "auditStatus",
            au."name" AS "auditeeName"
          FROM "CorrectiveActionPlan" cap
          INNER JOIN "Finding" f ON f."id" = cap."findingId"
          INNER JOIN "Audit" a ON a."id" = f."auditId"
          INNER JOIN "Auditee" au ON au."id" = a."auditeeId"
          WHERE cap."id" = ${cleanCapId}
            AND cap."orgId" = ${cleanOrgId}
            AND f."orgId" = ${cleanOrgId}
            AND a."orgId" = ${cleanOrgId}
            AND a."deletedAt" IS NULL
          FOR SHARE OF a FOR UPDATE OF f, cap
        `);
        const locked = lockedRows[0];
        if (!locked) {
          throw new NotFoundError('Corrective action plan not found');
        }

        if (options?.disallowClosedOrArchived && !isAuditAcceptingCaps(locked.auditStatus)) {
          throw new ConflictError(
            `Cannot decide corrective action plans while audit is ${locked.auditStatus}`,
          );
        }

        if (locked.currentDecision !== 'PENDING') {
          throw new ConflictError(
            `Corrective action plan has already been ${locked.currentDecision.toLowerCase()}`,
          );
        }

        if (decision === 'ACCEPTED') {
          const otherAccepted = await tx.correctiveActionPlan.findFirst({
            where: {
              orgId: cleanOrgId,
              findingId: locked.findingId,
              decision: 'ACCEPTED',
              id: { not: locked.capId },
            },
            select: { id: true },
          });
          if (otherAccepted) {
            throw new ConflictError(
              'Another corrective action plan has already been accepted for this finding',
            );
          }
        }

        const updatedCap = await tx.correctiveActionPlan.update({
          where: { id: locked.capId },
          data: {
            decision,
            decisionComment,
            decidedById: decider.userId,
          },
          include: CAP_INCLUDE,
        });

        let createdAction: {
          readonly id: string;
          readonly orgId: string;
          readonly auditId: string;
          readonly title: string;
          readonly description: string | null;
          readonly ownerUserId: string | null;
          readonly ownerUser: { readonly id: string; readonly name: string } | null;
          readonly ownerExternal: { readonly name: string; readonly email?: string } | null;
          readonly ownerName: string | null;
          readonly dueDate: Date;
          readonly resources: string | null;
          readonly status: 'TODO' | 'IN_PROGRESS' | 'DONE' | 'BLOCKED';
          readonly linkedFindingIds: readonly string[];
          readonly linkedFindingCodes: readonly string[];
          readonly linkedFindings: readonly {
            readonly id: string;
            readonly code: string;
            readonly title: string;
            readonly riskLevel: RiskLevel;
            readonly riskScore: number;
            readonly status: FindingStatus;
            readonly internalOnly: boolean;
          }[];
          readonly createdAt: Date;
        } | null = null;

        if (decision === 'ACCEPTED') {
          const actionDraft = buildActionFromAcceptedCap({
            findingId: locked.findingId,
            findingCode: locked.findingCode,
            findingTitle: locked.findingTitle,
            plannedAction: locked.plannedAction,
            ownerName: locked.ownerName,
            auditeeName: locked.auditeeName,
            targetDate: locked.targetDate,
            comment: locked.comment,
          });

          const rawAction = await tx.action.create({
            data: {
              orgId: cleanOrgId,
              auditId: locked.auditId,
              title: actionDraft.title,
              description: actionDraft.description,
              ownerUserId: null,
              ownerExternal: toInputJson(actionDraft.ownerExternal),
              dueDate: actionDraft.dueDate,
              resources: null,
              status: 'TODO',
              actionFindings: {
                create: [{ findingId: locked.findingId }],
              },
            },
            include: CAP_CREATED_ACTION_INCLUDE,
          });

          createdAction = {
            ...rawAction,
            ownerExternal: { name: actionDraft.ownerExternal.name },
            ownerName: actionDraft.ownerExternal.name,
            linkedFindingIds: rawAction.actionFindings.map((af) => af.findingId),
            linkedFindingCodes: rawAction.actionFindings.map((af) => af.finding.code),
            linkedFindings: rawAction.actionFindings.map((af) => ({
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

        return {
          correctiveActionPlan: updatedCap,
          createdAction,
        };
      });
    },
  };
}

export type FindingsRepository = ReturnType<typeof createFindingsRepository>;
