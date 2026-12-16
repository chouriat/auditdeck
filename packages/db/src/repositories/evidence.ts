import {
  isAuditChecklistEditable,
  MAX_EVIDENCE_SIZE_BYTES,
  type AuditStatus,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  requireAuditInOrg,
  requireFindingsInAudit,
  requireId,
  requireItemsInAudit,
  requireMemberUserInOrg,
  requireOrgId,
} from './_guards.js';

export interface CreateEvidenceRepoInput {
  readonly auditItemId?: string | null;
  readonly findingId?: string | null;
  readonly evidenceRequestId?: string | null;
  readonly storageKey: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly?: boolean;
  readonly uploadedById: string;
}

export interface UpdateEvidenceRepoInput {
  readonly internalOnly?: boolean;
  readonly auditItemId?: string | null;
  readonly findingId?: string | null;
}

export interface ListAuditEvidenceOptions {
  readonly includeInternal?: boolean;
  readonly auditItemId?: string;
  readonly findingId?: string;
}

const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/i;

const EVIDENCE_INCLUDE = {
  uploadedBy: {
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
      sharedWithAuditee: true,
      internalOnly: true,
    },
  },
  evidenceRequestEvidence: {
    select: {
      evidenceRequest: {
        select: {
          id: true,
          requestedFromUserId: true,
        },
      },
    },
  },
} as const;

export function createEvidenceRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string, options?: ListAuditEvidenceOptions) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      const includeInternal = options?.includeInternal !== false;
      const cleanItemId =
        options?.auditItemId !== undefined
          ? requireId(options.auditItemId, 'auditItemId')
          : undefined;
      const cleanFindingId =
        options?.findingId !== undefined ? requireId(options.findingId, 'findingId') : undefined;

      return db.evidence.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
          ...(includeInternal ? {} : { internalOnly: false }),
          ...(cleanItemId !== undefined ? { auditItemId: cleanItemId } : {}),
          ...(cleanFindingId !== undefined ? { findingId: cleanFindingId } : {}),
        },
        include: EVIDENCE_INCLUDE,
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
    },

    async getById(
      orgId: string,
      evidenceId: string,
      options?: { readonly includeInternal?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanEvidenceId = requireId(evidenceId, 'evidenceId');
      const includeInternal = options?.includeInternal !== false;

      const evidence = await db.evidence.findFirst({
        where: {
          id: cleanEvidenceId,
          orgId: cleanOrgId,
          ...(includeInternal ? {} : { internalOnly: false }),
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: EVIDENCE_INCLUDE,
      });
      if (!evidence) {
        throw new NotFoundError('Evidence not found');
      }
      return evidence;
    },

    async hasStorageKey(orgId: string, storageKey: string): Promise<boolean> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanKey = storageKey.trim();
      if (cleanKey.length === 0) {
        return false;
      }
      const existing = await db.evidence.findFirst({
        where: {
          orgId: cleanOrgId,
          storageKey: cleanKey,
        },
        select: { id: true },
      });
      return existing !== null;
    },

    async create(
      orgId: string,
      auditId: string,
      input: CreateEvidenceRepoInput,
      options?: { readonly requireEditableAudit?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const storageKey = input.storageKey.trim();
      const fileName = input.fileName.trim();
      const contentType = input.contentType.trim();
      const sha256 = input.sha256.trim().toLowerCase();

      if (storageKey.length === 0 || fileName.length === 0 || contentType.length === 0) {
        throw new RepositoryValidationError(
          'Evidence storageKey, fileName, and contentType must not be empty',
        );
      }
      if (
        !Number.isInteger(input.size) ||
        input.size <= 0 ||
        input.size > MAX_EVIDENCE_SIZE_BYTES
      ) {
        throw new RepositoryValidationError(
          `Evidence size must be between 1 and ${MAX_EVIDENCE_SIZE_BYTES} bytes`,
        );
      }
      if (!SHA256_HEX_REGEX.test(sha256)) {
        throw new RepositoryValidationError('Evidence sha256 must be a 64-character hex string');
      }

      return db.$transaction(async (tx) => {
        // 1. Cross-tenant guard + row lock on parent Audit to serialize concurrent upload confirms
        // and verify editable status atomically inside the transaction.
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
          throw new ConflictError(`Cannot upload evidence while audit is ${lockedAudit.status}`);
        }

        // 2. Replay guard: reject duplicate confirmation of the same storageKey
        const existingStorageKey = await tx.evidence.findFirst({
          where: { storageKey },
          select: { id: true },
        });
        if (existingStorageKey) {
          throw new ConflictError('Evidence upload has already been confirmed');
        }

        // 3. Cross-tenant guard: uploadedById MUST be a member of cleanOrgId
        const uploader = await requireMemberUserInOrg(
          tx,
          cleanOrgId,
          input.uploadedById,
          'uploadedById',
        );

        // 4. Cross-audit/cross-tenant guard: auditItemId (if set) MUST belong to this audit
        let auditItemId: string | null = null;
        if (input.auditItemId !== undefined && input.auditItemId !== null) {
          const [validItemId] = await requireItemsInAudit(tx, cleanOrgId, lockedAudit.id, [
            input.auditItemId,
          ]);
          auditItemId = validItemId!;
        }

        // 5. Cross-audit/cross-tenant guard: findingId (if set) MUST belong to (cleanOrgId, audit.id)
        let findingId: string | null = null;
        if (input.findingId !== undefined && input.findingId !== null) {
          const [validFindingId] = await requireFindingsInAudit(tx, cleanOrgId, lockedAudit.id, [
            input.findingId,
          ]);
          findingId = validFindingId!;
        }

        // 6. Cross-audit/cross-tenant guard: evidenceRequestId (if set) MUST belong to (cleanOrgId, audit.id)
        let evidenceRequestId: string | null = null;
        if (input.evidenceRequestId !== undefined && input.evidenceRequestId !== null) {
          const cleanReqId = requireId(input.evidenceRequestId, 'evidenceRequestId');
          const reqRow = await tx.evidenceRequest.findFirst({
            where: {
              id: cleanReqId,
              orgId: cleanOrgId,
              auditId: lockedAudit.id,
            },
            select: { id: true },
          });
          if (!reqRow) {
            throw new NotFoundError('Evidence request not found');
          }
          evidenceRequestId = reqRow.id;
        }

        return tx.evidence.create({
          data: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
            auditItemId,
            findingId,
            storageKey,
            fileName,
            contentType,
            size: input.size,
            sha256,
            internalOnly: input.internalOnly === true,
            uploadedById: uploader.userId,
            ...(evidenceRequestId !== null
              ? {
                  evidenceRequestEvidence: {
                    create: {
                      evidenceRequestId,
                    },
                  },
                }
              : {}),
          },
          include: EVIDENCE_INCLUDE,
        });
      });
    },

    async update(
      orgId: string,
      evidenceId: string,
      input: UpdateEvidenceRepoInput,
      options?: { readonly requireEditableAudit?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanEvidenceId = requireId(evidenceId, 'evidenceId');

      return db.$transaction(async (tx) => {
        const existing = await tx.evidence.findFirst({
          where: {
            id: cleanEvidenceId,
            orgId: cleanOrgId,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Evidence not found');
        }

        if (options?.requireEditableAudit) {
          const lockedAudits = await tx.$queryRaw<
            Array<{
              id: string;
              status: AuditStatus;
            }>
          >(Prisma.sql`
            SELECT "id", "status"
            FROM "Audit"
            WHERE "id" = ${existing.auditId}
              AND "orgId" = ${cleanOrgId}
              AND "deletedAt" IS NULL
            FOR UPDATE
          `);
          const lockedAudit = lockedAudits[0];
          if (!lockedAudit) {
            throw new NotFoundError('Evidence not found');
          }
          if (!isAuditChecklistEditable(lockedAudit.status)) {
            throw new ConflictError(`Cannot update evidence while audit is ${lockedAudit.status}`);
          }
        }

        let nextItemId = existing.auditItemId;
        if (input.auditItemId !== undefined) {
          if (input.auditItemId === null) {
            nextItemId = null;
          } else {
            const [validItemId] = await requireItemsInAudit(tx, cleanOrgId, existing.auditId, [
              input.auditItemId,
            ]);
            nextItemId = validItemId!;
          }
        }

        let nextFindingId = existing.findingId;
        if (input.findingId !== undefined) {
          if (input.findingId === null) {
            nextFindingId = null;
          } else {
            const [validFindingId] = await requireFindingsInAudit(
              tx,
              cleanOrgId,
              existing.auditId,
              [input.findingId],
            );
            nextFindingId = validFindingId!;
          }
        }

        return tx.evidence.update({
          where: { id: existing.id },
          data: {
            ...(input.internalOnly !== undefined ? { internalOnly: input.internalOnly } : {}),
            auditItemId: nextItemId,
            findingId: nextFindingId,
          },
          include: EVIDENCE_INCLUDE,
        });
      });
    },

    async delete(orgId: string, evidenceId: string): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanEvidenceId = requireId(evidenceId, 'evidenceId');
      const deleted = await db.evidence.deleteMany({
        where: { id: cleanEvidenceId, orgId: cleanOrgId },
      });
      if (deleted.count === 0) {
        throw new NotFoundError('Evidence not found');
      }
    },
  };
}

export type EvidenceRepository = ReturnType<typeof createEvidenceRepository>;
