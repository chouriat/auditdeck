import { NotFoundError, RepositoryValidationError } from '../errors.js';
import { type PrismaClient } from '../generated/prisma/client.js';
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

const MAX_EVIDENCE_SIZE_BYTES = 25 * 1024 * 1024; // 25 MB (SPEC FR-33)
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/i;

const EVIDENCE_INCLUDE = {
  uploadedBy: {
    select: {
      id: true,
      name: true,
    },
  },
} as const;

export function createEvidenceRepository(db: PrismaClient) {
  return {
    async listByAudit(
      orgId: string,
      auditId: string,
      options?: { readonly includeInternal?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      const includeInternal = options?.includeInternal !== false;

      return db.evidence.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
          ...(includeInternal ? {} : { internalOnly: false }),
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

    async create(orgId: string, auditId: string, input: CreateEvidenceRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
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
        // 1. Cross-tenant guard: auditId MUST belong to cleanOrgId
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);

        // 2. Cross-tenant guard: uploadedById MUST be a member of cleanOrgId
        const uploader = await requireMemberUserInOrg(
          tx,
          cleanOrgId,
          input.uploadedById,
          'uploadedById',
        );

        // 3. Cross-audit/cross-tenant guard: auditItemId (if set) MUST belong to this audit
        let auditItemId: string | null = null;
        if (input.auditItemId !== undefined && input.auditItemId !== null) {
          const [validItemId] = await requireItemsInAudit(tx, cleanOrgId, audit.id, [
            input.auditItemId,
          ]);
          auditItemId = validItemId!;
        }

        // 4. Cross-audit/cross-tenant guard: findingId (if set) MUST belong to (cleanOrgId, audit.id)
        let findingId: string | null = null;
        if (input.findingId !== undefined && input.findingId !== null) {
          const [validFindingId] = await requireFindingsInAudit(tx, cleanOrgId, audit.id, [
            input.findingId,
          ]);
          findingId = validFindingId!;
        }

        return tx.evidence.create({
          data: {
            orgId: cleanOrgId,
            auditId: audit.id,
            auditItemId,
            findingId,
            storageKey,
            fileName,
            contentType,
            size: input.size,
            sha256,
            internalOnly: input.internalOnly === true,
            uploadedById: uploader.userId,
          },
          include: EVIDENCE_INCLUDE,
        });
      });
    },

    async update(orgId: string, evidenceId: string, input: UpdateEvidenceRepoInput) {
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
