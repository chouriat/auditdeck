import {
  isAuditChecklistEditable,
  isEvidenceRequestAddressedToResponder,
  type AuditStatus,
  type EvidenceRequestStatus,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  dedupeTrimmedIds,
  requireAuditInOrg,
  requireId,
  requireItemsInAudit,
  requireOrgId,
  type DbClientOrTx,
} from './_guards.js';

export interface CreateEvidenceRequestRepoInput {
  readonly title: string;
  readonly description?: string | null;
  readonly controlRefs?: readonly string[];
  readonly auditItemIds?: readonly string[];
  readonly requestedFromUserId?: string | null;
  readonly requestedFromName?: string | null;
  readonly dueDate?: Date | null;
}

export interface UpdateEvidenceRequestRepoInput {
  readonly title?: string;
  readonly description?: string | null;
  readonly controlRefs?: readonly string[];
  readonly auditItemIds?: readonly string[];
  readonly requestedFromUserId?: string | null;
  readonly requestedFromName?: string | null;
  readonly dueDate?: Date | null;
  readonly status?: EvidenceRequestStatus;
  readonly evidenceIds?: readonly string[];
}

export interface EvidenceRequestVisibilityOptions {
  readonly responderUserId?: string;
}

export interface ExistingEvidenceRequestSnapshot {
  readonly id: string;
  readonly auditId: string;
  readonly status: EvidenceRequestStatus;
  readonly requestedFromUserId: string | null;
  readonly publicEvidenceCount: number;
}

export interface UpdateEvidenceRequestRepoOptions {
  readonly requireEditableAudit?: boolean;
  readonly responderUserId?: string;
  readonly validateInTx?: (
    existing: ExistingEvidenceRequestSnapshot,
    nextPublicEvidenceCount: number,
  ) => void;
}

const EVIDENCE_REQUEST_INCLUDE = {
  requestedFromUser: {
    select: {
      id: true,
      name: true,
      email: true,
    },
  },
  evidenceRequestEvidence: {
    include: {
      evidence: {
        select: {
          id: true,
          fileName: true,
          contentType: true,
          size: true,
          sha256: true,
          internalOnly: true,
          uploadedById: true,
          createdAt: true,
          uploadedBy: {
            select: {
              id: true,
              name: true,
            },
          },
          finding: {
            select: {
              id: true,
              internalOnly: true,
            },
          },
        },
      },
    },
    orderBy: {
      evidenceId: 'asc',
    },
  },
} as const;

type RawEvidenceRequestRow = Prisma.EvidenceRequestGetPayload<{
  include: typeof EVIDENCE_REQUEST_INCLUDE;
}>;

export interface EvidenceRequestAttachedEvidenceRecord {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly: boolean;
  readonly uploadedBy: {
    readonly id: string;
    readonly name: string;
  };
  readonly createdAt: Date;
}

export interface EvidenceRequestRecord {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly title: string;
  readonly description: string | null;
  readonly controlRefs: readonly string[];
  readonly auditItemIds: readonly string[];
  readonly requestedFromUserId: string | null;
  readonly requestedFromUser: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  } | null;
  readonly requestedFromName: string | null;
  readonly dueDate: Date | null;
  readonly status: EvidenceRequestStatus;
  readonly evidence: readonly EvidenceRequestAttachedEvidenceRecord[];
  readonly createdAt: Date;
}

function isEvidenceVisibleToResponder(
  evidence: RawEvidenceRequestRow['evidenceRequestEvidence'][number]['evidence'],
): boolean {
  if (evidence.internalOnly) {
    return false;
  }
  if (evidence.finding && evidence.finding.internalOnly) {
    return false;
  }
  return true;
}

function mapEvidenceRequestRow(
  row: RawEvidenceRequestRow,
  responderMode: boolean,
): EvidenceRequestRecord {
  const filteredLinks = responderMode
    ? row.evidenceRequestEvidence.filter((link) => isEvidenceVisibleToResponder(link.evidence))
    : row.evidenceRequestEvidence;

  const sortedEvidence = [...filteredLinks]
    .map((link) => ({
      id: link.evidence.id,
      fileName: link.evidence.fileName,
      contentType: link.evidence.contentType,
      size: link.evidence.size,
      sha256: link.evidence.sha256,
      internalOnly: responderMode ? false : link.evidence.internalOnly,
      uploadedBy: {
        id: link.evidence.uploadedBy.id,
        name: link.evidence.uploadedBy.name,
      },
      createdAt: link.evidence.createdAt,
    }))
    .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id));

  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    title: row.title,
    description: row.description,
    controlRefs: row.controlRefs,
    auditItemIds: responderMode ? [] : row.auditItemIds,
    requestedFromUserId: row.requestedFromUserId,
    requestedFromUser: row.requestedFromUser
      ? {
          id: row.requestedFromUser.id,
          name: row.requestedFromUser.name,
          email: row.requestedFromUser.email,
        }
      : null,
    requestedFromName: row.requestedFromName,
    dueDate: row.dueDate,
    status: row.status,
    evidence: sortedEvidence,
    createdAt: row.createdAt,
  };
}

function dedupeControlRefs(refs: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of refs) {
    const clean = raw.trim();
    if (clean.length === 0) {
      throw new RepositoryValidationError('controlRef must not be empty');
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

async function validateVisibleControlRefsInTx(
  tx: DbClientOrTx,
  cleanOrgId: string,
  controlRefs: readonly string[],
): Promise<string[]> {
  const uniqueRefs = dedupeControlRefs(controlRefs);
  if (uniqueRefs.length === 0) {
    return [];
  }

  const fwKeys = new Set<string>();
  for (const ref of uniqueRefs) {
    const slashIdx = ref.indexOf('/');
    if (slashIdx <= 0 || slashIdx === ref.length - 1) {
      throw new RepositoryValidationError(
        `Invalid control reference "${ref}": expected "<frameworkKey>/<controlId>"`,
      );
    }
    fwKeys.add(ref.slice(0, slashIdx));
  }

  const rows = await tx.frameworkControl.findMany({
    where: {
      framework: {
        key: { in: [...fwKeys] },
        OR: [{ orgId: null }, { orgId: cleanOrgId }],
      },
    },
    select: {
      controlId: true,
      framework: {
        select: {
          key: true,
        },
      },
    },
  });

  const visibleSet = new Set(rows.map((r) => `${r.framework.key}/${r.controlId}`));
  for (const ref of uniqueRefs) {
    if (!visibleSet.has(ref)) {
      throw new RepositoryValidationError(`Unknown control reference "${ref}"`);
    }
  }
  return uniqueRefs;
}

async function assertResponderOnAuditInTx(
  tx: DbClientOrTx,
  cleanOrgId: string,
  cleanAuditId: string,
  responderUserId: string,
): Promise<string> {
  const cleanResponderId = requireId(responderUserId, 'responderUserId');
  const responderLink = await tx.auditResponder.findFirst({
    where: {
      auditId: cleanAuditId,
      userId: cleanResponderId,
      audit: {
        orgId: cleanOrgId,
        deletedAt: null,
      },
    },
    select: { userId: true },
  });
  if (!responderLink) {
    throw new NotFoundError('Audit not found');
  }
  return responderLink.userId;
}

async function validateRequestedFromResponderInTx(
  tx: DbClientOrTx,
  cleanOrgId: string,
  cleanAuditId: string,
  requestedFromUserId: string,
): Promise<string> {
  const cleanUserId = requireId(requestedFromUserId, 'requestedFromUserId');
  const responderRow = await tx.auditResponder.findFirst({
    where: {
      auditId: cleanAuditId,
      userId: cleanUserId,
      audit: {
        orgId: cleanOrgId,
        deletedAt: null,
      },
    },
    select: { userId: true },
  });
  if (!responderRow) {
    throw new RepositoryValidationError(
      'requestedFromUserId must reference an active responder invited to this audit',
    );
  }
  return responderRow.userId;
}

export function createEvidenceRequestsRepository(db: PrismaClient) {
  return {
    async listByAudit(
      orgId: string,
      auditId: string,
      options?: EvidenceRequestVisibilityOptions,
    ): Promise<readonly EvidenceRequestRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      const responderMode = options?.responderUserId !== undefined;
      const cleanResponderId =
        options?.responderUserId !== undefined
          ? await assertResponderOnAuditInTx(db, cleanOrgId, audit.id, options.responderUserId)
          : undefined;

      const rows = await db.evidenceRequest.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
          ...(cleanResponderId !== undefined
            ? {
                OR: [{ requestedFromUserId: null }, { requestedFromUserId: cleanResponderId }],
              }
            : {}),
        },
        include: EVIDENCE_REQUEST_INCLUDE,
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });

      return rows.map((row) => mapEvidenceRequestRow(row, responderMode));
    },

    async getById(
      orgId: string,
      evidenceRequestId: string,
      options?: EvidenceRequestVisibilityOptions,
    ): Promise<EvidenceRequestRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanReqId = requireId(evidenceRequestId, 'evidenceRequestId');
      const responderMode = options?.responderUserId !== undefined;

      const row = await db.evidenceRequest.findFirst({
        where: {
          id: cleanReqId,
          orgId: cleanOrgId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: EVIDENCE_REQUEST_INCLUDE,
      });
      if (!row) {
        throw new NotFoundError('Evidence request not found');
      }

      if (options?.responderUserId !== undefined) {
        const cleanResponderId = await assertResponderOnAuditInTx(
          db,
          cleanOrgId,
          row.auditId,
          options.responderUserId,
        );
        if (!isEvidenceRequestAddressedToResponder(row, cleanResponderId)) {
          throw new NotFoundError('Evidence request not found');
        }
      }

      return mapEvidenceRequestRow(row, responderMode);
    },

    async create(
      orgId: string,
      auditId: string,
      input: CreateEvidenceRequestRepoInput,
      options?: { readonly requireEditableAudit?: boolean },
    ): Promise<EvidenceRequestRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const title = input.title.trim();
      if (title.length === 0) {
        throw new RepositoryValidationError('Evidence request title must not be empty');
      }
      const description =
        input.description === undefined || input.description === null
          ? null
          : input.description.trim() || null;
      const requestedFromName =
        input.requestedFromName === undefined || input.requestedFromName === null
          ? null
          : input.requestedFromName.trim() || null;

      return db.$transaction(async (tx) => {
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
            `Cannot create evidence requests while audit is ${lockedAudit.status}`,
          );
        }

        const validControlRefs = await validateVisibleControlRefsInTx(
          tx,
          cleanOrgId,
          input.controlRefs ?? [],
        );
        const validItemIds =
          input.auditItemIds && input.auditItemIds.length > 0
            ? await requireItemsInAudit(tx, cleanOrgId, lockedAudit.id, input.auditItemIds)
            : [];

        let requestedFromUserId: string | null = null;
        if (input.requestedFromUserId !== undefined && input.requestedFromUserId !== null) {
          requestedFromUserId = await validateRequestedFromResponderInTx(
            tx,
            cleanOrgId,
            lockedAudit.id,
            input.requestedFromUserId,
          );
        }

        const created = await tx.evidenceRequest.create({
          data: {
            orgId: cleanOrgId,
            auditId: lockedAudit.id,
            title,
            description,
            controlRefs: [...validControlRefs],
            auditItemIds: [...validItemIds],
            requestedFromUserId,
            requestedFromName,
            dueDate: input.dueDate ?? null,
            status: 'REQUESTED',
          },
          include: EVIDENCE_REQUEST_INCLUDE,
        });

        return mapEvidenceRequestRow(created, false);
      });
    },

    async update(
      orgId: string,
      evidenceRequestId: string,
      input: UpdateEvidenceRequestRepoInput,
      options?: UpdateEvidenceRequestRepoOptions,
    ): Promise<EvidenceRequestRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanReqId = requireId(evidenceRequestId, 'evidenceRequestId');
      const responderMode = options?.responderUserId !== undefined;

      return db.$transaction(async (tx) => {
        const existing = await tx.evidenceRequest.findFirst({
          where: {
            id: cleanReqId,
            orgId: cleanOrgId,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
          include: EVIDENCE_REQUEST_INCLUDE,
        });
        if (!existing) {
          throw new NotFoundError('Evidence request not found');
        }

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
          throw new NotFoundError('Evidence request not found');
        }

        const cleanResponderId =
          options?.responderUserId !== undefined
            ? await assertResponderOnAuditInTx(
                tx,
                cleanOrgId,
                lockedAudit.id,
                options.responderUserId,
              )
            : undefined;

        if (
          cleanResponderId !== undefined &&
          !isEvidenceRequestAddressedToResponder(existing, cleanResponderId)
        ) {
          throw new NotFoundError('Evidence request not found');
        }

        if (options?.requireEditableAudit && !isAuditChecklistEditable(lockedAudit.status)) {
          throw new ConflictError(
            `Cannot update evidence requests while audit is ${lockedAudit.status}`,
          );
        }

        let nextControlRefs: string[] | undefined;
        if (input.controlRefs !== undefined) {
          nextControlRefs = await validateVisibleControlRefsInTx(tx, cleanOrgId, input.controlRefs);
        }

        let nextItemIds: readonly string[] | undefined;
        if (input.auditItemIds !== undefined) {
          nextItemIds =
            input.auditItemIds.length > 0
              ? await requireItemsInAudit(tx, cleanOrgId, lockedAudit.id, input.auditItemIds)
              : [];
        }

        let nextRequestedFromUserId: string | null | undefined;
        if (input.requestedFromUserId !== undefined) {
          nextRequestedFromUserId =
            input.requestedFromUserId === null
              ? null
              : await validateRequestedFromResponderInTx(
                  tx,
                  cleanOrgId,
                  lockedAudit.id,
                  input.requestedFromUserId,
                );
        }

        const existingPublicLinks = existing.evidenceRequestEvidence.filter((link) =>
          isEvidenceVisibleToResponder(link.evidence),
        );
        const existingHiddenLinks = existing.evidenceRequestEvidence.filter(
          (link) => !isEvidenceVisibleToResponder(link.evidence),
        );
        const existingPublicIds = new Set(existingPublicLinks.map((link) => link.evidenceId));

        let nextEvidenceIdsToSync: readonly string[] | undefined;
        let nextPublicEvidenceCount = existingPublicLinks.length;

        if (input.evidenceIds !== undefined) {
          const uniqueIds = dedupeTrimmedIds(input.evidenceIds, 'evidenceId');
          if (uniqueIds.length === 0) {
            nextEvidenceIdsToSync =
              cleanResponderId !== undefined
                ? existingHiddenLinks.map((link) => link.evidenceId)
                : [];
            nextPublicEvidenceCount = 0;
          } else {
            const candidateRows = await tx.evidence.findMany({
              where: {
                id: { in: [...uniqueIds] },
                orgId: cleanOrgId,
                auditId: lockedAudit.id,
              },
              include: {
                finding: {
                  select: {
                    id: true,
                    internalOnly: true,
                  },
                },
              },
            });
            if (candidateRows.length !== uniqueIds.length) {
              throw new NotFoundError('Evidence not found in audit');
            }

            if (cleanResponderId !== undefined) {
              for (const ev of candidateRows) {
                if (ev.internalOnly || ev.finding?.internalOnly) {
                  throw new NotFoundError('Evidence not found in audit');
                }
                if (ev.uploadedById !== cleanResponderId && !existingPublicIds.has(ev.id)) {
                  throw new NotFoundError('Evidence not found in audit');
                }
              }
              nextEvidenceIdsToSync = [
                ...uniqueIds,
                ...existingHiddenLinks.map((link) => link.evidenceId),
              ];
              nextPublicEvidenceCount = uniqueIds.length;
            } else {
              nextEvidenceIdsToSync = uniqueIds;
              nextPublicEvidenceCount = candidateRows.filter(
                (ev) => !ev.internalOnly && !ev.finding?.internalOnly,
              ).length;
            }
          }
        }

        if (options?.validateInTx) {
          options.validateInTx(
            {
              id: existing.id,
              auditId: existing.auditId,
              status: existing.status,
              requestedFromUserId: existing.requestedFromUserId,
              publicEvidenceCount: existingPublicLinks.length,
            },
            nextPublicEvidenceCount,
          );
        }

        const nextTitle = input.title !== undefined ? input.title.trim() : undefined;
        if (nextTitle !== undefined && nextTitle.length === 0) {
          throw new RepositoryValidationError('Evidence request title must not be empty');
        }
        const nextDescription =
          input.description !== undefined
            ? input.description === null
              ? null
              : input.description.trim() || null
            : undefined;
        const nextRequestedFromName =
          input.requestedFromName !== undefined
            ? input.requestedFromName === null
              ? null
              : input.requestedFromName.trim() || null
            : undefined;

        if (nextEvidenceIdsToSync !== undefined) {
          await tx.evidenceRequestEvidence.deleteMany({
            where: {
              evidenceRequestId: existing.id,
            },
          });
          if (nextEvidenceIdsToSync.length > 0) {
            await tx.evidenceRequestEvidence.createMany({
              data: nextEvidenceIdsToSync.map((evidenceId) => ({
                evidenceRequestId: existing.id,
                evidenceId,
              })),
            });
          }
        }

        const updated = await tx.evidenceRequest.update({
          where: { id: existing.id },
          data: {
            ...(nextTitle !== undefined ? { title: nextTitle } : {}),
            ...(nextDescription !== undefined ? { description: nextDescription } : {}),
            ...(nextControlRefs !== undefined ? { controlRefs: nextControlRefs } : {}),
            ...(nextItemIds !== undefined ? { auditItemIds: [...nextItemIds] } : {}),
            ...(nextRequestedFromUserId !== undefined
              ? { requestedFromUserId: nextRequestedFromUserId }
              : {}),
            ...(nextRequestedFromName !== undefined
              ? { requestedFromName: nextRequestedFromName }
              : {}),
            ...(input.dueDate !== undefined ? { dueDate: input.dueDate } : {}),
            ...(input.status !== undefined ? { status: input.status } : {}),
          },
          include: EVIDENCE_REQUEST_INCLUDE,
        });

        return mapEvidenceRequestRow(updated, responderMode);
      });
    },
  };
}

export type EvidenceRequestsRepository = ReturnType<typeof createEvidenceRequestsRepository>;
