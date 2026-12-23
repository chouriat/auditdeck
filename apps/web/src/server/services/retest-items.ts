import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  type Cvss4Severity,
  type PermissionContext,
  type RetestOutcome,
  type RetestSourceSnapshot,
  type Role,
  type UpdateRetestItemInput,
} from '@auditdeck/core';
import { getRepositories, NotFoundError, type RetestItemRecord } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ForbiddenError } from '../errors';
import { deriveFindingCvssSeverity } from './findings';

export interface RetestItemLinkedEvidenceDto {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface RetestSourceSnapshotDto extends RetestSourceSnapshot {
  readonly cvssSeverity: Cvss4Severity | null;
}

export interface RetestItemDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly sourceFindingId: string | null;
  readonly sourceSnapshot: RetestSourceSnapshotDto;
  readonly outcome: RetestOutcome;
  readonly notes: string | null;
  readonly evidenceIds: readonly string[];
  readonly evidence: readonly RetestItemLinkedEvidenceDto[];
  readonly testedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly testedAt: string | null;
  readonly appliedAt: string | null;
  readonly createdAt: string;
}

export interface AuditRetestItemsListDto {
  readonly auditId: string;
  readonly items: readonly RetestItemDto[];
}

export interface RetestItemMutationDto {
  readonly item: RetestItemDto;
}

function toRetestItemDto(row: RetestItemRecord): RetestItemDto {
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    sourceFindingId: row.sourceFindingId,
    sourceSnapshot: {
      ...row.sourceSnapshot,
      cvssSeverity: deriveFindingCvssSeverity({
        cvssScore: row.sourceSnapshot.cvssScore,
        cvssVector: row.sourceSnapshot.cvssVector,
      }),
    },
    outcome: row.outcome,
    notes: row.notes,
    evidenceIds: [...row.evidenceIds],
    evidence: row.evidence.map((ev) => ({
      id: ev.id,
      fileName: ev.fileName,
      contentType: ev.contentType,
      size: ev.size,
      internalOnly: ev.internalOnly,
    })),
    testedBy: row.testedBy
      ? {
          id: row.testedBy.id,
          name: row.testedBy.name,
        }
      : null,
    testedAt: row.testedAt ? row.testedAt.toISOString() : null,
    appliedAt: row.appliedAt ? row.appliedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
  };
}

export async function resolveAuditRetestItemsPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant audit IDs always return 404 NOT_FOUND (NFR-2)
  const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    return { isResponderOnAudit: true };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function resolveRetestItemPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly retestItemId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  // Org-scoped load first so cross-tenant retestItem IDs always return 404 NOT_FOUND (NFR-2)
  const itemRow = await repos.retestItems.getById(options.orgId, options.retestItemId);
  const auditRow = await repos.audits.getById(options.orgId, itemRow.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Re-test item not found');
    }
    return { isResponderOnAudit: true };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function listAuditRetestItemsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditRetestItemsListDto> {
  const permCtx = await resolveAuditRetestItemsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'retest.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const rows = await getRepositories().retestItems.listByAudit(options.orgId, options.auditId);
  return {
    auditId: options.auditId,
    items: rows.map(toRetestItemDto),
  };
}

export async function updateRetestItemForOrg(options: {
  readonly orgId: string;
  readonly retestItemId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateRetestItemInput;
}): Promise<RetestItemMutationDto> {
  const permCtx = await resolveRetestItemPermissionContextForOrg(options);
  if (!can(options.actorRole, 'retest.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const updated = await getRepositories().retestItems.update(
    options.orgId,
    options.retestItemId,
    {
      ...(options.input.outcome !== undefined ? { outcome: options.input.outcome } : {}),
      ...(options.input.notes !== undefined ? { notes: options.input.notes } : {}),
      ...(options.input.evidenceIds !== undefined
        ? { evidenceIds: options.input.evidenceIds }
        : {}),
    },
    {
      actorUserId: options.actorUserId,
    },
  );

  const updatedFields: string[] = [];
  if (options.input.outcome !== undefined) {
    updatedFields.push('outcome');
  }
  if (options.input.notes !== undefined) {
    updatedFields.push('notes');
  }
  if (options.input.evidenceIds !== undefined) {
    updatedFields.push('evidenceIds');
  }

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.RETEST_ITEM_UPDATED,
    entityType: ActivityEntityType.RETEST_ITEM,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.auditId,
      code: updated.sourceSnapshot.code,
      outcome: updated.outcome,
      updatedFields,
    },
  });

  return {
    item: toRetestItemDto(updated),
  };
}
