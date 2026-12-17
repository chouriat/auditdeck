import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  doesProfileIncludeTimeline,
  isAuditChecklistEditable,
  resolveProfile,
  type CreateTimelineEntryInput,
  type PermissionContext,
  type Role,
  type UpdateTimelineEntryInput,
} from '@auditdeck/core';
import {
  getAuditProfiles,
  getRepositories,
  NotFoundError,
  type TimelineEntryRecord,
} from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';

export interface TimelineEntryEvidenceDto {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly: boolean;
  readonly createdAt: string;
}

export interface TimelineEntryDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly at: string;
  readonly description: string;
  readonly source: string | null;
  readonly evidenceIds: readonly string[];
  readonly evidence: readonly TimelineEntryEvidenceDto[];
}

function toTimelineEntryDto(row: TimelineEntryRecord): TimelineEntryDto {
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    at: row.at.toISOString(),
    description: row.description,
    source: row.source,
    evidenceIds: [...row.evidenceIds],
    evidence: row.evidence.map((ev) => ({
      id: ev.id,
      fileName: ev.fileName,
      contentType: ev.contentType,
      size: ev.size,
      sha256: ev.sha256,
      internalOnly: ev.internalOnly,
      createdAt: ev.createdAt.toISOString(),
    })),
  };
}

function assertTimelineModuleEnabled(
  party: Parameters<typeof resolveProfile>[1],
  objectives: Parameters<typeof resolveProfile>[2],
): void {
  const profile = resolveProfile(getAuditProfiles(), party, objectives);
  if (!doesProfileIncludeTimeline(profile)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Timeline module is not enabled for this audit profile.',
    });
  }
}

function assertEditableAuditStatus(status: Parameters<typeof isAuditChecklistEditable>[0]): void {
  if (!isAuditChecklistEditable(status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot modify timeline entries while audit is ${status}`,
    });
  }
}

export async function resolveAuditTimelinePermissionContextForOrg(options: {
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
    return {
      isResponderOnAudit: true,
      auditStatus: auditRow.status,
    };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return {
    isAssignedToAudit,
    auditStatus: auditRow.status,
    isSharedWithViewer: auditRow.sharedWithViewerIds.includes(options.actorUserId),
  };
}

export async function resolveTimelineEntryPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly timelineId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  // Org-scoped load first so cross-tenant timeline IDs always return 404 NOT_FOUND (NFR-2)
  const entryRow = await repos.timeline.getById(options.orgId, options.timelineId);
  return resolveAuditTimelinePermissionContextForOrg({
    orgId: options.orgId,
    auditId: entryRow.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
}

export async function listAuditTimelineForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{
  readonly auditId: string;
  readonly entries: readonly TimelineEntryDto[];
}> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const permCtx = await resolveAuditTimelinePermissionContextForOrg(options);
  if (!can(options.actorRole, 'audit.view', permCtx)) {
    throw new ForbiddenError();
  }

  assertTimelineModuleEnabled(auditRow.party, auditRow.objectives);
  const rows = await repos.timeline.listByAudit(options.orgId, auditRow.id);

  return {
    auditId: auditRow.id,
    entries: rows.map(toTimelineEntryDto),
  };
}

export async function createAuditTimelineEntryForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateTimelineEntryInput;
}): Promise<{
  readonly entry: TimelineEntryDto;
  readonly entries: readonly TimelineEntryDto[];
}> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const permCtx = await resolveAuditTimelinePermissionContextForOrg(options);
  if (!can(options.actorRole, 'timeline.manage', permCtx)) {
    throw new ForbiddenError();
  }

  assertTimelineModuleEnabled(auditRow.party, auditRow.objectives);
  assertEditableAuditStatus(auditRow.status);

  const created = await repos.timeline.create(options.orgId, auditRow.id, {
    at: options.input.at,
    description: options.input.description,
    ...(options.input.source !== undefined ? { source: options.input.source } : {}),
    evidenceIds: options.input.evidenceIds,
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.TIMELINE_ENTRY_CREATED,
    entityType: ActivityEntityType.TIMELINE_ENTRY,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: created.auditId,
      at: created.at.toISOString(),
      ...(created.source !== null ? { source: created.source } : {}),
      evidenceCount: created.evidenceIds.length,
    },
  });

  const allRows = await repos.timeline.listByAudit(options.orgId, auditRow.id);
  return {
    entry: toTimelineEntryDto(created),
    entries: allRows.map(toTimelineEntryDto),
  };
}

export async function updateTimelineEntryForOrg(options: {
  readonly orgId: string;
  readonly timelineId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateTimelineEntryInput;
}): Promise<{
  readonly entry: TimelineEntryDto;
  readonly entries: readonly TimelineEntryDto[];
}> {
  const repos = getRepositories();
  const existing = await repos.timeline.getById(options.orgId, options.timelineId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);
  const permCtx = await resolveAuditTimelinePermissionContextForOrg({
    orgId: options.orgId,
    auditId: auditRow.id,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
  if (!can(options.actorRole, 'timeline.manage', permCtx)) {
    throw new ForbiddenError();
  }

  assertTimelineModuleEnabled(auditRow.party, auditRow.objectives);
  assertEditableAuditStatus(auditRow.status);

  const updated = await repos.timeline.update(options.orgId, existing.id, {
    ...(options.input.at !== undefined ? { at: options.input.at } : {}),
    ...(options.input.description !== undefined ? { description: options.input.description } : {}),
    ...(options.input.source !== undefined ? { source: options.input.source } : {}),
    ...(options.input.evidenceIds !== undefined ? { evidenceIds: options.input.evidenceIds } : {}),
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.TIMELINE_ENTRY_UPDATED,
    entityType: ActivityEntityType.TIMELINE_ENTRY,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.auditId,
      at: updated.at.toISOString(),
      ...(updated.source !== null ? { source: updated.source } : {}),
      evidenceCount: updated.evidenceIds.length,
    },
  });

  const allRows = await repos.timeline.listByAudit(options.orgId, auditRow.id);
  return {
    entry: toTimelineEntryDto(updated),
    entries: allRows.map(toTimelineEntryDto),
  };
}

export async function deleteTimelineEntryForOrg(options: {
  readonly orgId: string;
  readonly timelineId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<{
  readonly deleted: true;
  readonly entries: readonly TimelineEntryDto[];
}> {
  const repos = getRepositories();
  const existing = await repos.timeline.getById(options.orgId, options.timelineId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);
  const permCtx = await resolveAuditTimelinePermissionContextForOrg({
    orgId: options.orgId,
    auditId: auditRow.id,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
  if (!can(options.actorRole, 'timeline.manage', permCtx)) {
    throw new ForbiddenError();
  }

  assertTimelineModuleEnabled(auditRow.party, auditRow.objectives);
  assertEditableAuditStatus(auditRow.status);

  const removed = await repos.timeline.delete(options.orgId, existing.id);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.TIMELINE_ENTRY_DELETED,
    entityType: ActivityEntityType.TIMELINE_ENTRY,
    entityId: removed.id,
    clientIp: options.clientIp,
    meta: {
      auditId: removed.auditId,
    },
  });

  const allRows = await repos.timeline.listByAudit(options.orgId, auditRow.id);
  return {
    deleted: true,
    entries: allRows.map(toTimelineEntryDto),
  };
}
