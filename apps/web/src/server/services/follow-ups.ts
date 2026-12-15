import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  buildFollowUpWizardPrefill,
  can,
  type AuditObjective,
  type AuditParty,
  type AuditStatus,
  type FollowUpListQuery,
  type FollowUpWizardPrefill,
  type PermissionContext,
  type Role,
  type ScheduledAuditKind,
  type TargetType,
  type UpdateFollowUpInput,
} from '@auditdeck/core';
import {
  getRepositories,
  NotFoundError,
  type ScheduledAuditPrefillRecord,
  type ScheduledAuditSummaryRecord,
} from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';

export interface ScheduledAuditDto {
  readonly id: string;
  readonly orgId: string;
  readonly kind: ScheduledAuditKind;
  readonly dueDate: string;
  readonly targetId: string;
  readonly target: {
    readonly id: string;
    readonly auditeeId: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  };
  readonly targets: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  }>;
  readonly sourceAuditId: string | null;
  readonly sourceAudit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
    readonly party: AuditParty;
    readonly objectives: readonly AuditObjective[];
    readonly auditeeId: string;
  } | null;
  readonly createdAuditId: string | null;
  readonly createdAudit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
  } | null;
  readonly createdAt: string;
}

export interface FollowUpDetailDto {
  readonly followUp: ScheduledAuditDto;
  readonly prefill: FollowUpWizardPrefill;
}

export function toScheduledAuditDto(
  row: ScheduledAuditSummaryRecord | ScheduledAuditPrefillRecord,
): ScheduledAuditDto {
  const activeSource =
    row.sourceAudit !== null && row.sourceAudit.deletedAt === null ? row.sourceAudit : null;
  const activeCreated =
    row.createdAudit !== null && row.createdAudit.deletedAt === null ? row.createdAudit : null;

  const targetMap = new Map<
    string,
    {
      readonly id: string;
      readonly name: string;
      readonly type: TargetType;
      readonly environment: string;
    }
  >();
  targetMap.set(row.target.id, {
    id: row.target.id,
    name: row.target.name,
    type: row.target.type,
    environment: row.target.environment,
  });
  if (activeSource) {
    for (const entry of activeSource.targets) {
      if (!targetMap.has(entry.target.id)) {
        targetMap.set(entry.target.id, {
          id: entry.target.id,
          name: entry.target.name,
          type: entry.target.type,
          environment: entry.target.environment,
        });
      }
    }
  }

  return {
    id: row.id,
    orgId: row.orgId,
    kind: row.kind,
    dueDate: row.dueDate.toISOString(),
    targetId: row.targetId,
    target: {
      id: row.target.id,
      auditeeId: row.target.auditeeId,
      name: row.target.name,
      type: row.target.type,
      environment: row.target.environment,
    },
    targets: [...targetMap.values()],
    sourceAuditId: activeSource ? activeSource.id : null,
    sourceAudit: activeSource
      ? {
          id: activeSource.id,
          title: activeSource.title,
          status: activeSource.status,
          party: activeSource.party,
          objectives: [...activeSource.objectives],
          auditeeId: activeSource.auditeeId,
        }
      : null,
    createdAuditId: activeCreated ? activeCreated.id : null,
    createdAudit: activeCreated
      ? {
          id: activeCreated.id,
          title: activeCreated.title,
          status: activeCreated.status,
        }
      : null,
    createdAt: row.createdAt.toISOString(),
  };
}

export async function resolveAuditFollowUpsPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant audit IDs always return 404 NOT_FOUND across all roles (NFR-2)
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

export async function resolveFollowUpViewPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly followUpId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant follow-up IDs always return 404 NOT_FOUND across all roles (NFR-2)
  const row = await getRepositories().reports.getScheduledAuditById(
    options.orgId,
    options.followUpId,
  );

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    throw new NotFoundError('Scheduled follow-up audit not found');
  }

  const isAssignedToAudit =
    row.sourceAudit !== null && row.sourceAudit.deletedAt === null
      ? row.sourceAudit.assignees.some((entry) => entry.userId === options.actorUserId)
      : false;

  return {
    isAssignedToAudit,
  };
}

export async function resolveFollowUpManagePermissionContextForOrg(options: {
  readonly orgId: string;
  readonly followUpId: string;
  readonly actorRole: Role;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant follow-up IDs always return 404 NOT_FOUND across all roles (NFR-2)
  await getRepositories().reports.getScheduledAuditById(options.orgId, options.followUpId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    throw new NotFoundError('Scheduled follow-up audit not found');
  }

  return {};
}

export async function listAuditFollowUpsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{ readonly followUps: readonly ScheduledAuditDto[] }> {
  const ctx = await resolveAuditFollowUpsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'action.view', ctx)) {
    throw new ForbiddenError();
  }

  const rows = await getRepositories().reports.listScheduledAudits(options.orgId, {
    sourceAuditId: options.auditId,
  });
  return {
    followUps: rows.map(toScheduledAuditDto),
  };
}

export async function listFollowUpsForOrg(options: {
  readonly orgId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly query?: FollowUpListQuery;
}): Promise<{ readonly followUps: readonly ScheduledAuditDto[] }> {
  if (!can(options.actorRole, 'dashboard.view')) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  if (options.query?.sourceAuditId !== undefined) {
    const sourceAudit = await repos.audits.getById(options.orgId, options.query.sourceAuditId);
    if (
      options.actorRole === 'AUDITOR' &&
      !sourceAudit.assignees.some((entry) => entry.user.id === options.actorUserId)
    ) {
      throw new ForbiddenError();
    }
  }

  const rows = await repos.reports.listScheduledAudits(options.orgId, {
    ...(options.query?.sourceAuditId !== undefined
      ? { sourceAuditId: options.query.sourceAuditId }
      : {}),
    ...(options.query?.pendingOnly !== undefined ? { pendingOnly: options.query.pendingOnly } : {}),
    ...(options.actorRole === 'AUDITOR' ? { assigneeUserId: options.actorUserId } : {}),
  });

  return {
    followUps: rows.map(toScheduledAuditDto),
  };
}

export async function getFollowUpDetailForOrg(options: {
  readonly orgId: string;
  readonly followUpId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<FollowUpDetailDto> {
  const row = await getRepositories().reports.getScheduledAuditForPrefill(
    options.orgId,
    options.followUpId,
  );

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    throw new NotFoundError('Scheduled follow-up audit not found');
  }

  const activeSource =
    row.sourceAudit !== null && row.sourceAudit.deletedAt === null ? row.sourceAudit : null;
  const isAssignedToAudit = activeSource
    ? activeSource.assignees.some((entry) => entry.userId === options.actorUserId)
    : false;

  if (!can(options.actorRole, 'audit.view', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  const prefill = buildFollowUpWizardPrefill({
    followUpId: row.id,
    kind: row.kind,
    dueDate: row.dueDate,
    scheduledTarget: {
      id: row.target.id,
      auditeeId: row.target.auditeeId,
      auditeeIsSelf: row.target.auditee.isSelf,
    },
    sourceAudit: activeSource
      ? {
          id: activeSource.id,
          title: activeSource.title,
          auditeeId: activeSource.auditeeId,
          party: activeSource.party,
          objectives: activeSource.objectives,
          targetIds: activeSource.targets.map((entry) => entry.target.id),
          templateVersionIds: activeSource.templates.map((entry) => entry.templateVersion.id),
          templateKeys: activeSource.templates.map((entry) => entry.templateVersion.template.key),
          partyDetails: activeSource.partyDetails,
          objectiveDetails: activeSource.objectiveDetails,
          scope: activeSource.scope,
          authorization: activeSource.authorization,
          items: activeSource.items,
        }
      : null,
  });

  return {
    followUp: toScheduledAuditDto(row),
    prefill,
  };
}

export async function getFollowUpDetailOrNullForOrg(options: {
  readonly orgId: string;
  readonly followUpId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<FollowUpDetailDto | null> {
  try {
    return await getFollowUpDetailForOrg(options);
  } catch (err) {
    if (err instanceof NotFoundError || err instanceof ForbiddenError) {
      return null;
    }
    throw err;
  }
}

export async function updateFollowUpDueDateForOrg(options: {
  readonly orgId: string;
  readonly followUpId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateFollowUpInput;
}): Promise<{ readonly followUp: ScheduledAuditDto }> {
  // Org-scoped load first so cross-tenant IDs always return 404 across all roles (NFR-2)
  await resolveFollowUpManagePermissionContextForOrg({
    orgId: options.orgId,
    followUpId: options.followUpId,
    actorRole: options.actorRole,
  });

  if (!can(options.actorRole, 'followUp.manage')) {
    throw new ForbiddenError('Only an Owner or Lead Auditor may edit follow-up schedule dates');
  }

  const parsedDueDate = new Date(options.input.dueDate);
  if (Number.isNaN(parsedDueDate.getTime())) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Invalid dueDate',
      fields: {
        dueDate: 'Invalid dueDate',
      },
    });
  }

  const { updated, previousDueDate } = await getRepositories().reports.updateScheduledAuditDueDate(
    options.orgId,
    options.followUpId,
    parsedDueDate,
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.FOLLOW_UP_UPDATED,
    entityType: ActivityEntityType.SCHEDULED_AUDIT,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      ...(updated.sourceAuditId ? { auditId: updated.sourceAuditId } : {}),
      followUpId: updated.id,
      kind: updated.kind,
      previousDueDate: previousDueDate.toISOString(),
      dueDate: updated.dueDate.toISOString(),
    },
  });

  return {
    followUp: toScheduledAuditDto(updated),
  };
}
