import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  defaultActionDueDate,
  isActionVisibleToExternalViewer,
  OrgMemberRoleValues,
  OrgSettingsSchema,
  toExternalViewerActions,
  type ActionStatus,
  type CreateActionInput,
  type ExternalOwner,
  type FindingStatus,
  type OrgSettings,
  type PermissionContext,
  type RiskLevel,
  type Role,
  type UpdateActionInput,
} from '@auditdeck/core';
import { getRepositories, NotFoundError } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';

export interface AuditActionLinkedFindingDto {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
  readonly riskScore: number;
  readonly status: FindingStatus;
}

export interface AuditActionDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly title: string;
  readonly description: string | null;
  readonly ownerUserId: string | null;
  readonly ownerUser: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly ownerExternal: ExternalOwner | null;
  readonly ownerName: string | null;
  readonly dueDate: string;
  readonly resources: string | null;
  readonly status: ActionStatus;
  readonly linkedFindingIds?: readonly string[];
  readonly linkedFindingCodes: readonly string[];
  readonly linkedFindings: readonly AuditActionLinkedFindingDto[];
  readonly createdAt: string;
}

export interface GenerateAuditActionsDto {
  readonly created: readonly AuditActionDto[];
  readonly actions: readonly AuditActionDto[];
  readonly createdCount: number;
  readonly skippedCoveredFindingCount: number;
}

export interface ActionOwnerMemberDto {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
  readonly role: Role;
}

const ALLOWED_ACTION_OWNER_ROLES: ReadonlySet<string> = new Set(OrgMemberRoleValues);

function parseOrgSettingsOrDefault(raw: unknown): OrgSettings {
  const parsed = OrgSettingsSchema.safeParse(raw);
  return parsed.success ? parsed.data : OrgSettingsSchema.parse({});
}

type ActionRepoRow = Awaited<ReturnType<ReturnType<typeof getRepositories>['actions']['getById']>>;

function toActionCandidate(row: ActionRepoRow) {
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    title: row.title,
    description: row.description,
    ownerUserId: row.ownerUserId,
    ownerUser: row.ownerUser
      ? {
          id: row.ownerUser.id,
          name: row.ownerUser.name,
        }
      : null,
    ownerExternal: row.ownerExternal
      ? {
          name: row.ownerExternal.name,
          ...(row.ownerExternal.email ? { email: row.ownerExternal.email } : {}),
        }
      : null,
    ownerName: row.ownerName,
    dueDate: row.dueDate.toISOString(),
    resources: row.resources,
    status: row.status,
    linkedFindingIds: [...row.linkedFindingIds],
    linkedFindingCodes: [...row.linkedFindingCodes],
    linkedFindings: row.linkedFindings.map((finding) => ({
      id: finding.id,
      code: finding.code,
      title: finding.title,
      riskLevel: finding.riskLevel,
      riskScore: finding.riskScore,
      status: finding.status,
      internalOnly: finding.internalOnly,
    })),
    createdAt: row.createdAt.toISOString(),
  };
}

export function toAuditActionDto(row: ActionRepoRow): AuditActionDto {
  const candidate = toActionCandidate(row);
  return {
    ...candidate,
    linkedFindings: candidate.linkedFindings.map(
      ({ internalOnly: _internalOnly, ...publicFields }) => {
        void _internalOnly;
        return publicFields;
      },
    ),
  };
}

async function assertValidMemberActionOwner(orgId: string, ownerUserId: string): Promise<void> {
  const members = await getRepositories().members.list(orgId);
  const match = members.find((member) => member.user.id === ownerUserId);
  if (!match) {
    throw new NotFoundError('Member not found for ownerUserId');
  }
  if (!ALLOWED_ACTION_OWNER_ROLES.has(match.role)) {
    const message =
      'Audit-scoped responder accounts cannot be assigned as internal member owners; use ownerExternal instead';
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message,
      fields: {
        ownerUserId: message,
      },
    });
  }
}

export async function listActionOwnerMembersForOrg(
  orgId: string,
): Promise<readonly ActionOwnerMemberDto[]> {
  const rows = await getRepositories().members.list(orgId);
  return rows
    .filter((member) => ALLOWED_ACTION_OWNER_ROLES.has(member.role))
    .map((member) => ({
      userId: member.user.id,
      name: member.user.name,
      email: member.user.email,
      role: member.role,
    }));
}

export async function resolveAuditActionsPermissionContextForOrg(options: {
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

export async function resolveActionPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly actionId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  // Org-scoped load first so cross-tenant action IDs always return 404 NOT_FOUND across all roles (NFR-2)
  const actionRow = await repos.actions.getById(options.orgId, options.actionId);
  const auditRow = await repos.audits.getById(options.orgId, actionRow.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Action not found');
    }
    return {
      isResponderOnAudit: true,
      auditStatus: auditRow.status,
    };
  }

  const isPublished = auditRow.status === 'PUBLISHED' || auditRow.status === 'CLOSED';
  const isSharedWithViewer = auditRow.sharedWithViewerIds.includes(options.actorUserId);
  if (
    options.actorRole === 'VIEWER' &&
    isPublished &&
    isSharedWithViewer &&
    !isActionVisibleToExternalViewer(actionRow)
  ) {
    throw new NotFoundError('Action not found');
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return {
    isAssignedToAudit,
    isAssignedToAction: actionRow.ownerUserId === options.actorUserId,
    auditStatus: auditRow.status,
    isSharedWithViewer,
  };
}

export async function listAuditActionsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{ readonly actions: readonly AuditActionDto[] }> {
  const permCtx = await resolveAuditActionsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'action.view', permCtx)) {
    throw new ForbiddenError();
  }

  const rows = await getRepositories().actions.listByAudit(options.orgId, options.auditId);
  if (options.actorRole === 'VIEWER') {
    return {
      actions: toExternalViewerActions(rows.map(toActionCandidate)),
    };
  }

  return {
    actions: rows.map(toAuditActionDto),
  };
}

export async function createAuditActionForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateActionInput;
}): Promise<{ readonly action: AuditActionDto }> {
  const permCtx = await resolveAuditActionsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'action.manage', permCtx)) {
    throw new ForbiddenError();
  }

  if (options.input.ownerUserId !== undefined) {
    await assertValidMemberActionOwner(options.orgId, options.input.ownerUserId);
  }

  const repos = getRepositories();
  let resolvedDueDate: Date | string;
  if (options.input.dueDate !== undefined) {
    resolvedDueDate = options.input.dueDate;
  } else {
    const [orgRow, auditFindings] = await Promise.all([
      repos.members.getOrg(options.orgId),
      repos.findings.listByAudit(options.orgId, options.auditId),
    ]);
    const findingsById = new Map(auditFindings.map((f) => [f.id, f] as const));
    const uniqueLinkedIds = [...new Set(options.input.linkedFindingIds.map((id) => id.trim()))];
    const matchedFindings = uniqueLinkedIds.map((findingId) => {
      const match = findingsById.get(findingId);
      if (!match) {
        throw new NotFoundError('Finding not found in audit');
      }
      return match;
    });
    const orgSettings = parseOrgSettingsOrDefault(orgRow.settings);
    resolvedDueDate = defaultActionDueDate(matchedFindings, orgSettings, new Date());
  }

  const created = await repos.actions.create(
    options.orgId,
    options.auditId,
    {
      title: options.input.title,
      ...(options.input.description !== undefined
        ? { description: options.input.description }
        : {}),
      linkedFindingIds: options.input.linkedFindingIds,
      ...(options.input.ownerUserId !== undefined
        ? { ownerUserId: options.input.ownerUserId }
        : {}),
      ...(options.input.ownerExternal !== undefined
        ? { ownerExternal: options.input.ownerExternal }
        : {}),
      dueDate: resolvedDueDate,
      ...(options.input.resources !== undefined ? { resources: options.input.resources } : {}),
    },
    { disallowClosedOrArchived: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ACTION_CREATED,
    entityType: ActivityEntityType.ACTION,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: created.auditId,
      title: created.title,
      linkedFindingCodes: created.linkedFindingCodes,
    },
  });

  return {
    action: toAuditActionDto(created),
  };
}

export async function generateAuditActionsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<GenerateAuditActionsDto> {
  const permCtx = await resolveAuditActionsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'action.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  const orgRow = await repos.members.getOrg(options.orgId);
  const orgSettings = parseOrgSettingsOrDefault(orgRow.settings);

  const generated = await repos.actions.generateForAudit(
    options.orgId,
    options.auditId,
    orgSettings,
    new Date(),
    { disallowClosedOrArchived: true },
  );

  if (generated.created.length > 0) {
    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actorUserId,
      action: ActivityAction.ACTION_GENERATED,
      entityType: ActivityEntityType.AUDIT,
      entityId: options.auditId,
      clientIp: options.clientIp,
      meta: {
        auditId: options.auditId,
        createdCount: generated.created.length,
      },
    });
  }

  return {
    created: generated.created.map(toAuditActionDto),
    actions: generated.actions.map(toAuditActionDto),
    createdCount: generated.created.length,
    skippedCoveredFindingCount: generated.skippedCoveredFindingCount,
  };
}

export async function updateActionForOrg(options: {
  readonly orgId: string;
  readonly actionId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateActionInput;
}): Promise<{ readonly action: AuditActionDto }> {
  const permCtx = await resolveActionPermissionContextForOrg(options);

  const hasManagementField =
    options.input.title !== undefined ||
    options.input.description !== undefined ||
    options.input.linkedFindingIds !== undefined ||
    options.input.ownerUserId !== undefined ||
    options.input.ownerExternal !== undefined ||
    options.input.dueDate !== undefined ||
    options.input.resources !== undefined;

  const isStatusOnly = !hasManagementField && options.input.status !== undefined;
  const requiredPermission = isStatusOnly ? 'action.updateStatus' : 'action.manage';

  if (!can(options.actorRole, requiredPermission, permCtx)) {
    throw new ForbiddenError(
      (options.actorRole === 'AUDITOR' || options.actorRole === 'VIEWER') && hasManagementField
        ? 'Only an Owner or Lead Auditor may modify action details; assigned Auditors and Viewers may only update action status'
        : undefined,
    );
  }

  if (options.input.ownerUserId !== undefined && options.input.ownerUserId !== null) {
    await assertValidMemberActionOwner(options.orgId, options.input.ownerUserId);
  }

  const updated = await getRepositories().actions.update(
    options.orgId,
    options.actionId,
    {
      ...(options.input.title !== undefined ? { title: options.input.title } : {}),
      ...(options.input.description !== undefined
        ? { description: options.input.description }
        : {}),
      ...(options.input.linkedFindingIds !== undefined
        ? { linkedFindingIds: options.input.linkedFindingIds }
        : {}),
      ...(options.input.ownerUserId !== undefined
        ? { ownerUserId: options.input.ownerUserId }
        : {}),
      ...(options.input.ownerExternal !== undefined
        ? { ownerExternal: options.input.ownerExternal }
        : {}),
      ...(options.input.dueDate !== undefined ? { dueDate: options.input.dueDate } : {}),
      ...(options.input.resources !== undefined ? { resources: options.input.resources } : {}),
      ...(options.input.status !== undefined ? { status: options.input.status } : {}),
    },
    { statusOnly: isStatusOnly },
  );

  const updatedFields = Object.keys(options.input).filter(
    (key) => options.input[key as keyof UpdateActionInput] !== undefined,
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ACTION_UPDATED,
    entityType: ActivityEntityType.ACTION,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.auditId,
      title: updated.title,
      status: updated.status,
      updatedFields,
    },
  });

  if (options.actorRole === 'VIEWER') {
    const [externalAction] = toExternalViewerActions([toActionCandidate(updated)]);
    if (!externalAction) {
      throw new NotFoundError('Action not found');
    }
    return {
      action: externalAction,
    };
  }

  return {
    action: toAuditActionDto(updated),
  };
}

export async function deleteActionForOrg(options: {
  readonly orgId: string;
  readonly actionId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<{ readonly deleted: true }> {
  const permCtx = await resolveActionPermissionContextForOrg(options);
  if (!can(options.actorRole, 'action.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const deleted = await getRepositories().actions.delete(options.orgId, options.actionId, {
    disallowClosedOrArchived: true,
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ACTION_DELETED,
    entityType: ActivityEntityType.ACTION,
    entityId: deleted.id,
    clientIp: options.clientIp,
    meta: {
      auditId: deleted.auditId,
      title: deleted.title,
    },
  });

  return {
    deleted: true,
  };
}
