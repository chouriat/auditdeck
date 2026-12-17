import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  doesProfileIncludeAttackNarrative,
  isAuditChecklistEditable,
  resolveProfile,
  type CreateAttackStepInput,
  type PermissionContext,
  type RiskLevel,
  type Role,
  type UpdateAttackStepInput,
} from '@auditdeck/core';
import {
  getAuditProfiles,
  getRepositories,
  NotFoundError,
  type AttackStepRecord,
} from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { ensureSystemCatalogSeeded } from './templates';

export interface AttackStepLinkedFindingDto {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
}

export interface AttackStepLinkedEvidenceDto {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface AttackStepDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly order: number;
  readonly at: string | null;
  readonly description: string;
  readonly findingIds: readonly string[];
  readonly evidenceIds: readonly string[];
  readonly findings: readonly AttackStepLinkedFindingDto[];
  readonly evidence: readonly AttackStepLinkedEvidenceDto[];
}

export interface AuditAttackStepsListDto {
  readonly auditId: string;
  readonly steps: readonly AttackStepDto[];
}

export interface AttackStepMutationDto {
  readonly step: AttackStepDto;
  readonly steps: readonly AttackStepDto[];
}

export interface DeleteAttackStepDto {
  readonly deleted: true;
  readonly steps: readonly AttackStepDto[];
}

function toAttackStepDto(row: AttackStepRecord): AttackStepDto {
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    order: row.order,
    at: row.at ? row.at.toISOString() : null,
    description: row.description,
    findingIds: [...row.findingIds],
    evidenceIds: [...row.evidenceIds],
    findings: row.findings.map((finding) => ({
      id: finding.id,
      code: finding.code,
      title: finding.title,
      riskLevel: finding.riskLevel,
    })),
    evidence: row.evidence.map((ev) => ({
      id: ev.id,
      fileName: ev.fileName,
      contentType: ev.contentType,
      size: ev.size,
      internalOnly: ev.internalOnly,
    })),
  };
}

function parseOptionalDate(raw: string | null | undefined): Date | null | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (raw === null) {
    return null;
  }
  return new Date(raw);
}

async function assertAttackNarrativeSupportedForAudit(
  auditRow: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>,
): Promise<void> {
  await ensureSystemCatalogSeeded();
  const baseProfile = resolveProfile(getAuditProfiles(), auditRow.party, auditRow.objectives);
  if (!doesProfileIncludeAttackNarrative(baseProfile)) {
    const message = 'This audit profile does not enable the attack narrative module';
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message,
      fields: {
        auditId: message,
      },
    });
  }
}

function enforceExternalActorNotFoundOrEmptyContext(
  auditRow: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>,
  actorRole: Role,
  actorUserId: string,
  notFoundMessage: string,
): PermissionContext | null {
  if (actorRole === 'VIEWER') {
    const isPublished = auditRow.status === 'PUBLISHED' || auditRow.status === 'CLOSED';
    const isSharedWithViewer = auditRow.sharedWithViewerIds.includes(actorUserId);
    if (!isPublished || !isSharedWithViewer) {
      throw new NotFoundError(notFoundMessage);
    }
    return {};
  }
  if (actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some((entry) => entry.user.id === actorUserId);
    if (!isResponderOnAudit) {
      throw new NotFoundError(notFoundMessage);
    }
    return { isResponderOnAudit: true };
  }
  return null;
}

export async function resolveAuditAttackStepsPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant audit IDs always return 404 NOT_FOUND (NFR-2)
  const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Audit not found',
  );
  if (externalCtx !== null) {
    return externalCtx;
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function resolveAttackStepPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly attackStepId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  // Org-scoped load first so cross-tenant attackStep IDs always return 404 NOT_FOUND (NFR-2)
  const step = await repos.attackSteps.getById(options.orgId, options.attackStepId);
  const auditRow = await repos.audits.getById(options.orgId, step.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Attack step not found',
  );
  if (externalCtx !== null) {
    return externalCtx;
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function listAuditAttackStepsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditAttackStepsListDto> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Audit not found',
  );
  if (externalCtx !== null) {
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'audit.view', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  await assertAttackNarrativeSupportedForAudit(auditRow);

  const rows = await repos.attackSteps.listByAudit(options.orgId, auditRow.id);
  return {
    auditId: auditRow.id,
    steps: rows.map(toAttackStepDto),
  };
}

export async function createAuditAttackStepForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateAttackStepInput;
}): Promise<AttackStepMutationDto> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Audit not found',
  );
  if (externalCtx !== null) {
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'attackStep.manage', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot modify attack narrative while audit is ${auditRow.status}`,
    });
  }

  await assertAttackNarrativeSupportedForAudit(auditRow);

  const parsedAt = parseOptionalDate(options.input.at);
  const created = await repos.attackSteps.create(
    options.orgId,
    auditRow.id,
    {
      description: options.input.description,
      ...(parsedAt !== undefined ? { at: parsedAt } : {}),
      ...(options.input.order !== undefined ? { order: options.input.order } : {}),
      findingIds: options.input.findingIds,
      evidenceIds: options.input.evidenceIds,
    },
    { requireEditableAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ATTACK_STEP_CREATED,
    entityType: ActivityEntityType.ATTACK_STEP,
    entityId: created.step.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      order: created.step.order,
    },
  });

  return {
    step: toAttackStepDto(created.step),
    steps: created.steps.map(toAttackStepDto),
  };
}

export async function updateAttackStepForOrg(options: {
  readonly orgId: string;
  readonly attackStepId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateAttackStepInput;
}): Promise<AttackStepMutationDto> {
  const repos = getRepositories();
  const existingStep = await repos.attackSteps.getById(options.orgId, options.attackStepId);
  const auditRow = await repos.audits.getById(options.orgId, existingStep.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Attack step not found',
  );
  if (externalCtx !== null) {
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'attackStep.manage', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot modify attack narrative while audit is ${auditRow.status}`,
    });
  }

  await assertAttackNarrativeSupportedForAudit(auditRow);

  const parsedAt = parseOptionalDate(options.input.at);
  const updated = await repos.attackSteps.update(
    options.orgId,
    existingStep.id,
    {
      ...(options.input.description !== undefined
        ? { description: options.input.description }
        : {}),
      ...(parsedAt !== undefined ? { at: parsedAt } : {}),
      ...(options.input.order !== undefined ? { order: options.input.order } : {}),
      ...(options.input.findingIds !== undefined ? { findingIds: options.input.findingIds } : {}),
      ...(options.input.evidenceIds !== undefined
        ? { evidenceIds: options.input.evidenceIds }
        : {}),
    },
    { requireEditableAudit: true },
  );

  const reordered =
    options.input.order !== undefined && updated.step.order !== updated.previousOrder;

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ATTACK_STEP_UPDATED,
    entityType: ActivityEntityType.ATTACK_STEP,
    entityId: updated.step.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      order: updated.step.order,
      previousOrder: updated.previousOrder,
      ...(reordered ? { reordered: true } : {}),
    },
  });

  return {
    step: toAttackStepDto(updated.step),
    steps: updated.steps.map(toAttackStepDto),
  };
}

export async function deleteAttackStepForOrg(options: {
  readonly orgId: string;
  readonly attackStepId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<DeleteAttackStepDto> {
  const repos = getRepositories();
  const existingStep = await repos.attackSteps.getById(options.orgId, options.attackStepId);
  const auditRow = await repos.audits.getById(options.orgId, existingStep.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Attack step not found',
  );
  if (externalCtx !== null) {
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'attackStep.manage', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot modify attack narrative while audit is ${auditRow.status}`,
    });
  }

  await assertAttackNarrativeSupportedForAudit(auditRow);

  const removed = await repos.attackSteps.delete(options.orgId, existingStep.id, {
    requireEditableAudit: true,
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ATTACK_STEP_DELETED,
    entityType: ActivityEntityType.ATTACK_STEP,
    entityId: removed.deletedStep.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      order: removed.deletedStep.order,
    },
  });

  return {
    deleted: true,
    steps: removed.steps.map(toAttackStepDto),
  };
}
