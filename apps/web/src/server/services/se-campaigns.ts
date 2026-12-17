import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  computeSeCampaignRatesOrNull,
  doesProfileIncludeSeCampaigns,
  isAuditChecklistEditable,
  resolveProfile,
  summarizeSeCampaigns,
  type CreateSeCampaignInput,
  type GateSeCampaignInput,
  type PermissionContext,
  type Role,
  type SeCampaignApproval,
  type SeCampaignMetrics,
  type SeCampaignRates,
  type SeCampaignSummary,
  type SeCampaignType,
  type UpdateSeCampaignInput,
} from '@auditdeck/core';
import {
  getAuditProfiles,
  getRepositories,
  NotFoundError,
  type SeCampaignRecord,
} from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { ensureSystemCatalogSeeded } from './templates';

export interface SeCampaignApprovalEvidenceDto {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface SeCampaignDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly type: SeCampaignType;
  readonly isApproved: boolean;
  readonly approval: SeCampaignApproval | null;
  readonly approvalEvidence: SeCampaignApprovalEvidenceDto | null;
  readonly startAt: string | null;
  readonly endAt: string | null;
  readonly populationSize: number;
  readonly metrics: SeCampaignMetrics | null;
  readonly rates: SeCampaignRates | null;
  readonly notes: string | null;
}

export interface AuditSeCampaignsListDto {
  readonly auditId: string;
  readonly summary: SeCampaignSummary;
  readonly campaigns: readonly SeCampaignDto[];
  readonly gateSeCampaigns: readonly GateSeCampaignInput[];
}

export interface SeCampaignMutationDto {
  readonly campaign: SeCampaignDto;
  readonly summary: SeCampaignSummary;
  readonly campaigns: readonly SeCampaignDto[];
  readonly gateSeCampaigns: readonly GateSeCampaignInput[];
}

export interface DeleteSeCampaignDto {
  readonly deleted: true;
  readonly summary: SeCampaignSummary;
  readonly campaigns: readonly SeCampaignDto[];
  readonly gateSeCampaigns: readonly GateSeCampaignInput[];
}

function toSeCampaignDto(row: SeCampaignRecord): SeCampaignDto {
  const isApproved = row.approval !== null;
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    type: row.type,
    isApproved,
    approval: row.approval,
    approvalEvidence: row.approvalEvidence
      ? {
          id: row.approvalEvidence.id,
          fileName: row.approvalEvidence.fileName,
          contentType: row.approvalEvidence.contentType,
          size: row.approvalEvidence.size,
          internalOnly: row.approvalEvidence.internalOnly,
        }
      : null,
    startAt: row.startAt ? row.startAt.toISOString() : null,
    endAt: row.endAt ? row.endAt.toISOString() : null,
    populationSize: row.populationSize,
    metrics: row.metrics,
    rates: computeSeCampaignRatesOrNull(row.metrics),
    notes: row.notes,
  };
}

function toGateSeCampaigns(rows: readonly SeCampaignRecord[]): readonly GateSeCampaignInput[] {
  return rows.map((row) => ({
    id: row.id,
    type: row.type,
    approval: row.rawApproval,
  }));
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

async function assertSeCampaignsSupportedForAudit(
  auditRow: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>,
): Promise<void> {
  await ensureSystemCatalogSeeded();
  const baseProfile = resolveProfile(getAuditProfiles(), auditRow.party, auditRow.objectives);
  if (!doesProfileIncludeSeCampaigns(baseProfile)) {
    const message = 'This audit profile does not enable the social engineering campaigns module';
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

export async function resolveAuditSeCampaignsPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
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

export async function resolveSeCampaignPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly campaignId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  const campaign = await repos.seCampaigns.getById(options.orgId, options.campaignId);
  const auditRow = await repos.audits.getById(options.orgId, campaign.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Social engineering campaign not found',
  );
  if (externalCtx !== null) {
    return externalCtx;
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function listAuditSeCampaignsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditSeCampaignsListDto> {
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

  await assertSeCampaignsSupportedForAudit(auditRow);

  const rows = await repos.seCampaigns.listByAudit(options.orgId, auditRow.id);
  const campaigns = rows.map(toSeCampaignDto);
  return {
    auditId: auditRow.id,
    summary: summarizeSeCampaigns(campaigns),
    campaigns,
    gateSeCampaigns: toGateSeCampaigns(rows),
  };
}

export async function createAuditSeCampaignForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateSeCampaignInput;
}): Promise<SeCampaignMutationDto> {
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
  if (!can(options.actorRole, 'seCampaign.manage', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot modify social engineering campaigns while audit is ${auditRow.status}`,
    });
  }

  await assertSeCampaignsSupportedForAudit(auditRow);

  const parsedStart = parseOptionalDate(options.input.startAt);
  const parsedEnd = parseOptionalDate(options.input.endAt);

  const created = await repos.seCampaigns.create(
    options.orgId,
    auditRow.id,
    {
      type: options.input.type,
      populationSize: options.input.populationSize,
      ...(options.input.approval !== undefined ? { approval: options.input.approval } : {}),
      ...(parsedStart !== undefined ? { startAt: parsedStart } : {}),
      ...(parsedEnd !== undefined ? { endAt: parsedEnd } : {}),
      ...(options.input.metrics !== undefined ? { metrics: options.input.metrics } : {}),
      ...(options.input.notes !== undefined ? { notes: options.input.notes } : {}),
    },
    { requireEditableAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.SE_CAMPAIGN_CREATED,
    entityType: ActivityEntityType.SE_CAMPAIGN,
    entityId: created.campaign.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      type: created.campaign.type,
      populationSize: created.campaign.populationSize,
      approved: created.campaign.approval !== null,
      measured: created.campaign.metrics !== null,
    },
  });

  const campaigns = created.campaigns.map(toSeCampaignDto);
  return {
    campaign: toSeCampaignDto(created.campaign),
    summary: summarizeSeCampaigns(campaigns),
    campaigns,
    gateSeCampaigns: toGateSeCampaigns(created.campaigns),
  };
}

export async function updateSeCampaignForOrg(options: {
  readonly orgId: string;
  readonly campaignId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateSeCampaignInput;
}): Promise<SeCampaignMutationDto> {
  const repos = getRepositories();
  const existing = await repos.seCampaigns.getById(options.orgId, options.campaignId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Social engineering campaign not found',
  );
  if (externalCtx !== null) {
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'seCampaign.manage', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot modify social engineering campaigns while audit is ${auditRow.status}`,
    });
  }

  await assertSeCampaignsSupportedForAudit(auditRow);

  const parsedStart = parseOptionalDate(options.input.startAt);
  const parsedEnd = parseOptionalDate(options.input.endAt);

  const updated = await repos.seCampaigns.update(
    options.orgId,
    existing.id,
    {
      ...(options.input.type !== undefined ? { type: options.input.type } : {}),
      ...(options.input.populationSize !== undefined
        ? { populationSize: options.input.populationSize }
        : {}),
      ...(options.input.approval !== undefined ? { approval: options.input.approval } : {}),
      ...(parsedStart !== undefined ? { startAt: parsedStart } : {}),
      ...(parsedEnd !== undefined ? { endAt: parsedEnd } : {}),
      ...(options.input.metrics !== undefined ? { metrics: options.input.metrics } : {}),
      ...(options.input.notes !== undefined ? { notes: options.input.notes } : {}),
    },
    {
      requireEditableAudit: true,
      validateInTx: (lockedExisting) => {
        const nextApproval =
          options.input.approval !== undefined ? options.input.approval : lockedExisting.approval;
        const nextMetrics =
          options.input.metrics !== undefined ? options.input.metrics : lockedExisting.metrics;
        const nextPopulationSize =
          options.input.populationSize !== undefined
            ? options.input.populationSize
            : lockedExisting.populationSize;

        if (nextMetrics !== null && nextApproval === null) {
          const message =
            'Social engineering campaign approval with signed evidence is required before recording metrics';
          throw new ApiError({
            code: 'VALIDATION_ERROR',
            status: 422,
            message,
            fields: {
              metrics: message,
            },
          });
        }

        if (nextMetrics !== null && nextMetrics.sent > nextPopulationSize) {
          const message = 'sent cannot exceed populationSize';
          throw new ApiError({
            code: 'VALIDATION_ERROR',
            status: 422,
            message,
            fields: {
              'metrics.sent': message,
            },
          });
        }

        if (
          options.input.metrics !== undefined &&
          options.input.metrics !== null &&
          options.input.metrics.populationSize !== undefined &&
          options.input.metrics.populationSize !== nextPopulationSize
        ) {
          const message = 'metrics.populationSize must match campaign populationSize';
          throw new ApiError({
            code: 'VALIDATION_ERROR',
            status: 422,
            message,
            fields: {
              'metrics.populationSize': message,
            },
          });
        }
      },
    },
  );

  const recordedApproval = !updated.hadApprovalBefore && updated.campaign.approval !== null;
  const recordedMetrics = options.input.metrics !== undefined && updated.campaign.metrics !== null;

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.SE_CAMPAIGN_UPDATED,
    entityType: ActivityEntityType.SE_CAMPAIGN,
    entityId: updated.campaign.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      type: updated.campaign.type,
      ...(recordedApproval ? { recordedApproval: true } : {}),
      ...(recordedMetrics ? { recordedMetrics: true } : {}),
    },
  });

  const campaigns = updated.campaigns.map(toSeCampaignDto);
  return {
    campaign: toSeCampaignDto(updated.campaign),
    summary: summarizeSeCampaigns(campaigns),
    campaigns,
    gateSeCampaigns: toGateSeCampaigns(updated.campaigns),
  };
}

export async function deleteSeCampaignForOrg(options: {
  readonly orgId: string;
  readonly campaignId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<DeleteSeCampaignDto> {
  const repos = getRepositories();
  const existing = await repos.seCampaigns.getById(options.orgId, options.campaignId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);
  const externalCtx = enforceExternalActorNotFoundOrEmptyContext(
    auditRow,
    options.actorRole,
    options.actorUserId,
    'Social engineering campaign not found',
  );
  if (externalCtx !== null) {
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'seCampaign.manage', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot modify social engineering campaigns while audit is ${auditRow.status}`,
    });
  }

  await assertSeCampaignsSupportedForAudit(auditRow);

  const removed = await repos.seCampaigns.delete(options.orgId, existing.id, {
    requireEditableAudit: true,
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.SE_CAMPAIGN_DELETED,
    entityType: ActivityEntityType.SE_CAMPAIGN,
    entityId: removed.deletedCampaign.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      type: removed.deletedCampaign.type,
    },
  });

  const campaigns = removed.campaigns.map(toSeCampaignDto);
  return {
    deleted: true,
    summary: summarizeSeCampaigns(campaigns),
    campaigns,
    gateSeCampaigns: toGateSeCampaigns(removed.campaigns),
  };
}
