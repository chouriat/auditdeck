import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  doesProfileIncludeRiskRegister,
  draftActionsFromMitigatedRisks,
  enrichRiskEntryWithLevels,
  extractAuditRiskAppetite,
  isAuditChecklistEditable,
  OrgSettingsSchema,
  resolveProfile,
  summarizeRiskRegisterMatrix,
  type CreateAssetInput,
  type CreateRiskEntryInput,
  type FindingStatus,
  type GateRiskEntryInput,
  type OrgSettings,
  type PermissionContext,
  type RiskLevel,
  type RiskMatrix,
  type RiskStatus,
  type RiskTreatment,
  type Role,
  type UpdateAssetInput,
  type UpdateRiskEntryInput,
} from '@auditdeck/core';
import {
  getAuditProfiles,
  getRepositories,
  NotFoundError,
  type RiskEntryRecord,
} from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { toAuditActionDto, type AuditActionDto } from './actions';

export interface AssetDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly name: string;
  readonly type: string;
  readonly owner: string | null;
  readonly confidentiality: number;
  readonly integrity: number;
  readonly availability: number;
}

export interface RiskEntryFindingSummaryDto {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
  readonly riskScore: number;
  readonly status: FindingStatus;
}

export interface RiskEntryDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly code: string;
  readonly title: string;
  readonly assetIds: readonly string[];
  readonly assets: readonly Omit<AssetDto, 'orgId' | 'auditeeId'>[];
  readonly threat: string;
  readonly vulnerability: string;
  readonly existingControls: string | null;
  readonly inherentLikelihood: number;
  readonly inherentImpact: number;
  readonly inherentScore: number;
  readonly inherentLevel: RiskLevel;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly residualScore: number;
  readonly residualLevel: RiskLevel;
  readonly aboveAppetite: boolean;
  readonly treatment: RiskTreatment | null;
  readonly treatmentDetails: string | null;
  readonly ownerName: string | null;
  readonly dueDate: string | null;
  readonly acceptedById: string | null;
  readonly acceptedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly acceptedByRole: Role | null;
  readonly acceptedByExternal: string | null;
  readonly acceptedAt: string | null;
  readonly status: RiskStatus;
  readonly findingIds: readonly string[];
  readonly findings: readonly RiskEntryFindingSummaryDto[];
}

export interface GateRiskEntrySnapshotDto {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly treatment: RiskTreatment | null;
  readonly acceptedById: string | null;
  readonly acceptedByRole?: Role | null;
  readonly acceptedByExternal: string | null;
  readonly acceptedAt: string | null;
  readonly status: RiskStatus;
}

export interface AuditRiskRegisterMatrixDto {
  readonly auditId: string;
  readonly kind: 'inherent' | 'residual';
  readonly appetite: number;
  readonly matrix: RiskMatrix;
  readonly totalRisks: number;
  readonly aboveAppetiteCount: number;
  readonly byLevel: Readonly<Record<RiskLevel, number>>;
}

function parseOrgSettingsOrDefault(raw: unknown): OrgSettings {
  const parsed = OrgSettingsSchema.safeParse(raw);
  return parsed.success ? parsed.data : OrgSettingsSchema.parse({});
}

function toAssetDto(row: {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly name: string;
  readonly type: string;
  readonly owner: string | null;
  readonly confidentiality: number;
  readonly integrity: number;
  readonly availability: number;
}): AssetDto {
  return {
    id: row.id,
    orgId: row.orgId,
    auditeeId: row.auditeeId,
    name: row.name,
    type: row.type,
    owner: row.owner,
    confidentiality: row.confidentiality,
    integrity: row.integrity,
    availability: row.availability,
  };
}

function toRiskEntryDto(row: RiskEntryRecord, riskAppetite: number): RiskEntryDto {
  const enriched = enrichRiskEntryWithLevels(row, riskAppetite);
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    code: row.code,
    title: row.title,
    assetIds: [...row.assetIds],
    assets: row.assets.map((asset) => ({
      id: asset.id,
      name: asset.name,
      type: asset.type,
      owner: asset.owner,
      confidentiality: asset.confidentiality,
      integrity: asset.integrity,
      availability: asset.availability,
    })),
    threat: row.threat,
    vulnerability: row.vulnerability,
    existingControls: row.existingControls,
    inherentLikelihood: row.inherentLikelihood,
    inherentImpact: row.inherentImpact,
    inherentScore: enriched.inherentScore,
    inherentLevel: enriched.inherentLevel,
    residualLikelihood: row.residualLikelihood,
    residualImpact: row.residualImpact,
    residualScore: enriched.residualScore,
    residualLevel: enriched.residualLevel,
    aboveAppetite: enriched.aboveAppetite,
    treatment: row.treatment,
    treatmentDetails: row.treatmentDetails,
    ownerName: row.ownerName,
    dueDate: row.dueDate ? row.dueDate.toISOString() : null,
    acceptedById: row.acceptedById,
    acceptedBy: row.acceptedBy
      ? {
          id: row.acceptedBy.id,
          name: row.acceptedBy.name,
        }
      : null,
    acceptedByRole: row.acceptedByRole,
    acceptedByExternal: row.acceptedByExternal,
    acceptedAt: row.acceptedAt ? row.acceptedAt.toISOString() : null,
    status: row.status,
    findingIds: [...row.findingIds],
    findings: row.findings.map((f) => ({
      id: f.id,
      code: f.code,
      title: f.title,
      riskLevel: f.riskLevel,
      riskScore: f.riskScore,
      status: f.status,
    })),
  };
}

function toGateRiskEntryDto(row: RiskEntryRecord): GateRiskEntryInput & GateRiskEntrySnapshotDto {
  return {
    id: row.id,
    code: row.code,
    title: row.title,
    residualLikelihood: row.residualLikelihood,
    residualImpact: row.residualImpact,
    treatment: row.treatment,
    acceptedById: row.acceptedById,
    ...(row.acceptedById !== null ? { acceptedByRole: row.acceptedByRole ?? 'VIEWER' } : {}),
    acceptedByExternal: row.acceptedByExternal,
    acceptedAt: row.acceptedAt ? row.acceptedAt.toISOString() : null,
    status: row.status,
  };
}

function assertRiskRegisterModuleEnabled(
  party: Parameters<typeof resolveProfile>[1],
  objectives: Parameters<typeof resolveProfile>[2],
): void {
  const profile = resolveProfile(getAuditProfiles(), party, objectives);
  if (!doesProfileIncludeRiskRegister(profile)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Risk register module is not enabled for this audit profile.',
    });
  }
}

function assertEditableAuditStatus(status: Parameters<typeof isAuditChecklistEditable>[0]): void {
  if (!isAuditChecklistEditable(status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot modify risk entries while audit is ${status}`,
    });
  }
}

// ---- Auditee asset register permission contexts & operations (`FR-100`, `PLAN 5.10`) ----

export async function resolveAuditeeAssetsPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditeeId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  // Org-scoped load first so cross-tenant auditee IDs always return 404 NOT_FOUND (NFR-2)
  const auditee = await repos.targets.getAuditeeById(options.orgId, options.auditeeId);

  // Viewers never hold `asset.view`/`asset.manage`; answer 404 rather than 403 so the
  // asset register's existence is not confirmed to them (matches attack steps, PLAN 7.1).
  if (options.actorRole === 'VIEWER') {
    throw new NotFoundError('Auditee not found');
  }

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const hasAccess = await repos.targets.hasResponderAccessOnAuditee(
      options.orgId,
      auditee.id,
      options.actorUserId,
    );
    if (!hasAccess) {
      throw new NotFoundError('Auditee not found');
    }
    return {
      isResponderOnAudit: true,
    };
  }

  if (options.actorRole === 'AUDITOR') {
    const isAssignedToAudit = await repos.targets.hasAuditorAssignmentOnAuditee(
      options.orgId,
      auditee.id,
      options.actorUserId,
    );
    return {
      isAssignedToAudit,
    };
  }

  return {
    isAssignedToAudit: true,
  };
}

export async function resolveAssetPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly assetId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant asset IDs always return 404 NOT_FOUND (NFR-2)
  const asset = await getRepositories().targets.getAssetById(options.orgId, options.assetId);
  return resolveAuditeeAssetsPermissionContextForOrg({
    orgId: options.orgId,
    auditeeId: asset.auditeeId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
}

export async function listAuditeeAssetsForOrg(options: {
  readonly orgId: string;
  readonly auditeeId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{ readonly assets: readonly AssetDto[] }> {
  const permCtx = await resolveAuditeeAssetsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'asset.view', permCtx)) {
    throw new ForbiddenError();
  }

  const rows = await getRepositories().targets.listAssets(options.orgId, options.auditeeId);
  return {
    assets: rows.map(toAssetDto),
  };
}

export async function createAuditeeAssetForOrg(options: {
  readonly orgId: string;
  readonly auditeeId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateAssetInput;
}): Promise<{ readonly asset: AssetDto; readonly assets: readonly AssetDto[] }> {
  const permCtx = await resolveAuditeeAssetsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'asset.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  const created = await repos.targets.createAsset(options.orgId, {
    auditeeId: options.auditeeId,
    name: options.input.name,
    type: options.input.type,
    ...(options.input.owner !== undefined ? { owner: options.input.owner } : {}),
    confidentiality: options.input.confidentiality,
    integrity: options.input.integrity,
    availability: options.input.availability,
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ASSET_CREATED,
    entityType: ActivityEntityType.ASSET,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditeeId: created.auditeeId,
      name: created.name,
      type: created.type,
    },
  });

  const allRows = await repos.targets.listAssets(options.orgId, created.auditeeId);
  return {
    asset: toAssetDto(created),
    assets: allRows.map(toAssetDto),
  };
}

export async function updateAssetForOrg(options: {
  readonly orgId: string;
  readonly assetId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateAssetInput;
}): Promise<{ readonly asset: AssetDto; readonly assets: readonly AssetDto[] }> {
  const permCtx = await resolveAssetPermissionContextForOrg(options);
  if (!can(options.actorRole, 'asset.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  const updated = await repos.targets.updateAsset(options.orgId, options.assetId, {
    ...(options.input.name !== undefined ? { name: options.input.name } : {}),
    ...(options.input.type !== undefined ? { type: options.input.type } : {}),
    ...(options.input.owner !== undefined ? { owner: options.input.owner } : {}),
    ...(options.input.confidentiality !== undefined
      ? { confidentiality: options.input.confidentiality }
      : {}),
    ...(options.input.integrity !== undefined ? { integrity: options.input.integrity } : {}),
    ...(options.input.availability !== undefined
      ? { availability: options.input.availability }
      : {}),
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ASSET_UPDATED,
    entityType: ActivityEntityType.ASSET,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditeeId: updated.auditeeId,
      name: updated.name,
      type: updated.type,
    },
  });

  const allRows = await repos.targets.listAssets(options.orgId, updated.auditeeId);
  return {
    asset: toAssetDto(updated),
    assets: allRows.map(toAssetDto),
  };
}

export async function deleteAssetForOrg(options: {
  readonly orgId: string;
  readonly assetId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<{ readonly deleted: true; readonly assets: readonly AssetDto[] }> {
  const permCtx = await resolveAssetPermissionContextForOrg(options);
  if (!can(options.actorRole, 'asset.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  const removed = await repos.targets.deleteAsset(options.orgId, options.assetId);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ASSET_DELETED,
    entityType: ActivityEntityType.ASSET,
    entityId: removed.id,
    clientIp: options.clientIp,
    meta: {
      auditeeId: removed.auditeeId,
      name: removed.name,
      type: removed.type,
    },
  });

  const allRows = await repos.targets.listAssets(options.orgId, removed.auditeeId);
  return {
    deleted: true,
    assets: allRows.map(toAssetDto),
  };
}

// ---- Audit risk register permission contexts & operations (`FR-100`, `PLAN 5.10`) ----

export async function resolveAuditRisksPermissionContextForOrg(options: {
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

  // A Viewer only learns an audit exists once it is published and shared with them,
  // as on the attack-step and portal routes (PLAN 7.1).
  if (options.actorRole === 'VIEWER') {
    const isPublished = auditRow.status === 'PUBLISHED' || auditRow.status === 'CLOSED';
    if (!isPublished || !auditRow.sharedWithViewerIds.includes(options.actorUserId)) {
      throw new NotFoundError('Audit not found');
    }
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

export async function resolveRiskEntryPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly riskId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  // Org-scoped load first so cross-tenant risk IDs always return 404 NOT_FOUND (NFR-2)
  const riskRow = await repos.risks.getById(options.orgId, options.riskId);
  return resolveAuditRisksPermissionContextForOrg({
    orgId: options.orgId,
    auditId: riskRow.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
}

export async function listAuditRisksForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{
  readonly auditId: string;
  readonly auditeeId: string;
  readonly riskAppetite: number;
  readonly risks: readonly RiskEntryDto[];
}> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const permCtx = await resolveAuditRisksPermissionContextForOrg(options);
  if (!can(options.actorRole, 'risk.view', permCtx)) {
    throw new ForbiddenError();
  }

  assertRiskRegisterModuleEnabled(auditRow.party, auditRow.objectives);
  const riskAppetite = extractAuditRiskAppetite(auditRow.objectiveDetails);
  const rows = await repos.risks.listByAudit(options.orgId, auditRow.id);

  return {
    auditId: auditRow.id,
    auditeeId: auditRow.auditeeId,
    riskAppetite,
    risks: rows.map((row) => toRiskEntryDto(row, riskAppetite)),
  };
}

export async function createAuditRiskForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateRiskEntryInput;
}): Promise<{
  readonly risk: RiskEntryDto;
  readonly risks: readonly RiskEntryDto[];
  readonly riskAppetite: number;
  readonly gateRiskEntries: readonly GateRiskEntryInput[];
}> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const permCtx = await resolveAuditRisksPermissionContextForOrg(options);
  if (!can(options.actorRole, 'risk.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const hasAcceptancePayload =
    options.input.treatment === 'ACCEPT' ||
    (options.input.acceptedById !== undefined && options.input.acceptedById !== null) ||
    (typeof options.input.acceptedByExternal === 'string' &&
      options.input.acceptedByExternal.trim().length > 0) ||
    (options.input.acceptedAt !== undefined && options.input.acceptedAt !== null);

  if (hasAcceptancePayload && !can(options.actorRole, 'risk.accept', permCtx)) {
    throw new ForbiddenError('Only an Organization Owner or Lead Auditor may accept risks');
  }

  assertRiskRegisterModuleEnabled(auditRow.party, auditRow.objectives);
  assertEditableAuditStatus(auditRow.status);

  const isAcceptTreatment = options.input.treatment === 'ACCEPT';
  const hasInternalApprover =
    typeof options.input.acceptedById === 'string' && options.input.acceptedById.trim().length > 0;
  const hasExternalApprover =
    typeof options.input.acceptedByExternal === 'string' &&
    options.input.acceptedByExternal.trim().length > 0;

  const resolvedAcceptedById = isAcceptTreatment
    ? hasInternalApprover
      ? options.input.acceptedById!.trim()
      : hasExternalApprover
        ? null
        : options.actorUserId
    : null;
  const resolvedAcceptedByExternal =
    isAcceptTreatment && hasExternalApprover ? options.input.acceptedByExternal!.trim() : null;
  const resolvedAcceptedAt = isAcceptTreatment ? (options.input.acceptedAt ?? new Date()) : null;

  const created = await repos.risks.create(options.orgId, auditRow.id, {
    title: options.input.title,
    assetIds: options.input.assetIds,
    threat: options.input.threat,
    vulnerability: options.input.vulnerability,
    ...(options.input.existingControls !== undefined
      ? { existingControls: options.input.existingControls }
      : {}),
    inherentLikelihood: options.input.inherentLikelihood,
    inherentImpact: options.input.inherentImpact,
    residualLikelihood: options.input.residualLikelihood,
    residualImpact: options.input.residualImpact,
    treatment: options.input.treatment ?? null,
    ...(options.input.treatmentDetails !== undefined
      ? { treatmentDetails: options.input.treatmentDetails }
      : {}),
    ...(options.input.ownerName !== undefined ? { ownerName: options.input.ownerName } : {}),
    ...(options.input.dueDate !== undefined ? { dueDate: options.input.dueDate } : {}),
    acceptedById: resolvedAcceptedById,
    acceptedByExternal: resolvedAcceptedByExternal,
    acceptedAt: resolvedAcceptedAt,
    status: options.input.status,
    findingIds: options.input.findingIds,
  });

  const riskAppetite = extractAuditRiskAppetite(auditRow.objectiveDetails);
  const createdDto = toRiskEntryDto(created, riskAppetite);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.RISK_CREATED,
    entityType: ActivityEntityType.RISK_ENTRY,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: created.auditId,
      code: created.code,
      inherentScore: createdDto.inherentScore,
      residualScore: createdDto.residualScore,
      aboveAppetite: createdDto.aboveAppetite,
      ...(created.treatment !== null ? { treatment: created.treatment } : {}),
    },
  });

  const allRows = await repos.risks.listByAudit(options.orgId, auditRow.id);
  return {
    risk: createdDto,
    risks: allRows.map((row) => toRiskEntryDto(row, riskAppetite)),
    riskAppetite,
    gateRiskEntries: allRows.map(toGateRiskEntryDto),
  };
}

export async function updateRiskEntryForOrg(options: {
  readonly orgId: string;
  readonly riskId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateRiskEntryInput;
}): Promise<{
  readonly risk: RiskEntryDto;
  readonly risks: readonly RiskEntryDto[];
  readonly riskAppetite: number;
  readonly gateRiskEntries: readonly GateRiskEntryInput[];
}> {
  const repos = getRepositories();
  const existing = await repos.risks.getById(options.orgId, options.riskId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);
  const permCtx = await resolveAuditRisksPermissionContextForOrg({
    orgId: options.orgId,
    auditId: auditRow.id,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
  if (!can(options.actorRole, 'risk.manage', permCtx)) {
    throw new ForbiddenError();
  }

  const effectiveTreatment =
    options.input.treatment !== undefined ? options.input.treatment : existing.treatment;

  const touchesRiskAcceptance =
    options.input.treatment === 'ACCEPT' ||
    (existing.treatment === 'ACCEPT' && options.input.treatment !== undefined) ||
    options.input.acceptedById !== undefined ||
    options.input.acceptedByExternal !== undefined ||
    options.input.acceptedAt !== undefined;

  if (touchesRiskAcceptance && !can(options.actorRole, 'risk.accept', permCtx)) {
    throw new ForbiddenError('Only an Organization Owner or Lead Auditor may accept risks');
  }

  assertRiskRegisterModuleEnabled(auditRow.party, auditRow.objectives);
  assertEditableAuditStatus(auditRow.status);

  let nextAcceptedById: string | null | undefined;
  let nextAcceptedByExternal: string | null | undefined;
  let nextAcceptedAt: Date | string | null | undefined;

  if (effectiveTreatment === 'ACCEPT') {
    if (options.input.acceptedByExternal !== undefined) {
      const cleanExt = options.input.acceptedByExternal?.trim() ?? '';
      nextAcceptedByExternal = cleanExt.length > 0 ? cleanExt : null;
      if (cleanExt.length > 0 && options.input.acceptedById === undefined) {
        nextAcceptedById = null;
      }
    }
    if (options.input.acceptedById !== undefined) {
      nextAcceptedById = options.input.acceptedById;
      if (options.input.acceptedById !== null && options.input.acceptedByExternal === undefined) {
        nextAcceptedByExternal = null;
      }
    }

    const resultingInternal =
      nextAcceptedById !== undefined ? nextAcceptedById : existing.acceptedById;
    const resultingExternal =
      nextAcceptedByExternal !== undefined ? nextAcceptedByExternal : existing.acceptedByExternal;

    if (
      (resultingInternal === null || resultingInternal.trim().length === 0) &&
      (resultingExternal === null || resultingExternal.trim().length === 0)
    ) {
      nextAcceptedById = options.actorUserId;
      nextAcceptedByExternal = null;
    }

    if (options.input.acceptedAt !== undefined) {
      nextAcceptedAt = options.input.acceptedAt ?? new Date();
    } else if (existing.acceptedAt === null) {
      nextAcceptedAt = new Date();
    }
  } else if (
    existing.treatment === 'ACCEPT' ||
    existing.acceptedById !== null ||
    existing.acceptedByExternal !== null ||
    existing.acceptedAt !== null
  ) {
    nextAcceptedById = null;
    nextAcceptedByExternal = null;
    nextAcceptedAt = null;
  }

  const updated = await repos.risks.update(options.orgId, existing.id, {
    ...(options.input.title !== undefined ? { title: options.input.title } : {}),
    ...(options.input.assetIds !== undefined ? { assetIds: options.input.assetIds } : {}),
    ...(options.input.threat !== undefined ? { threat: options.input.threat } : {}),
    ...(options.input.vulnerability !== undefined
      ? { vulnerability: options.input.vulnerability }
      : {}),
    ...(options.input.existingControls !== undefined
      ? { existingControls: options.input.existingControls }
      : {}),
    ...(options.input.inherentLikelihood !== undefined
      ? { inherentLikelihood: options.input.inherentLikelihood }
      : {}),
    ...(options.input.inherentImpact !== undefined
      ? { inherentImpact: options.input.inherentImpact }
      : {}),
    ...(options.input.residualLikelihood !== undefined
      ? { residualLikelihood: options.input.residualLikelihood }
      : {}),
    ...(options.input.residualImpact !== undefined
      ? { residualImpact: options.input.residualImpact }
      : {}),
    ...(options.input.treatment !== undefined ? { treatment: options.input.treatment } : {}),
    ...(options.input.treatmentDetails !== undefined
      ? { treatmentDetails: options.input.treatmentDetails }
      : {}),
    ...(options.input.ownerName !== undefined ? { ownerName: options.input.ownerName } : {}),
    ...(options.input.dueDate !== undefined ? { dueDate: options.input.dueDate } : {}),
    ...(nextAcceptedById !== undefined ? { acceptedById: nextAcceptedById } : {}),
    ...(nextAcceptedByExternal !== undefined ? { acceptedByExternal: nextAcceptedByExternal } : {}),
    ...(nextAcceptedAt !== undefined ? { acceptedAt: nextAcceptedAt } : {}),
    ...(options.input.status !== undefined ? { status: options.input.status } : {}),
    ...(options.input.findingIds !== undefined ? { findingIds: options.input.findingIds } : {}),
  });

  const riskAppetite = extractAuditRiskAppetite(auditRow.objectiveDetails);
  const updatedDto = toRiskEntryDto(updated, riskAppetite);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.RISK_UPDATED,
    entityType: ActivityEntityType.RISK_ENTRY,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.auditId,
      code: updated.code,
      residualScore: updatedDto.residualScore,
      aboveAppetite: updatedDto.aboveAppetite,
      ...(updated.treatment !== null ? { treatment: updated.treatment } : {}),
    },
  });

  const allRows = await repos.risks.listByAudit(options.orgId, auditRow.id);
  return {
    risk: updatedDto,
    risks: allRows.map((row) => toRiskEntryDto(row, riskAppetite)),
    riskAppetite,
    gateRiskEntries: allRows.map(toGateRiskEntryDto),
  };
}

export async function deleteRiskEntryForOrg(options: {
  readonly orgId: string;
  readonly riskId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<{
  readonly deleted: true;
  readonly risks: readonly RiskEntryDto[];
  readonly riskAppetite: number;
  readonly gateRiskEntries: readonly GateRiskEntryInput[];
}> {
  const repos = getRepositories();
  const existing = await repos.risks.getById(options.orgId, options.riskId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);
  const permCtx = await resolveAuditRisksPermissionContextForOrg({
    orgId: options.orgId,
    auditId: auditRow.id,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
  if (!can(options.actorRole, 'risk.manage', permCtx)) {
    throw new ForbiddenError();
  }
  if (existing.treatment === 'ACCEPT' && !can(options.actorRole, 'risk.accept', permCtx)) {
    throw new ForbiddenError(
      'Only an Organization Owner or Lead Auditor may delete an accepted risk',
    );
  }

  assertRiskRegisterModuleEnabled(auditRow.party, auditRow.objectives);
  assertEditableAuditStatus(auditRow.status);

  const removed = await repos.risks.delete(options.orgId, existing.id);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.RISK_DELETED,
    entityType: ActivityEntityType.RISK_ENTRY,
    entityId: removed.id,
    clientIp: options.clientIp,
    meta: {
      auditId: removed.auditId,
      code: removed.code,
    },
  });

  const riskAppetite = extractAuditRiskAppetite(auditRow.objectiveDetails);
  const allRows = await repos.risks.listByAudit(options.orgId, auditRow.id);
  return {
    deleted: true,
    risks: allRows.map((row) => toRiskEntryDto(row, riskAppetite)),
    riskAppetite,
    gateRiskEntries: allRows.map(toGateRiskEntryDto),
  };
}

export async function getAuditRiskRegisterMatrixForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly kind: 'inherent' | 'residual';
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditRiskRegisterMatrixDto> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const permCtx = await resolveAuditRisksPermissionContextForOrg(options);
  if (!can(options.actorRole, 'risk.view', permCtx)) {
    throw new ForbiddenError();
  }

  assertRiskRegisterModuleEnabled(auditRow.party, auditRow.objectives);
  const appetite = extractAuditRiskAppetite(auditRow.objectiveDetails);
  const rows = await repos.risks.listByAudit(options.orgId, auditRow.id);
  const summary = summarizeRiskRegisterMatrix(rows, options.kind, appetite);

  return {
    auditId: auditRow.id,
    kind: options.kind,
    appetite,
    matrix: summary.matrix,
    totalRisks: summary.totalRisks,
    aboveAppetiteCount: summary.aboveAppetiteCount,
    byLevel: summary.byLevel,
  };
}

export async function createActionsFromMitigatedRisksForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<{
  readonly created: readonly AuditActionDto[];
  readonly actions: readonly AuditActionDto[];
  readonly createdCount: number;
  readonly skippedCoveredRiskCount: number;
}> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const permCtx = await resolveAuditRisksPermissionContextForOrg(options);
  if (!can(options.actorRole, 'action.manage', permCtx)) {
    throw new ForbiddenError();
  }

  assertRiskRegisterModuleEnabled(auditRow.party, auditRow.objectives);

  const [orgRow, riskRows, existingActions] = await Promise.all([
    repos.members.getOrg(options.orgId),
    repos.risks.listByAudit(options.orgId, auditRow.id),
    repos.actions.listByAudit(options.orgId, auditRow.id),
  ]);

  const orgSettings = parseOrgSettingsOrDefault(orgRow.settings);
  const drafted = draftActionsFromMitigatedRisks({
    risks: riskRows,
    existingActions,
    settings: orgSettings,
    now: new Date(),
  });

  const createdRows = [];
  for (const draft of drafted.drafts) {
    const createdAction = await repos.actions.create(
      options.orgId,
      auditRow.id,
      {
        title: draft.title,
        description: draft.description,
        ...(draft.ownerExternal !== null ? { ownerExternal: draft.ownerExternal } : {}),
        dueDate: draft.dueDate,
        linkedFindingIds: draft.linkedFindingIds,
      },
      { disallowClosedOrArchived: true },
    );
    createdRows.push(createdAction);
  }

  if (createdRows.length > 0) {
    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actorUserId,
      action: ActivityAction.RISK_ACTIONS_CREATED,
      entityType: ActivityEntityType.AUDIT,
      entityId: auditRow.id,
      clientIp: options.clientIp,
      meta: {
        auditId: auditRow.id,
        createdCount: createdRows.length,
        riskCodes: drafted.drafts.map((d) => d.riskCode),
      },
    });
  }

  const allActions = await repos.actions.listByAudit(options.orgId, auditRow.id);
  return {
    created: createdRows.map(toAuditActionDto),
    actions: allActions.map(toAuditActionDto),
    createdCount: createdRows.length,
    skippedCoveredRiskCount: drafted.skippedCoveredRiskCount,
  };
}
