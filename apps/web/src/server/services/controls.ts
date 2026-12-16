import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  computeAuditComplianceControls,
  parseAndValidateFrameworkYaml,
  type ComputedAuditControlRow,
  type ComputedAuditFrameworkControls,
  type ControlCoverageSummary,
  type ControlStatus,
  type FrameworkKind,
  type ImportFrameworkInput,
  type ItemResult,
  type OverrideControlStatusInput,
  type PermissionContext,
  type PublishReadiness,
  type Role,
} from '@auditdeck/core';
import { getRepositories, NotFoundError } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import {
  buildAuditDetailEnvelope,
  type AuditGateSnapshotDto,
  type FrameworkCatalogSummaryDto,
} from './audits';
import { ensureSystemCatalogSeeded } from './templates';

export interface FrameworkControlDto {
  readonly id: string;
  readonly frameworkId: string;
  readonly controlId: string;
  readonly controlRef: string;
  readonly title: string;
}

export interface FrameworkCatalogDetailDto {
  readonly framework: FrameworkCatalogSummaryDto;
  readonly controls: readonly FrameworkControlDto[];
}

export interface ImportedFrameworksDto {
  readonly frameworks: readonly FrameworkCatalogDetailDto[];
}

export interface AuditControlMappedItemDto {
  readonly id: string;
  readonly itemKey: string;
  readonly areaKey: string;
  readonly templateKey: string | null;
  readonly title: string;
  readonly result: ItemResult;
}

export interface AuditControlStatusDto {
  readonly id: string;
  readonly controlStatusId: string;
  readonly frameworkControlId: string;
  readonly frameworkId: string;
  readonly frameworkKey: string;
  readonly controlId: string;
  readonly controlRef: string;
  readonly title: string;
  readonly mappedItems: readonly AuditControlMappedItemDto[];
  readonly derivedStatus: ControlStatus;
  readonly overrideStatus: ControlStatus | null;
  readonly overrideJustification: string | null;
  readonly overriddenBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly effectiveStatus: ControlStatus;
}

export interface AuditFrameworkControlsDto {
  readonly id: string;
  readonly key: string;
  readonly name: string;
  readonly kind: FrameworkKind;
  readonly version: number;
  readonly coverage: ControlCoverageSummary;
  readonly controls: readonly AuditControlStatusDto[];
}

export interface AuditControlsEnvelopeDto {
  readonly auditId: string;
  readonly frameworks: readonly AuditFrameworkControlsDto[];
  readonly overallCoverage: ControlCoverageSummary;
  readonly gateSnapshot: AuditGateSnapshotDto;
  readonly readiness: PublishReadiness;
}

export interface OverrideAuditControlDto extends AuditControlsEnvelopeDto {
  readonly control: AuditControlStatusDto;
}

function toFrameworkCatalogDetailDto(row: {
  readonly id: string;
  readonly orgId: string | null;
  readonly key: string;
  readonly name: string;
  readonly kind: FrameworkKind;
  readonly version: number;
  readonly controls: ReadonlyArray<{
    readonly id: string;
    readonly frameworkId: string;
    readonly controlId: string;
    readonly title: string;
  }>;
}): FrameworkCatalogDetailDto {
  return {
    framework: {
      id: row.id,
      orgId: row.orgId,
      isSystem: row.orgId === null,
      key: row.key,
      name: row.name,
      kind: row.kind,
      version: row.version,
      controlCount: row.controls.length,
    },
    controls: row.controls.map((ctrl) => ({
      id: ctrl.id,
      frameworkId: ctrl.frameworkId,
      controlId: ctrl.controlId,
      controlRef: `${row.key}/${ctrl.controlId}`,
      title: ctrl.title,
    })),
  };
}

function toAuditControlStatusDto(row: ComputedAuditControlRow): AuditControlStatusDto {
  const resolvedId = row.controlStatusId ?? row.frameworkControlId;
  return {
    id: resolvedId,
    controlStatusId: resolvedId,
    frameworkControlId: row.frameworkControlId,
    frameworkId: row.frameworkId,
    frameworkKey: row.frameworkKey,
    controlId: row.controlId,
    controlRef: row.controlRef,
    title: row.title,
    mappedItems: row.mappedItems.map((item) => ({
      id: item.id,
      itemKey: item.itemKey,
      areaKey: item.areaKey,
      templateKey: item.templateKey,
      title: item.title,
      result: item.result,
    })),
    derivedStatus: row.derivedStatus,
    overrideStatus: row.overrideStatus,
    overrideJustification: row.overrideJustification,
    overriddenBy: row.overriddenBy
      ? {
          id: row.overriddenBy.id,
          name: row.overriddenBy.name,
        }
      : null,
    effectiveStatus: row.effectiveStatus,
  };
}

function toAuditFrameworkControlsDto(
  fw: ComputedAuditFrameworkControls,
): AuditFrameworkControlsDto {
  return {
    id: fw.id,
    key: fw.key,
    name: fw.name,
    kind: fw.kind,
    version: fw.version,
    coverage: fw.coverage,
    controls: fw.controls.map(toAuditControlStatusDto),
  };
}

export async function getFrameworkWithControlsForOrg(
  orgId: string,
  frameworkId: string,
): Promise<FrameworkCatalogDetailDto> {
  await ensureSystemCatalogSeeded();
  const row = await getRepositories().templates.getFrameworkWithControls(orgId, frameworkId);
  return toFrameworkCatalogDetailDto(row);
}

export async function importFrameworkYamlForOrg(options: {
  readonly orgId: string;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: ImportFrameworkInput;
}): Promise<ImportedFrameworksDto> {
  await ensureSystemCatalogSeeded();

  const parsed = parseAndValidateFrameworkYaml(options.input.yaml);
  if (!parsed.ok) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: parsed.issues[0]?.message ?? 'Invalid compliance framework YAML',
      fields: parsed.fields,
    });
  }

  const createdRows = await getRepositories().templates.importOrgFrameworks(
    options.orgId,
    parsed.frameworks,
  );

  for (const fw of createdRows) {
    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actorUserId,
      action: ActivityAction.FRAMEWORK_IMPORTED,
      entityType: ActivityEntityType.FRAMEWORK,
      entityId: fw.id,
      clientIp: options.clientIp,
      meta: {
        key: fw.key,
        name: fw.name,
        kind: fw.kind,
        version: fw.version,
        controlCount: fw.controls.length,
      },
    });
  }

  return {
    frameworks: createdRows.map(toFrameworkCatalogDetailDto),
  };
}

export async function resolveAuditControlsPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant audit IDs always return 404 NOT_FOUND across all roles (NFR-2 & SPEC §11 #7)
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

export async function listAuditControlsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditControlsEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const permCtx = await resolveAuditControlsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'control.view', permCtx)) {
    throw new ForbiddenError();
  }

  const loaded = await getRepositories().audits.listControls(options.orgId, options.auditId);
  const computed = computeAuditComplianceControls(
    loaded.frameworks,
    loaded.items,
    loaded.controlStatuses,
  );
  const detailEnvelope = await buildAuditDetailEnvelope(
    options.orgId,
    loaded.audit,
    loaded.gateData,
  );

  return {
    auditId: loaded.audit.id,
    frameworks: computed.frameworks.map(toAuditFrameworkControlsDto),
    overallCoverage: computed.overallCoverage,
    gateSnapshot: detailEnvelope.gateSnapshot,
    readiness: detailEnvelope.readiness,
  };
}

export async function overrideAuditControlStatusForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly controlStatusId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: OverrideControlStatusInput;
}): Promise<OverrideAuditControlDto> {
  await ensureSystemCatalogSeeded();
  const permCtx = await resolveAuditControlsPermissionContextForOrg({
    orgId: options.orgId,
    auditId: options.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
  if (!can(options.actorRole, 'control.override', permCtx)) {
    throw new ForbiddenError();
  }

  const updated = await getRepositories().audits.overrideControlStatus(
    options.orgId,
    options.auditId,
    options.controlStatusId,
    {
      overrideStatus: options.input.overrideStatus,
      overrideJustification: options.input.overrideJustification ?? null,
      overriddenById: options.actorUserId,
    },
    { requireEditableAudit: true },
  );

  const computed = computeAuditComplianceControls(
    updated.frameworks,
    updated.items,
    updated.controlStatuses,
  );
  const frameworks = computed.frameworks.map(toAuditFrameworkControlsDto);
  const updatedDto = frameworks
    .flatMap((fw) => fw.controls)
    .find(
      (ctrl) =>
        ctrl.id === updated.updatedControlStatus.id ||
        ctrl.frameworkControlId === updated.updatedControlStatus.frameworkControlId,
    );
  if (!updatedDto) {
    throw new NotFoundError('Audit control status not found');
  }

  const detailEnvelope = await buildAuditDetailEnvelope(
    options.orgId,
    updated.audit,
    updated.gateData,
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.CONTROL_STATUS_OVERRIDDEN,
    entityType: ActivityEntityType.AUDIT_CONTROL_STATUS,
    entityId: updatedDto.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.audit.id,
      controlStatusId: updatedDto.id,
      frameworkControlId: updatedDto.frameworkControlId,
      controlRef: updatedDto.controlRef,
      derivedStatus: updatedDto.derivedStatus,
      overrideStatus: updatedDto.overrideStatus,
      overrideCleared: updatedDto.overrideStatus === null,
    },
  });

  return {
    control: updatedDto,
    auditId: updated.audit.id,
    frameworks,
    overallCoverage: computed.overallCoverage,
    gateSnapshot: detailEnvelope.gateSnapshot,
    readiness: detailEnvelope.readiness,
  };
}
