import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  exportTemplateToYaml,
  parseAndValidateTemplateYaml,
  summarizeTemplateContent,
  TemplateContentSchema,
  toTemplateContentFromVersionInput,
  type AuditObjective,
  type AuditParty,
  type CloneTemplateInput,
  type TemplateContent,
  type TemplateListQuery,
  type TemplateVersionInput,
} from '@auditdeck/core';
import { ConflictError, getRepositories, NotFoundError, seedDatabase } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError } from '../errors';

export interface TemplateVersionSummaryDto {
  readonly id: string;
  readonly version: number;
  readonly locked: boolean;
  readonly createdAt: string;
}

export interface TemplateSummaryDto {
  readonly id: string;
  readonly orgId: string | null;
  readonly isSystem: boolean;
  readonly key: string;
  readonly name: string;
  readonly description: string | null;
  readonly latestVersion: number;
  readonly objectives: readonly AuditObjective[];
  readonly recommendedParties: readonly AuditParty[];
  readonly areaCount: number;
  readonly itemCount: number;
  readonly versions: readonly TemplateVersionSummaryDto[];
  readonly createdAt: string;
}

export interface TemplateVersionDetailDto {
  readonly id: string;
  readonly templateId: string;
  readonly version: number;
  readonly locked: boolean;
  readonly content: TemplateContent;
  readonly createdAt: string;
}

export interface TemplateDetailDto {
  readonly template: TemplateSummaryDto;
  readonly activeVersion: TemplateVersionDetailDto;
}

export interface TemplateVersionEnvelopeDto {
  readonly template: TemplateSummaryDto;
  readonly version: TemplateVersionDetailDto;
}

export interface FrameworkSummaryChipDto {
  readonly id: string;
  readonly key: string;
  readonly name: string;
  readonly version: number;
  readonly isSystem: boolean;
  readonly controlCount: number;
}

let systemCatalogSeedPromise: Promise<void> | null = null;

/**
 * Idempotently seeds all system templates (`content/templates/*.yaml`), the system framework
 * catalog (`content/frameworks.yaml`), and validates/caches `content/audit-profiles.yaml` once per
 * server process without seeding development demo tenants (SPEC FR-20 & PLAN 2.2).
 */
export async function ensureSystemCatalogSeeded(): Promise<void> {
  if (!systemCatalogSeedPromise) {
    systemCatalogSeedPromise = seedDatabase({ includeDevDemo: false })
      .then(() => undefined)
      .catch((err) => {
        systemCatalogSeedPromise = null;
        throw err;
      });
  }
  return systemCatalogSeedPromise;
}

export function resetSystemCatalogSeedForTesting(): void {
  systemCatalogSeedPromise = null;
}

function toTemplateSummaryDto(row: {
  readonly id: string;
  readonly orgId: string | null;
  readonly key: string;
  readonly name: string;
  readonly description: string | null;
  readonly createdAt: Date;
  readonly versions: ReadonlyArray<{
    readonly id: string;
    readonly version: number;
    readonly locked: boolean;
    readonly createdAt: Date;
    readonly content?: unknown;
  }>;
  readonly latestContent?: TemplateContent | null;
}): TemplateSummaryDto {
  const isSystem = row.orgId === null;
  const orderedVersions = [...row.versions].sort((a, b) => b.version - a.version);
  const latestRow = orderedVersions[0];

  let latestContent: TemplateContent | null = row.latestContent ?? null;
  if (latestContent === null && latestRow?.content !== undefined) {
    const parsed = TemplateContentSchema.safeParse(latestRow.content);
    if (parsed.success) {
      latestContent = parsed.data;
    }
  }

  const summary = latestContent !== null ? summarizeTemplateContent(latestContent) : null;

  return {
    id: row.id,
    orgId: row.orgId,
    isSystem,
    key: row.key,
    name: row.name,
    description: row.description,
    latestVersion: latestRow?.version ?? 1,
    objectives: summary?.objectives ?? [],
    recommendedParties: summary?.recommendedParties ?? [],
    areaCount: summary?.areaCount ?? 0,
    itemCount: summary?.itemCount ?? 0,
    versions: orderedVersions.map((ver) => ({
      id: ver.id,
      version: ver.version,
      // System template versions are always read-only across all tenants and never expose
      // cross-tenant audit usage state.
      locked: isSystem ? true : ver.locked,
      createdAt: ver.createdAt.toISOString(),
    })),
    createdAt: row.createdAt.toISOString(),
  };
}

function toTemplateVersionDetailDto(
  row: {
    readonly id: string;
    readonly templateId: string;
    readonly version: number;
    readonly locked: boolean;
    readonly content: unknown;
    readonly createdAt: Date;
  },
  isSystem: boolean,
): TemplateVersionDetailDto {
  return {
    id: row.id,
    templateId: row.templateId,
    version: row.version,
    locked: isSystem ? true : row.locked,
    content: TemplateContentSchema.parse(row.content),
    createdAt: row.createdAt.toISOString(),
  };
}

function parsePositiveVersionParam(rawVersion: number | string): number {
  const numeric = typeof rawVersion === 'number' ? rawVersion : Number(rawVersion);
  if (!Number.isInteger(numeric) || numeric < 1) {
    throw new NotFoundError('Template version not found');
  }
  return numeric;
}

export async function listTemplatesForOrg(
  orgId: string,
  query?: TemplateListQuery,
): Promise<{ readonly templates: readonly TemplateSummaryDto[] }> {
  await ensureSystemCatalogSeeded();
  const rows = await getRepositories().templates.listWithLatestContent(orgId, {
    ...(query?.includeSystem !== undefined ? { includeSystem: query.includeSystem } : {}),
  });

  const sorted = [...rows].sort((a, b) => {
    const aIsSystem = a.orgId === null;
    const bIsSystem = b.orgId === null;
    if (aIsSystem !== bIsSystem) {
      return aIsSystem ? 1 : -1;
    }
    return a.name.localeCompare(b.name);
  });

  return {
    templates: sorted.map(toTemplateSummaryDto),
  };
}

export async function listVisibleFrameworkCatalogSummaryForOrg(
  orgId: string,
): Promise<readonly FrameworkSummaryChipDto[]> {
  await ensureSystemCatalogSeeded();
  const rows = await getRepositories().templates.listFrameworks(orgId);
  return rows.map((fw) => ({
    id: fw.id,
    key: fw.key,
    name: fw.name,
    version: fw.version,
    isSystem: fw.orgId === null,
    controlCount: fw._count.controls,
  }));
}

export async function getTemplateDetailForOrg(
  orgId: string,
  templateId: string,
  requestedVersion?: number,
): Promise<TemplateDetailDto> {
  await ensureSystemCatalogSeeded();
  const templateRow = await getRepositories().templates.getById(orgId, templateId);
  const isSystem = templateRow.orgId === null;
  const orderedVersions = [...templateRow.versions].sort((a, b) => b.version - a.version);

  const selectedVersionRow =
    requestedVersion !== undefined
      ? orderedVersions.find((ver) => ver.version === requestedVersion)
      : orderedVersions[0];

  if (!selectedVersionRow) {
    throw new NotFoundError('Template version not found');
  }

  return {
    template: toTemplateSummaryDto(templateRow),
    activeVersion: toTemplateVersionDetailDto(selectedVersionRow, isSystem),
  };
}

export async function getTemplateDetailOrNullForOrg(
  orgId: string,
  templateId: string,
  requestedVersion?: number,
): Promise<TemplateDetailDto | null> {
  try {
    return await getTemplateDetailForOrg(orgId, templateId, requestedVersion);
  } catch (err) {
    if (err instanceof NotFoundError) {
      return null;
    }
    throw err;
  }
}

export async function getTemplateVersionForOrg(
  orgId: string,
  templateId: string,
  rawVersion: number | string,
): Promise<TemplateVersionEnvelopeDto> {
  const versionNumber = parsePositiveVersionParam(rawVersion);
  const detail = await getTemplateDetailForOrg(orgId, templateId, versionNumber);
  return {
    template: detail.template,
    version: detail.activeVersion,
  };
}

export async function cloneTemplateForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly sourceTemplateId: string;
  readonly input?: CloneTemplateInput;
}): Promise<TemplateVersionEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const cloned = await getRepositories().templates.cloneToOrg(
    options.orgId,
    options.sourceTemplateId,
    {
      ...(options.input?.key !== undefined ? { key: options.input.key } : {}),
      ...(options.input?.name !== undefined ? { name: options.input.name } : {}),
    },
  );
  const initialVersion = cloned.versions[0]!;

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.TEMPLATE_CLONED,
    entityType: ActivityEntityType.TEMPLATE,
    entityId: cloned.id,
    clientIp: options.clientIp,
    meta: {
      sourceTemplateId: options.sourceTemplateId,
      key: cloned.key,
      version: initialVersion.version,
    },
  });

  return {
    template: toTemplateSummaryDto(cloned),
    version: toTemplateVersionDetailDto(initialVersion, false),
  };
}

export async function saveNewTemplateVersionForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly templateId: string;
  readonly input: TemplateVersionInput;
}): Promise<TemplateVersionEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();
  const existing = await repos.templates.getById(options.orgId, options.templateId);
  if (existing.orgId === null) {
    throw new ConflictError('System templates cannot be modified directly; clone to org first');
  }

  const nextVersionNumber = (existing.versions[0]?.version ?? 0) + 1;
  const content = toTemplateContentFromVersionInput(options.input, existing.key, nextVersionNumber);
  const createdVersion = await repos.templates.saveNewVersion(options.orgId, existing.id, content);
  const reloaded = await repos.templates.getById(options.orgId, existing.id);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.TEMPLATE_VERSION_CREATED,
    entityType: ActivityEntityType.TEMPLATE,
    entityId: reloaded.id,
    clientIp: options.clientIp,
    meta: {
      key: reloaded.key,
      version: createdVersion.version,
    },
  });

  return {
    template: toTemplateSummaryDto(reloaded),
    version: toTemplateVersionDetailDto(createdVersion, false),
  };
}

export async function updateTemplateVersionForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly templateId: string;
  readonly rawVersion: number | string;
  readonly input: TemplateVersionInput;
}): Promise<TemplateVersionEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const versionNumber = parsePositiveVersionParam(options.rawVersion);
  const repos = getRepositories();
  const versionRow = await repos.templates.getVersion(
    options.orgId,
    options.templateId,
    versionNumber,
  );
  if (versionRow.template.orgId === null) {
    throw new ConflictError('System template versions cannot be edited');
  }
  if (versionRow.locked) {
    throw new ConflictError('Template version is locked because it is used by an audit');
  }

  const content = toTemplateContentFromVersionInput(
    options.input,
    versionRow.template.key,
    versionRow.version,
  );
  const updatedVersion = await repos.templates.updateUnlockedVersion(
    options.orgId,
    versionRow.id,
    content,
  );
  const reloaded = await repos.templates.getById(options.orgId, versionRow.template.id);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.TEMPLATE_VERSION_UPDATED,
    entityType: ActivityEntityType.TEMPLATE,
    entityId: reloaded.id,
    clientIp: options.clientIp,
    meta: {
      key: reloaded.key,
      version: updatedVersion.version,
    },
  });

  return {
    template: toTemplateSummaryDto(reloaded),
    version: toTemplateVersionDetailDto(updatedVersion, false),
  };
}

export async function importTemplateYamlForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly yaml: string;
}): Promise<TemplateVersionEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();

  const [validControlRefs, visibleTemplates, existingItemKeyOwners] = await Promise.all([
    repos.templates.listVisibleControlRefs(options.orgId),
    repos.templates.list(options.orgId),
    repos.templates.listVisibleItemKeyOwners(options.orgId),
  ]);

  // 1. Validate YAML syntax, TemplateContentSchema, and framework control references first
  const initialValidation = parseAndValidateTemplateYaml(options.yaml, {
    validControlRefs,
  });
  if (!initialValidation.ok) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: initialValidation.issues[0]?.message ?? 'Template YAML validation failed',
      fields: initialValidation.fields,
    });
  }

  // 2. Reject colliding template key with 409 CONFLICT before item-key collision checks
  const collidingTemplate = visibleTemplates.find(
    (tpl) => tpl.key === initialValidation.content.key,
  );
  if (collidingTemplate) {
    throw new ConflictError(
      collidingTemplate.orgId === null
        ? `Template key "${initialValidation.content.key}" is reserved by a system template`
        : `Template key "${initialValidation.content.key}" already exists in organization`,
    );
  }

  // 3. Enforce global item-key uniqueness across visible templates with YAML line coordinates (FR-93 & SPEC §8.1)
  const fullValidation = parseAndValidateTemplateYaml(options.yaml, {
    validControlRefs,
    existingItemKeyOwners,
  });
  if (!fullValidation.ok) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: fullValidation.issues[0]?.message ?? 'Template YAML validation failed',
      fields: fullValidation.fields,
    });
  }

  // 4. Persist inside org-scoped transaction (re-verifying key & item uniqueness transactionally)
  const created = await repos.templates.createOrgTemplate(options.orgId, fullValidation.content, {
    enforceGlobalItemKeyUniqueness: true,
  });
  const createdVersion = created.versions[0]!;

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.TEMPLATE_IMPORTED,
    entityType: ActivityEntityType.TEMPLATE,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      key: created.key,
      version: createdVersion.version,
    },
  });

  return {
    template: toTemplateSummaryDto(created),
    version: toTemplateVersionDetailDto(createdVersion, false),
  };
}

export async function exportTemplateYamlForOrg(options: {
  readonly orgId: string;
  readonly templateId: string;
  readonly requestedVersion?: number;
}): Promise<{
  readonly yaml: string;
  readonly fileName: string;
  readonly template: TemplateSummaryDto;
  readonly version: TemplateVersionDetailDto;
}> {
  const detail = await getTemplateDetailForOrg(
    options.orgId,
    options.templateId,
    options.requestedVersion,
  );
  const yaml = exportTemplateToYaml(detail.activeVersion.content);
  const safeKey = detail.template.key.replace(/[^a-z0-9-]/gi, '-');
  const fileName = `${safeKey}-v${detail.activeVersion.version}.yaml`;

  return {
    yaml,
    fileName,
    template: detail.template,
    version: detail.activeVersion,
  };
}
