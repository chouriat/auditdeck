import 'server-only';

import { z } from 'zod';

import {
  ActivityAction,
  ActivityEntityType,
  AuthorizationInputSchema,
  can,
  ControlReferenceSchema,
  EventTriggerSchema,
  extractProfileEventTrigger,
  extractProfileFrameworkKeys,
  extractReferencedEvidenceIdsFromAuditInput,
  isAuditChecklistEditable,
  MAX_LIST_ITEMS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SINGLE_LINE_TEXT_LENGTH,
  normalizeWizardDetailsForProfile,
  resolveCustomItemTargetArea,
  resolveProfile,
  RiskLevelSchema,
  ScopeInputSchema,
  stripActivityMetaForensicDigests,
  TargetTypeSchema,
  TemplateContentSchema,
  validateAuditDetails,
  validateWizardAuditeeSelection,
  type AuditItemGuidance,
  type AuditListQuery,
  type AuditObjective,
  type AuditParty,
  type AuditProfilesConfig,
  type AuditStatus,
  type AuthorizationInput,
  type CreateAuditCommentInput,
  type CreateAuditInput,
  type CustomAuditItemInput,
  type FrameworkKind,
  type ItemResult,
  type PermissionContext,
  type ResolveAuditProfileInput,
  type ResolvedProfile,
  type Role,
  type ScopeInput,
  type TargetType,
  type TemplateContent,
  type UpdateAuditItemInput,
  type AuditCommentListQuery,
  type AuditActivityListQuery,
} from '@auditdeck/core';
import { getAuditProfiles, getRepositories, NotFoundError } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { ensureSystemCatalogSeeded } from './templates';

const StoredGuidanceSchema = z.object({
  why: z.string().max(MAX_LONG_TEXT_LENGTH),
  howToTest: z.array(z.string().max(MAX_LONG_TEXT_LENGTH)).max(MAX_LIST_ITEMS),
  passCriteria: z.string().max(MAX_LONG_TEXT_LENGTH),
  tools: z.array(z.string().max(MAX_SINGLE_LINE_TEXT_LENGTH)).max(MAX_LIST_ITEMS),
  references: z.array(z.string().max(MAX_SINGLE_LINE_TEXT_LENGTH)).max(MAX_LIST_ITEMS),
  defaultSeverity: RiskLevelSchema,
  appliesTo: z.array(TargetTypeSchema).max(MAX_LIST_ITEMS),
  remediationHint: z.string().max(MAX_LONG_TEXT_LENGTH),
  controls: z.array(ControlReferenceSchema).max(MAX_LIST_ITEMS).default([]),
  triggers: z.array(EventTriggerSchema).max(MAX_LIST_ITEMS).optional(),
});

export interface FrameworkCatalogSummaryDto {
  readonly id: string;
  readonly orgId: string | null;
  readonly isSystem: boolean;
  readonly key: string;
  readonly name: string;
  readonly kind: FrameworkKind;
  readonly version: number;
  readonly controlCount: number;
}

export interface WizardTemplateOptionDto {
  readonly id: string;
  readonly orgId: string | null;
  readonly isSystem: boolean;
  readonly key: string;
  readonly name: string;
  readonly description: string | null;
  readonly latestVersion: number;
  readonly versions: ReadonlyArray<{
    readonly id: string;
    readonly version: number;
    readonly locked: boolean;
    readonly content: TemplateContent;
  }>;
}

export interface AuditSummaryDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly lead: {
    readonly id: string;
    readonly name: string;
  };
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly targets: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  }>;
  readonly itemCount: number;
  readonly createdAt: string;
}

export interface AuditDetailDto extends AuditSummaryDto {
  readonly leadEmail: string;
  readonly partyDetails: Readonly<Record<string, unknown>>;
  readonly objectiveDetails: Readonly<Record<string, unknown>>;
  readonly scope: ScopeInput;
  readonly authorization: AuthorizationInput | null;
  readonly methodology: string | null;
  readonly toolsUsed: readonly string[];
  readonly templates: ReadonlyArray<{
    readonly templateVersionId: string;
    readonly templateId: string;
    readonly key: string;
    readonly name: string;
    readonly version: number;
    readonly sortOrder: number;
    readonly content: TemplateContent;
  }>;
  readonly frameworks: ReadonlyArray<{
    readonly id: string;
    readonly key: string;
    readonly name: string;
    readonly kind: FrameworkKind;
    readonly version: number;
  }>;
  readonly assignees: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly email: string;
  }>;
  readonly findingCount: number;
  readonly actionCount: number;
}

export interface AuditItemDto {
  readonly id: string;
  readonly auditId: string;
  readonly templateKey: string | null;
  readonly areaKey: string;
  readonly itemKey: string;
  readonly title: string;
  readonly guidance: AuditItemGuidance;
  readonly isCustom: boolean;
  readonly result: ItemResult;
  readonly notes: string | null;
  readonly testedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly testedAt: string | null;
  readonly sortOrder: number;
  readonly evidenceCount: number;
  readonly commentCount: number;
  readonly findingCount: number;
}

export interface AuditCommentDto {
  readonly id: string;
  readonly auditId: string;
  readonly auditItemId: string | null;
  readonly auditItem: {
    readonly id: string;
    readonly itemKey: string;
    readonly areaKey: string;
  } | null;
  readonly findingId: string | null;
  readonly finding: {
    readonly id: string;
    readonly code: string;
  } | null;
  readonly author: {
    readonly id: string;
    readonly name: string;
  };
  readonly body: string;
  readonly createdAt: string;
}

export interface AuditActivityEntryDto {
  readonly id: string;
  readonly action: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly actor: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly meta: Readonly<Record<string, unknown>>;
  readonly createdAt: string;
}

type AuditScopedPermissionAction =
  | 'audit.view'
  | 'item.view'
  | 'item.update'
  | 'item.createCustom'
  | 'comment.view'
  | 'comment.create';

function toPlainObject(raw: unknown): Readonly<Record<string, unknown>> {
  if (typeof raw === 'object' && raw !== null && !Array.isArray(raw)) {
    return raw as Readonly<Record<string, unknown>>;
  }
  return {};
}

function parseScopeOrFallback(raw: unknown): ScopeInput {
  const parsed = ScopeInputSchema.safeParse(raw);
  if (parsed.success) {
    return parsed.data;
  }
  return {
    inScope: ['(scope not specified)'],
    outOfScope: [],
  };
}

function parseAuthorizationOrNull(raw: unknown): AuthorizationInput | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  const parsed = AuthorizationInputSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

function parseGuidance(raw: unknown): AuditItemGuidance {
  const parsed = StoredGuidanceSchema.safeParse(raw);
  if (parsed.success) {
    return {
      why: parsed.data.why,
      howToTest: parsed.data.howToTest,
      passCriteria: parsed.data.passCriteria,
      tools: parsed.data.tools,
      references: parsed.data.references,
      defaultSeverity: parsed.data.defaultSeverity,
      appliesTo: parsed.data.appliesTo,
      remediationHint: parsed.data.remediationHint,
      controls: parsed.data.controls,
      ...(parsed.data.triggers !== undefined ? { triggers: parsed.data.triggers } : {}),
    };
  }
  return {
    why: '',
    howToTest: [],
    passCriteria: '',
    tools: [],
    references: [],
    defaultSeverity: 'MEDIUM',
    appliesTo: ['OTHER'],
    remediationHint: '',
    controls: [],
  };
}

function toAuditSummaryDto(row: {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly createdAt: Date;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly lead: {
    readonly id: string;
    readonly name: string;
  };
  readonly targets: ReadonlyArray<{
    readonly target: {
      readonly id: string;
      readonly name: string;
      readonly type: TargetType;
      readonly environment: string;
    };
  }>;
  readonly _count?: {
    readonly items: number;
  };
}): AuditSummaryDto {
  return {
    id: row.id,
    orgId: row.orgId,
    auditeeId: row.auditeeId,
    auditee: {
      id: row.auditee.id,
      name: row.auditee.name,
      isSelf: row.auditee.isSelf,
    },
    lead: {
      id: row.lead.id,
      name: row.lead.name,
    },
    title: row.title,
    status: row.status,
    party: row.party,
    objectives: [...row.objectives],
    targets: row.targets.map((entry) => ({
      id: entry.target.id,
      name: entry.target.name,
      type: entry.target.type,
      environment: entry.target.environment,
    })),
    itemCount: row._count?.items ?? 0,
    createdAt: row.createdAt.toISOString(),
  };
}

function resolveProfileForAuditDto(dto: {
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly auditee: { readonly name: string };
  readonly targets: ReadonlyArray<{ readonly name: string; readonly type: TargetType }>;
  readonly partyDetails: Readonly<Record<string, unknown>>;
  readonly objectiveDetails: Readonly<Record<string, unknown>>;
}): ResolvedProfile {
  const config = getAuditProfiles();
  const baseProfile = resolveProfile(config, dto.party, dto.objectives);
  const trigger = extractProfileEventTrigger(baseProfile, dto.partyDetails, dto.objectiveDetails);
  const frameworks = extractProfileFrameworkKeys(
    baseProfile,
    dto.partyDetails,
    dto.objectiveDetails,
  );

  return resolveProfile(config, dto.party, dto.objectives, {
    targets: dto.targets.map((t) => t.name),
    targetTypes: dto.targets.map((t) => t.type),
    auditee: dto.auditee.name,
    ...(frameworks.length > 0 ? { frameworks } : {}),
    ...(trigger !== undefined ? { trigger } : {}),
  });
}

function toAuditDetailDto(
  row: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>,
): AuditDetailDto {
  const summary = toAuditSummaryDto(row);
  return {
    ...summary,
    leadEmail: row.lead.email,
    partyDetails: toPlainObject(row.partyDetails),
    objectiveDetails: toPlainObject(row.objectiveDetails),
    scope: parseScopeOrFallback(row.scope),
    authorization: parseAuthorizationOrNull(row.authorization),
    methodology: row.methodology,
    toolsUsed: [...row.toolsUsed],
    templates: row.templates.map((entry) => ({
      templateVersionId: entry.templateVersion.id,
      templateId: entry.templateVersion.template.id,
      key: entry.templateVersion.template.key,
      name: entry.templateVersion.template.name,
      version: entry.templateVersion.version,
      sortOrder: entry.sortOrder,
      content: TemplateContentSchema.parse(entry.templateVersion.content),
    })),
    frameworks: row.frameworks.map((entry) => ({
      id: entry.framework.id,
      key: entry.framework.key,
      name: entry.framework.name,
      kind: entry.framework.kind,
      version: entry.framework.version,
    })),
    assignees: row.assignees.map((entry) => ({
      id: entry.user.id,
      name: entry.user.name,
      email: entry.user.email,
    })),
    findingCount: row._count.findings,
    actionCount: row._count.actions,
  };
}

function toAuditItemDto(row: {
  readonly id: string;
  readonly auditId: string;
  readonly templateKey: string | null;
  readonly areaKey: string;
  readonly itemKey: string;
  readonly title: string;
  readonly guidance: unknown;
  readonly isCustom: boolean;
  readonly result: ItemResult;
  readonly notes: string | null;
  readonly testedBy: { readonly id: string; readonly name: string } | null;
  readonly testedAt: Date | null;
  readonly sortOrder: number;
  readonly _count?: {
    readonly evidence: number;
    readonly comments: number;
    readonly findingItems: number;
  };
}): AuditItemDto {
  return {
    id: row.id,
    auditId: row.auditId,
    templateKey: row.templateKey,
    areaKey: row.areaKey,
    itemKey: row.itemKey,
    title: row.title,
    guidance: parseGuidance(row.guidance),
    isCustom: row.isCustom,
    result: row.result,
    notes: row.notes,
    testedBy: row.testedBy ? { id: row.testedBy.id, name: row.testedBy.name } : null,
    testedAt: row.testedAt ? row.testedAt.toISOString() : null,
    sortOrder: row.sortOrder,
    evidenceCount: row._count?.evidence ?? 0,
    commentCount: row._count?.comments ?? 0,
    findingCount: row._count?.findingItems ?? 0,
  };
}

function toAuditCommentDto(row: {
  readonly id: string;
  readonly auditId: string;
  readonly auditItemId: string | null;
  readonly auditItem?: {
    readonly id: string;
    readonly itemKey: string;
    readonly areaKey: string;
  } | null;
  readonly findingId: string | null;
  readonly finding?: {
    readonly id: string;
    readonly code: string;
  } | null;
  readonly author: {
    readonly id: string;
    readonly name: string;
  };
  readonly body: string;
  readonly createdAt: Date;
}): AuditCommentDto {
  return {
    id: row.id,
    auditId: row.auditId,
    auditItemId: row.auditItemId,
    auditItem: row.auditItem
      ? {
          id: row.auditItem.id,
          itemKey: row.auditItem.itemKey,
          areaKey: row.auditItem.areaKey,
        }
      : null,
    findingId: row.findingId,
    finding: row.finding
      ? {
          id: row.finding.id,
          code: row.finding.code,
        }
      : null,
    author: {
      id: row.author.id,
      name: row.author.name,
    },
    body: row.body,
    createdAt: row.createdAt.toISOString(),
  };
}

function toAuditActivityEntryDto(row: {
  readonly id: string;
  readonly action: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly actor: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly meta: unknown;
  readonly createdAt: Date;
}): AuditActivityEntryDto {
  return {
    id: row.id,
    action: row.action,
    entityType: row.entityType,
    entityId: row.entityId,
    actor: row.actor ? { id: row.actor.id, name: row.actor.name } : null,
    meta: stripActivityMetaForensicDigests(row.meta),
    createdAt: row.createdAt.toISOString(),
  };
}

export async function getAuditProfilesConfig(): Promise<{
  readonly config: AuditProfilesConfig;
}> {
  await ensureSystemCatalogSeeded();
  return {
    config: getAuditProfiles(),
  };
}

export async function resolveAuditProfileForWizard(
  input: ResolveAuditProfileInput,
): Promise<{ readonly profile: ResolvedProfile }> {
  await ensureSystemCatalogSeeded();
  const profile = resolveProfile(getAuditProfiles(), input.party, input.objectives, input.context);
  return { profile };
}

export async function listVisibleFrameworksForOrg(
  orgId: string,
): Promise<{ readonly frameworks: readonly FrameworkCatalogSummaryDto[] }> {
  await ensureSystemCatalogSeeded();
  const rows = await getRepositories().templates.listFrameworks(orgId);
  return {
    frameworks: rows.map((fw) => ({
      id: fw.id,
      orgId: fw.orgId,
      isSystem: fw.orgId === null,
      key: fw.key,
      name: fw.name,
      kind: fw.kind,
      version: fw.version,
      controlCount: fw._count.controls,
    })),
  };
}

export async function listWizardTemplatesForOrg(
  orgId: string,
): Promise<readonly WizardTemplateOptionDto[]> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();
  const summaries = await repos.templates.list(orgId);
  const fullTemplates = await Promise.all(
    summaries.map((tpl) => repos.templates.getById(orgId, tpl.id)),
  );

  const sorted = [...fullTemplates].sort((a, b) => {
    const aIsSystem = a.orgId === null;
    const bIsSystem = b.orgId === null;
    if (aIsSystem !== bIsSystem) {
      return aIsSystem ? 1 : -1;
    }
    return a.name.localeCompare(b.name);
  });

  return sorted
    .filter((tpl) => tpl.versions.length > 0)
    .map((tpl) => {
      const isSystem = tpl.orgId === null;
      const orderedVersions = [...tpl.versions].sort((a, b) => b.version - a.version);
      return {
        id: tpl.id,
        orgId: tpl.orgId,
        isSystem,
        key: tpl.key,
        name: tpl.name,
        description: tpl.description,
        latestVersion: orderedVersions[0]!.version,
        versions: orderedVersions.map((ver) => ({
          id: ver.id,
          version: ver.version,
          locked: isSystem ? true : ver.locked,
          content: TemplateContentSchema.parse(ver.content),
        })),
      };
    });
}

export async function listAuditsForOrg(options: {
  readonly orgId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly query?: AuditListQuery;
}): Promise<{ readonly audits: readonly AuditSummaryDto[] }> {
  const rows = await getRepositories().audits.list(options.orgId, {
    ...(options.query?.status !== undefined ? { status: options.query.status } : {}),
    ...(options.query?.party !== undefined ? { party: options.query.party } : {}),
    ...(options.query?.objective !== undefined ? { objective: options.query.objective } : {}),
    ...(options.query?.auditeeId !== undefined ? { auditeeId: options.query.auditeeId } : {}),
    ...(options.actorRole === 'AUDITOR' ? { assigneeUserId: options.actorUserId } : {}),
  });

  return {
    audits: rows.map(toAuditSummaryDto),
  };
}

export async function resolveAuditPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly action: AuditScopedPermissionAction;
}): Promise<PermissionContext> {
  if (!can(options.actorRole, options.action, { isAssignedToAudit: true })) {
    return {};
  }

  // Org-scoped load first so cross-tenant IDs throw `NotFoundError` -> HTTP 404 (NFR-2)
  const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);
  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

async function loadAuthorizedAuditRow(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly action: AuditScopedPermissionAction;
}) {
  // Fast role gate for external roles that never have `audit.view` / `item.view` / `item.update`
  if (!can(options.actorRole, options.action, { isAssignedToAudit: true })) {
    throw new ForbiddenError();
  }

  // Org-scoped load first so cross-tenant IDs always return 404 NOT_FOUND (NFR-2)
  const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);
  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );

  if (!can(options.actorRole, options.action, { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  return auditRow;
}

export async function getAuditDetailForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{ readonly audit: AuditDetailDto; readonly profile: ResolvedProfile }> {
  await ensureSystemCatalogSeeded();
  const auditRow = await loadAuthorizedAuditRow({
    ...options,
    action: 'audit.view',
  });
  const dto = toAuditDetailDto(auditRow);
  const profile = resolveProfileForAuditDto(dto);
  return {
    audit: dto,
    profile,
  };
}

export async function getAuditDetailOrNullForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{ readonly audit: AuditDetailDto; readonly profile: ResolvedProfile } | null> {
  try {
    return await getAuditDetailForOrg(options);
  } catch (err) {
    if (err instanceof NotFoundError || err instanceof ForbiddenError) {
      return null;
    }
    throw err;
  }
}

export async function listAuditItemsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{ readonly items: readonly AuditItemDto[] }> {
  const auditRow = await loadAuthorizedAuditRow({
    ...options,
    action: 'item.view',
  });
  const rows = await getRepositories().items.listByAudit(options.orgId, auditRow.id);
  return {
    items: rows.map(toAuditItemDto),
  };
}

export async function updateAuditItemForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly itemId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateAuditItemInput;
}): Promise<{ readonly item: AuditItemDto }> {
  const auditRow = await loadAuthorizedAuditRow({
    orgId: options.orgId,
    auditId: options.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    action: 'item.update',
  });

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot update checklist items while audit is ${auditRow.status}`,
    });
  }

  const repos = getRepositories();
  const existingItem = await repos.items.getById(options.orgId, options.itemId);
  if (existingItem.auditId !== auditRow.id) {
    throw new NotFoundError('Audit item not found');
  }

  const hasResultPatch = options.input.result !== undefined;
  const hasNotesPatch = options.input.notes !== undefined;

  const updated = await repos.items.updateResult(options.orgId, existingItem.id, {
    auditId: auditRow.id,
    ...(hasResultPatch
      ? {
          result: options.input.result!,
          testedById: options.input.result === 'NOT_STARTED' ? null : options.actorUserId,
          testedAt: options.input.result === 'NOT_STARTED' ? null : new Date(),
        }
      : {}),
    ...(hasNotesPatch ? { notes: options.input.notes ?? null } : {}),
  });

  const updatedFields: string[] = [];
  if (hasResultPatch) {
    updatedFields.push('result');
  }
  if (hasNotesPatch) {
    updatedFields.push('notes');
  }

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ITEM_RESULT_UPDATED,
    entityType: ActivityEntityType.AUDIT_ITEM,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      itemKey: updated.itemKey,
      areaKey: updated.areaKey,
      updatedFields,
      ...(hasResultPatch
        ? {
            previousResult: existingItem.result,
            result: updated.result,
          }
        : {}),
      ...(hasNotesPatch
        ? {
            notesCleared: updated.notes === null || updated.notes.length === 0,
          }
        : {}),
    },
  });

  return {
    item: toAuditItemDto(updated),
  };
}

export async function createCustomAuditItemForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CustomAuditItemInput;
}): Promise<{ readonly item: AuditItemDto }> {
  await ensureSystemCatalogSeeded();
  const auditRow = await loadAuthorizedAuditRow({
    orgId: options.orgId,
    auditId: options.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    action: 'item.createCustom',
  });

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot add custom checklist items while audit is ${auditRow.status}`,
    });
  }

  const attachedTemplates = auditRow.templates.map((entry) =>
    TemplateContentSchema.parse(entry.templateVersion.content),
  );
  const resolvedArea = resolveCustomItemTargetArea(attachedTemplates, {
    templateKey: options.input.templateKey,
    areaKey: options.input.areaKey,
  });
  if (!resolvedArea.ok) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: resolvedArea.message,
      fields: {
        [resolvedArea.field]: resolvedArea.message,
      },
    });
  }

  const repos = getRepositories();
  if (options.input.controls.length > 0) {
    const validControlRefs = await repos.templates.listVisibleControlRefs(options.orgId);
    const unknownRef = options.input.controls.find((ref) => !validControlRefs.has(ref));
    if (unknownRef) {
      const msg = `Framework control reference "${unknownRef}" is not in the visible catalog`;
      throw new ApiError({
        code: 'VALIDATION_ERROR',
        status: 422,
        message: msg,
        fields: {
          controls: msg,
        },
      });
    }
  }

  const created = await repos.items.createCustom(
    options.orgId,
    auditRow.id,
    {
      ...options.input,
      templateKey: resolvedArea.templateKey,
      areaKey: resolvedArea.areaKey,
    },
    { requireEditableAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.ITEM_CUSTOM_CREATED,
    entityType: ActivityEntityType.AUDIT_ITEM,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      itemKey: created.itemKey,
      areaKey: created.areaKey,
      templateKey: created.templateKey,
    },
  });

  return {
    item: toAuditItemDto(created),
  };
}

export async function listAuditCommentsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly query?: AuditCommentListQuery;
}): Promise<{ readonly comments: readonly AuditCommentDto[] }> {
  const auditRow = await loadAuthorizedAuditRow({
    orgId: options.orgId,
    auditId: options.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    action: 'comment.view',
  });

  const repos = getRepositories();
  if (options.query?.auditItemId !== undefined) {
    const item = await repos.items.getById(options.orgId, options.query.auditItemId);
    if (item.auditId !== auditRow.id) {
      throw new NotFoundError('Audit item not found');
    }
  }

  const rows = await repos.audits.listComments(options.orgId, auditRow.id, {
    ...(options.query?.auditItemId !== undefined ? { auditItemId: options.query.auditItemId } : {}),
    ...(options.query?.findingId !== undefined ? { findingId: options.query.findingId } : {}),
  });

  return {
    comments: rows.map(toAuditCommentDto),
  };
}

export async function createAuditCommentForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateAuditCommentInput;
}): Promise<{ readonly comment: AuditCommentDto }> {
  const auditRow = await loadAuthorizedAuditRow({
    orgId: options.orgId,
    auditId: options.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    action: 'comment.create',
  });

  if (auditRow.status === 'ARCHIVED') {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: 'Cannot post comments on an ARCHIVED audit',
    });
  }

  const created = await getRepositories().audits.createComment(
    options.orgId,
    auditRow.id,
    {
      authorId: options.actorUserId,
      body: options.input.body,
      ...(options.input.auditItemId !== undefined
        ? { auditItemId: options.input.auditItemId }
        : {}),
      ...(options.input.findingId !== undefined ? { findingId: options.input.findingId } : {}),
    },
    { disallowArchived: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.COMMENT_CREATED,
    entityType: ActivityEntityType.COMMENT,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      ...(created.auditItem
        ? {
            auditItemId: created.auditItem.id,
            itemKey: created.auditItem.itemKey,
            areaKey: created.auditItem.areaKey,
          }
        : {}),
      ...(created.finding
        ? {
            findingId: created.finding.id,
            findingCode: created.finding.code,
          }
        : {}),
    },
  });

  return {
    comment: toAuditCommentDto(created),
  };
}

export async function listAuditActivityForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly query?: AuditActivityListQuery;
}): Promise<{ readonly entries: readonly AuditActivityEntryDto[] }> {
  const auditRow = await loadAuthorizedAuditRow({
    orgId: options.orgId,
    auditId: options.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    action: 'audit.view',
  });

  const rows = await getRepositories().activity.list(options.orgId, {
    auditId: auditRow.id,
    limit: options.query?.limit ?? 100,
  });

  return {
    entries: rows.map(toAuditActivityEntryDto),
  };
}

export async function createAuditForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly input: CreateAuditInput;
}): Promise<{ readonly audit: AuditDetailDto; readonly profile: ResolvedProfile }> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();
  const config = getAuditProfiles();
  const baseProfile = resolveProfile(config, options.input.party, options.input.objectives);

  // 1. Verify auditee belongs to orgId (`404`) and matches profile `auditeeIsSelf` (`422`)
  const auditeeRow = await repos.targets.getAuditeeById(options.orgId, options.input.auditeeId);
  const auditeeSelectionError = validateWizardAuditeeSelection(baseProfile, auditeeRow);
  if (auditeeSelectionError !== null) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: auditeeSelectionError,
      fields: {
        auditeeId: auditeeSelectionError,
      },
    });
  }

  // 2. Normalize and validate partyDetails & objectiveDetails against the resolved profile
  const normalizedDetails = normalizeWizardDetailsForProfile(
    baseProfile,
    auditeeRow.id,
    options.input.partyDetails,
    options.input.objectiveDetails,
  );
  const detailsValidation = validateAuditDetails(
    baseProfile,
    normalizedDetails.partyDetails,
    normalizedDetails.objectiveDetails,
  );

  const combinedFieldErrors: Record<string, string> = {
    ...normalizedDetails.mismatchFieldErrors,
    ...detailsValidation.fieldErrors,
  };
  const errorKeys = Object.keys(combinedFieldErrors);
  if (errorKeys.length > 0) {
    const firstKey = errorKeys[0]!;
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: combinedFieldErrors[firstKey] ?? 'Audit profile details validation failed',
      fields: combinedFieldErrors,
    });
  }

  // 3. Verify targets exist in orgId (`404`) and gather target names/types for title formatting
  const uniqueTargetIds = [...new Set(options.input.targetIds.map((id) => id.trim()))];
  const targetRows = await Promise.all(
    uniqueTargetIds.map((targetId) => repos.targets.getById(options.orgId, targetId)),
  );
  if (targetRows.some((t) => t.auditeeId !== auditeeRow.id)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'All audit targets must belong to the selected auditee',
      fields: {
        targetIds: 'All audit targets must belong to the selected auditee',
      },
    });
  }

  const trigger = extractProfileEventTrigger(
    baseProfile,
    normalizedDetails.partyDetails,
    normalizedDetails.objectiveDetails,
  );
  const frameworkKeys = extractProfileFrameworkKeys(
    baseProfile,
    normalizedDetails.partyDetails,
    normalizedDetails.objectiveDetails,
  );
  const verifyEvidenceIds = extractReferencedEvidenceIdsFromAuditInput({
    profile: baseProfile,
    partyDetails: normalizedDetails.partyDetails,
    objectiveDetails: normalizedDetails.objectiveDetails,
    authorization: options.input.authorization,
  });

  const resolvedProfile = resolveProfile(config, options.input.party, options.input.objectives, {
    targets: targetRows.map((t) => t.name),
    targetTypes: targetRows.map((t) => t.type),
    auditee: auditeeRow.name,
    ...(frameworkKeys.length > 0 ? { frameworks: frameworkKeys } : {}),
    ...(trigger !== undefined ? { trigger } : {}),
  });

  const resolvedTitle = options.input.title?.trim() || resolvedProfile.reportTitle;

  // 4. Create audit inside org-scoped transaction (row-locking Target FOR SHARE and
  // TemplateVersion FOR UPDATE OF tv, setting locked = true, and generating AuditItems
  // directly from the locked TemplateVersion content).
  const created = await repos.audits.create(options.orgId, {
    auditeeId: auditeeRow.id,
    title: resolvedTitle,
    leadId: options.actorId,
    party: options.input.party,
    objectives: options.input.objectives,
    partyDetails: normalizedDetails.partyDetails,
    objectiveDetails: normalizedDetails.objectiveDetails,
    scope: options.input.scope,
    ...(options.input.authorization !== undefined
      ? { authorization: options.input.authorization }
      : {}),
    methodology: options.input.methodology ?? null,
    toolsUsed: options.input.toolsUsed,
    targetIds: uniqueTargetIds,
    templateVersionIds: options.input.templateVersionIds,
    frameworkKeys,
    verifyEvidenceIds,
    generateItemsFromTemplates: {
      ...(trigger !== undefined ? { trigger } : {}),
    },
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.AUDIT_CREATED,
    entityType: ActivityEntityType.AUDIT,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      party: created.party,
      objectives: created.objectives,
      auditeeId: created.auditeeId,
      itemCount: created._count.items,
    },
  });

  return {
    audit: toAuditDetailDto(created),
    profile: resolvedProfile,
  };
}
