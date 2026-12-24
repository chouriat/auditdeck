import 'server-only';

import { z } from 'zod';

import {
  ActivityAction,
  ActivityEntityType,
  AuditObjectiveValues,
  AuditOpinionRecordSchema,
  AUDITOR_EXECUTION_ROLES,
  AuthorizationInputSchema,
  can,
  canTransition,
  changedEngagementTerms,
  clearRulesOfEngagementSignature,
  ContactPersonSchema,
  ControlReferenceSchema,
  doesProfileIncludeOpinion,
  doesProfileRequireSignedRulesOfEngagement,
  evaluatePublishGate,
  EventTriggerSchema,
  extractProfileEventTrigger,
  extractProfileFrameworkKeys,
  extractReferencedEvidenceIdsFromAuditInput,
  extractRulesOfEngagementFromDetails,
  isAuditChecklistEditable,
  isRulesOfEngagementSigned,
  MAX_LIST_ITEMS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SINGLE_LINE_TEXT_LENGTH,
  normalizeWizardDetailsForProfile,
  publishBlockers,
  resolveCustomItemTargetArea,
  resolveProfile,
  RiskLevelSchema,
  ScopeInputSchema,
  stripActivityMetaForensicDigests,
  TargetIdentifiersSchema,
  TargetTypeSchema,
  TemplateContentSchema,
  toDraftValidationProfile,
  validateAuditDetails,
  validateWizardAuditeeSelection,
  type AssignAuditInput,
  type AuditActivityListQuery,
  type AuditCommentListQuery,
  type AuditItemGuidance,
  type AuditListQuery,
  type AuditObjective,
  type AuditOpinionRecord,
  type AuditParty,
  type AuditProfilesConfig,
  type AuditStatus,
  type AuthorizationInput,
  type CreateAuditCommentInput,
  type CreateAuditInput,
  type CustomAuditItemInput,
  type FrameworkKind,
  type GateControlStatusInput,
  type GateFindingInput,
  type GateRetestItemInput,
  type GateRiskEntryInput,
  type GateSeCampaignInput,
  type ItemResult,
  type PermissionContext,
  type ProposedRulesOfEngagementHtmlInput,
  type PublishGateData,
  type PublishReadiness,
  type RecordAuditOpinionInput,
  type ResolveAuditProfileInput,
  type ResolvedProfile,
  type Role,
  type ScheduledAuditKind,
  type ScopeInput,
  type TargetType,
  type TemplateContent,
  type TransitionAuditInput,
  type UpdateAuditInput,
  type UpdateAuditItemInput,
} from '@auditdeck/core';
import { getAuditProfiles, getRepositories, NotFoundError } from '@auditdeck/db';
import { toRulesOfEngagementHtml } from '@auditdeck/report';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { ensureInitialSnapshotOnStatusPublishForOrg } from './reports';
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

export interface AuditFollowUpOriginDto {
  readonly followUpId: string;
  readonly kind: ScheduledAuditKind;
  readonly sourceAuditId: string | null;
  readonly sourceAuditTitle: string | null;
  readonly priorFailedItemKeys: readonly string[];
}

export interface AuditDetailDto extends AuditSummaryDto {
  readonly leadEmail: string;
  readonly partyDetails: Readonly<Record<string, unknown>>;
  readonly objectiveDetails: Readonly<Record<string, unknown>>;
  readonly opinion: AuditOpinionRecord | null;
  readonly opinionDecidedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly scope: ScopeInput;
  readonly authorization: AuthorizationInput | null;
  readonly methodology: string | null;
  readonly toolsUsed: readonly string[];
  readonly startedAt: string | null;
  readonly publishedAt: string | null;
  readonly closedAt: string | null;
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
  readonly followUpOrigin: AuditFollowUpOriginDto | null;
}

export interface AuditGateSnapshotDto {
  readonly findings: readonly GateFindingInput[];
  readonly controlStatuses: readonly GateControlStatusInput[];
  readonly riskEntries: readonly GateRiskEntryInput[];
  readonly seCampaigns: readonly GateSeCampaignInput[];
  readonly retestItems?: readonly GateRetestItemInput[];
  readonly summaryOverviewIsAiDraft?: boolean;
  readonly hasReviewedSummaryOverview?: boolean;
}

export interface AuditDetailEnvelopeDto {
  readonly audit: AuditDetailDto;
  readonly profile: ResolvedProfile;
  readonly readiness: PublishReadiness;
  readonly gateSnapshot: AuditGateSnapshotDto;
}

export interface AssignableMemberDto {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
  readonly role: Role;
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
  | 'audit.update'
  | 'audit.transition'
  | 'item.view'
  | 'item.update'
  | 'item.createCustom'
  | 'comment.view'
  | 'comment.create'
  | 'scan.view'
  | 'scan.start';

function toPlainObject(raw: unknown): Readonly<Record<string, unknown>> {
  if (typeof raw === 'object' && raw !== null && !Array.isArray(raw)) {
    return raw as Readonly<Record<string, unknown>>;
  }
  return {};
}

function stripNullEntries(raw: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (value !== null && value !== undefined) {
      cleaned[key] = value;
    }
  }
  return cleaned;
}

function mergeDetailPatch(
  existing: Readonly<Record<string, unknown>>,
  patch: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...existing };
  for (const [key, value] of Object.entries(patch)) {
    if (value === null || value === undefined) {
      delete merged[key];
    } else if (typeof value === 'object' && !Array.isArray(value)) {
      const prevNested =
        Object.hasOwn(existing, key) &&
        typeof existing[key] === 'object' &&
        existing[key] !== null &&
        !Array.isArray(existing[key])
          ? (existing[key] as Readonly<Record<string, unknown>>)
          : {};
      merged[key] = mergeDetailPatch(prevNested, value as Readonly<Record<string, unknown>>);
    } else {
      merged[key] = value;
    }
  }
  return merged;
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

function parseOpinionOrNull(raw: unknown): AuditOpinionRecord | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  const parsed = AuditOpinionRecordSchema.safeParse(raw);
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
  opinionDecidedByOverride?: { readonly id: string; readonly name: string } | null,
): AuditDetailDto {
  const summary = toAuditSummaryDto(row);
  const parsedOpinion = parseOpinionOrNull(row.opinion);
  const decidedById = parsedOpinion?.decidedById ?? null;
  const resolvedDecidedBy = (() => {
    if (opinionDecidedByOverride !== undefined) {
      return opinionDecidedByOverride;
    }
    if (!decidedById) {
      return null;
    }
    if (row.lead.id === decidedById) {
      return { id: row.lead.id, name: row.lead.name };
    }
    const assignee = row.assignees.find((entry) => entry.user.id === decidedById);
    if (assignee) {
      return { id: assignee.user.id, name: assignee.user.name };
    }
    const responder = row.responders.find((entry) => entry.user.id === decidedById);
    if (responder) {
      return { id: responder.user.id, name: responder.user.name };
    }
    return null;
  })();

  return {
    ...summary,
    leadEmail: row.lead.email,
    partyDetails: toPlainObject(row.partyDetails),
    objectiveDetails: toPlainObject(row.objectiveDetails),
    opinion: parsedOpinion,
    opinionDecidedBy: resolvedDecidedBy,
    scope: parseScopeOrFallback(row.scope),
    authorization: parseAuthorizationOrNull(row.authorization),
    methodology: row.methodology,
    toolsUsed: [...row.toolsUsed],
    startedAt: row.startedAt ? row.startedAt.toISOString() : null,
    publishedAt: row.publishedAt ? row.publishedAt.toISOString() : null,
    closedAt: row.closedAt ? row.closedAt.toISOString() : null,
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
    followUpOrigin: (() => {
      const originSchedule = row.spawnedFromSchedules[0];
      if (!originSchedule) {
        return null;
      }
      const activeSource =
        originSchedule.sourceAudit && originSchedule.sourceAudit.deletedAt === null
          ? originSchedule.sourceAudit
          : null;
      const priorFailedItemKeys = activeSource
        ? [...new Set(activeSource.items.map((item) => item.itemKey))]
        : [];
      return {
        followUpId: originSchedule.id,
        kind: originSchedule.kind,
        sourceAuditId: activeSource ? activeSource.id : null,
        sourceAuditTitle: activeSource ? activeSource.title : null,
        priorFailedItemKeys,
      };
    })(),
  };
}

export function resolveProfileForAuditRow(
  row: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>,
): ResolvedProfile {
  return resolveProfileForAuditDto(toAuditDetailDto(row));
}

export async function buildAuditDetailEnvelope(
  orgId: string,
  row: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>,
  preloadedGateData?: PublishGateData,
): Promise<AuditDetailEnvelopeDto> {
  let dto = toAuditDetailDto(row);
  if (dto.opinion?.decidedById && dto.opinionDecidedBy === null) {
    const members = await getRepositories().members.list(orgId);
    const match = members.find((m) => m.user.id === dto.opinion?.decidedById);
    if (match) {
      dto = toAuditDetailDto(row, { id: match.user.id, name: match.user.name });
    }
  }
  const profile = resolveProfileForAuditDto(dto);
  const gateData =
    preloadedGateData ?? (await getRepositories().audits.loadPublishGateData(orgId, row.id));
  const readiness = evaluatePublishGate(
    {
      status: row.status,
      partyDetails: row.partyDetails,
      objectiveDetails: row.objectiveDetails,
      opinion: row.opinion,
      scope: row.scope,
      authorization: row.authorization,
    },
    profile,
    gateData,
  );

  return {
    audit: dto,
    profile,
    readiness,
    gateSnapshot: {
      findings: gateData.findings ?? [],
      controlStatuses: gateData.controlStatuses ?? [],
      riskEntries: gateData.riskEntries ?? [],
      seCampaigns: gateData.seCampaigns ?? [],
      retestItems: gateData.retestItems ?? [],
      summaryOverviewIsAiDraft: gateData.summaryOverviewIsAiDraft === true,
      hasReviewedSummaryOverview: gateData.hasReviewedSummaryOverview === true,
    },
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
    ...(options.query?.q !== undefined ? { q: options.query.q } : {}),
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
  readonly throwNotFoundForUnsharedViewer?: boolean;
}): Promise<PermissionContext> {
  if (
    options.throwNotFoundForUnsharedViewer === true &&
    options.action === 'audit.view' &&
    options.actorRole === 'VIEWER'
  ) {
    const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);
    const isPublished = auditRow.status === 'PUBLISHED' || auditRow.status === 'CLOSED';
    const isSharedWithViewer = auditRow.sharedWithViewerIds.includes(options.actorUserId);
    if (!isPublished || !isSharedWithViewer) {
      throw new NotFoundError('Audit not found');
    }
    return {
      isAssignedToAudit: false,
      auditStatus: auditRow.status,
      isPublished: true,
      isSharedWithViewer: true,
    };
  }

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    return { isResponderOnAudit: true };
  }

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
  if (options.action === 'audit.view' && options.actorRole === 'VIEWER') {
    const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);
    const isPublished = auditRow.status === 'PUBLISHED' || auditRow.status === 'CLOSED';
    const isSharedWithViewer = auditRow.sharedWithViewerIds.includes(options.actorUserId);
    if (!isPublished || !isSharedWithViewer) {
      throw new NotFoundError('Audit not found');
    }
    throw new ForbiddenError();
  }

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    throw new ForbiddenError();
  }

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
}): Promise<AuditDetailEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const auditRow = await loadAuthorizedAuditRow({
    ...options,
    action: 'audit.view',
  });
  return buildAuditDetailEnvelope(options.orgId, auditRow);
}

export async function getAuditDetailOrNullForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditDetailEnvelopeDto | null> {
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

  const updated = await repos.items.updateResult(
    options.orgId,
    existingItem.id,
    {
      auditId: auditRow.id,
      ...(hasResultPatch
        ? {
            result: options.input.result!,
            testedById: options.input.result === 'NOT_STARTED' ? null : options.actorUserId,
            testedAt: options.input.result === 'NOT_STARTED' ? null : new Date(),
          }
        : {}),
      ...(hasNotesPatch ? { notes: options.input.notes ?? null } : {}),
    },
    { requireEditableAudit: true },
  );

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
}): Promise<AuditDetailEnvelopeDto> {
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

  // 2. Normalize and validate partyDetails & objectiveDetails against the resolved DRAFT profile
  // (`independenceDeclaration` may be deferred until `DRAFT -> IN_PROGRESS` when the profile uses
  // `independence_declaration_present`; SPEC FR-95 & PLAN 5.4).
  const normalizedDetails = normalizeWizardDetailsForProfile(
    baseProfile,
    auditeeRow.id,
    stripNullEntries(options.input.partyDetails),
    stripNullEntries(options.input.objectiveDetails),
  );
  const detailsValidation = validateAuditDetails(
    toDraftValidationProfile(baseProfile),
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
    ...(options.input.scheduledAuditId !== undefined
      ? { scheduledAuditId: options.input.scheduledAuditId }
      : {}),
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.AUDIT_CREATED,
    entityType: ActivityEntityType.AUDIT,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: created.id,
      party: created.party,
      objectives: created.objectives,
      auditeeId: created.auditeeId,
      itemCount: created._count.items,
      ...(options.input.scheduledAuditId !== undefined
        ? { scheduledAuditId: options.input.scheduledAuditId }
        : {}),
    },
  });

  return buildAuditDetailEnvelope(options.orgId, created);
}

export async function listAssignableMembersForOrg(
  orgId: string,
): Promise<readonly AssignableMemberDto[]> {
  const rows = await getRepositories().members.list(orgId);
  return rows
    .filter((member) => AUDITOR_EXECUTION_ROLES.includes(member.role))
    .map((member) => ({
      userId: member.user.id,
      name: member.user.name,
      email: member.user.email,
      role: member.role,
    }));
}

export async function assignAuditorsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: AssignAuditInput;
}): Promise<AuditDetailEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const updated = await getRepositories().audits.setAssignees(
    options.orgId,
    options.auditId,
    options.input.assigneeIds,
    { disallowClosedOrArchived: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.AUDIT_ASSIGNED,
    entityType: ActivityEntityType.AUDIT,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.id,
      assigneeIds: updated.assignees.map((entry) => entry.user.id),
      assigneeCount: updated.assignees.length,
    },
  });

  return buildAuditDetailEnvelope(options.orgId, updated);
}

export async function updateAuditForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateAuditInput;
}): Promise<AuditDetailEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();
  const existing = await repos.audits.getById(options.orgId, options.auditId);

  const hasMetadataFields =
    options.input.title !== undefined ||
    options.input.leadId !== undefined ||
    options.input.partyDetails !== undefined ||
    options.input.objectiveDetails !== undefined ||
    options.input.scope !== undefined ||
    options.input.authorization !== undefined ||
    options.input.methodology !== undefined ||
    options.input.toolsUsed !== undefined;

  if (hasMetadataFields && !isAuditChecklistEditable(existing.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot update audit details while audit is ${existing.status}`,
    });
  }

  if (!hasMetadataFields && (existing.status === 'CLOSED' || existing.status === 'ARCHIVED')) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot update audit assignees while audit is ${existing.status}`,
    });
  }

  if (options.input.authorization === null && existing.status !== 'DRAFT') {
    const msg = 'Engagement authorization cannot be cleared once an audit has left DRAFT';
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: msg,
      fields: {
        authorization: msg,
      },
    });
  }

  const config = getAuditProfiles();
  const hasDetailInputs =
    options.input.partyDetails !== undefined || options.input.objectiveDetails !== undefined;
  const hasDetailOrScopeInputs = hasDetailInputs || options.input.scope !== undefined;

  type SignatureOutcome =
    | { readonly kind: 'none' }
    | { readonly kind: 'cleared'; readonly changedTerms: readonly string[] }
    | { readonly kind: 'replaced'; readonly changedTerms: readonly string[] };

  const txState: {
    hadIndependenceBefore: boolean;
    hadSignedRoeBefore: boolean;
    signatureOutcome: SignatureOutcome;
  } = {
    hadIndependenceBefore: false,
    hadSignedRoeBefore: false,
    signatureOutcome: { kind: 'none' },
  };

  function liftFlatObjectivePatchForProfile(
    profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'>,
    rawPatch: Readonly<Record<string, unknown>>,
  ): Readonly<Record<string, unknown>> {
    const hasNestedObjectiveKeys = AuditObjectiveValues.some((objKey) =>
      Object.hasOwn(rawPatch, objKey),
    );
    if (hasNestedObjectiveKeys) {
      return rawPatch;
    }

    const objectiveFieldMap = new Map<string, AuditObjective>();
    for (const field of [...profile.requiredFields, ...profile.optionalFields]) {
      if (field.source.kind === 'objective') {
        objectiveFieldMap.set(field.key, field.source.objective);
      }
    }

    const lifted: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(rawPatch)) {
      const targetObj = objectiveFieldMap.get(key);
      if (targetObj) {
        const existingBucket =
          typeof lifted[targetObj] === 'object' &&
          lifted[targetObj] !== null &&
          !Array.isArray(lifted[targetObj])
            ? (lifted[targetObj] as Record<string, unknown>)
            : {};
        lifted[targetObj] = { ...existingBucket, [key]: value };
      } else {
        lifted[key] = value;
      }
    }
    return lifted;
  }

  function extractRoeRecordForProfile(
    profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'>,
    rawObjectiveDetails: Readonly<Record<string, unknown>> | undefined,
  ): Readonly<Record<string, unknown>> | null {
    if (!rawObjectiveDetails) {
      return null;
    }
    const roeField = [...profile.requiredFields, ...profile.optionalFields].find(
      (field) => field.type === 'rulesOfEngagement',
    );
    if (!roeField || roeField.source.kind !== 'objective') {
      return null;
    }

    const objKey = roeField.source.objective;
    if (Object.hasOwn(rawObjectiveDetails, objKey)) {
      const bucket = rawObjectiveDetails[objKey];
      if (typeof bucket === 'object' && bucket !== null && !Array.isArray(bucket)) {
        const roe = (bucket as Record<string, unknown>)[roeField.key];
        if (typeof roe === 'object' && roe !== null && !Array.isArray(roe)) {
          return roe as Readonly<Record<string, unknown>>;
        }
      }
      return null;
    }

    const hasNestedObjectiveKeys = AuditObjectiveValues.some((candidate) =>
      Object.hasOwn(rawObjectiveDetails, candidate),
    );
    if (!hasNestedObjectiveKeys && Object.hasOwn(rawObjectiveDetails, roeField.key)) {
      const roe = rawObjectiveDetails[roeField.key];
      if (typeof roe === 'object' && roe !== null && !Array.isArray(roe)) {
        return roe as Readonly<Record<string, unknown>>;
      }
    }
    return null;
  }

  const updated = await repos.audits.update(
    options.orgId,
    existing.id,
    {
      ...(options.input.title !== undefined ? { title: options.input.title } : {}),
      ...(options.input.leadId !== undefined ? { leadId: options.input.leadId } : {}),
      ...(options.input.scope !== undefined ? { scope: options.input.scope } : {}),
      ...(options.input.authorization !== undefined
        ? { authorization: options.input.authorization }
        : {}),
      ...(options.input.methodology !== undefined
        ? { methodology: options.input.methodology }
        : {}),
      ...(options.input.toolsUsed !== undefined ? { toolsUsed: options.input.toolsUsed } : {}),
      ...(options.input.assigneeIds !== undefined
        ? { assigneeIds: options.input.assigneeIds }
        : {}),
    },
    {
      requireEditableAudit: hasMetadataFields,
      disallowClosedOrArchived: true,
      requireLeadRoleForLeadId: true,
      validateInTx: (lockedExisting) => {
        txState.signatureOutcome = { kind: 'none' };
        txState.hadIndependenceBefore = (() => {
          const prev = toPlainObject(lockedExisting.partyDetails)['independenceDeclaration'];
          return typeof prev === 'string' && prev.trim().length > 0;
        })();
        txState.hadSignedRoeBefore = isRulesOfEngagementSigned(lockedExisting.objectiveDetails);

        if (options.input.authorization === null && lockedExisting.status !== 'DRAFT') {
          const msg = 'Engagement authorization cannot be cleared once an audit has left DRAFT';
          throw new ApiError({
            code: 'VALIDATION_ERROR',
            status: 422,
            message: msg,
            fields: {
              authorization: msg,
            },
          });
        }

        const lockedProfile = resolveProfile(
          config,
          lockedExisting.party,
          lockedExisting.objectives,
        );

        if (!hasDetailOrScopeInputs) {
          if (options.input.authorization !== undefined) {
            return {
              verifyEvidenceIds: extractReferencedEvidenceIdsFromAuditInput({
                profile: lockedProfile,
                partyDetails: toPlainObject(lockedExisting.partyDetails),
                objectiveDetails: toPlainObject(lockedExisting.objectiveDetails),
                authorization: options.input.authorization,
              }),
            };
          }
          return;
        }

        const mergedParty =
          options.input.partyDetails !== undefined
            ? mergeDetailPatch(
                toPlainObject(lockedExisting.partyDetails),
                options.input.partyDetails,
              )
            : toPlainObject(lockedExisting.partyDetails);
        const canonicalExistingObjective = liftFlatObjectivePatchForProfile(
          lockedProfile,
          toPlainObject(lockedExisting.objectiveDetails),
        );
        const mergedObjective =
          options.input.objectiveDetails !== undefined
            ? mergeDetailPatch(
                canonicalExistingObjective,
                liftFlatObjectivePatchForProfile(lockedProfile, options.input.objectiveDetails),
              )
            : canonicalExistingObjective;
        const nextScope =
          options.input.scope !== undefined ? options.input.scope : lockedExisting.scope;

        const normalized = normalizeWizardDetailsForProfile(
          lockedProfile,
          lockedExisting.auditeeId,
          mergedParty,
          mergedObjective,
        );

        const effectivePartyDetails = normalized.partyDetails;
        let effectiveObjectiveDetails: Readonly<Record<string, unknown>> =
          normalized.objectiveDetails;
        let mustPersistObjectiveDetails = options.input.objectiveDetails !== undefined;

        if (
          doesProfileRequireSignedRulesOfEngagement(lockedProfile) &&
          txState.hadSignedRoeBefore
        ) {
          const changedTerms = changedEngagementTerms(
            {
              scope: lockedExisting.scope,
              objectiveDetails: lockedExisting.objectiveDetails,
            },
            {
              scope: nextScope,
              objectiveDetails: effectiveObjectiveDetails,
            },
          );

          if (changedTerms.length > 0) {
            const prevDocId = extractRulesOfEngagementFromDetails(
              lockedExisting.objectiveDetails,
            )?.documentEvidenceId;
            const rawNextRoe = extractRoeRecordForProfile(lockedProfile, effectiveObjectiveDetails);
            const rawNextDocId =
              typeof rawNextRoe?.['documentEvidenceId'] === 'string' &&
              rawNextRoe['documentEvidenceId'].trim().length > 0
                ? rawNextRoe['documentEvidenceId'].trim()
                : undefined;
            const hasDifferentDocId = rawNextDocId !== undefined && rawNextDocId !== prevDocId;

            if (!hasDifferentDocId) {
              if (lockedExisting.status === 'DRAFT') {
                effectiveObjectiveDetails =
                  clearRulesOfEngagementSignature(effectiveObjectiveDetails);
                mustPersistObjectiveDetails = true;
                txState.signatureOutcome = { kind: 'cleared', changedTerms };
              } else {
                throw new ApiError({
                  code: 'CONFLICT',
                  status: 409,
                  message:
                    'The signed terms changed. Upload a newly signed document to save this change.',
                });
              }
            } else {
              const requestRoe = extractRoeRecordForProfile(
                lockedProfile,
                options.input.objectiveDetails,
              );
              const requestHasSignedBy =
                typeof requestRoe?.['signedBy'] === 'string' &&
                requestRoe['signedBy'].trim().length > 0;
              const requestHasSignedDate =
                typeof requestRoe?.['signedDate'] === 'string' &&
                requestRoe['signedDate'].trim().length > 0;

              if (!requestHasSignedBy || !requestHasSignedDate) {
                const msg =
                  !requestHasSignedBy && !requestHasSignedDate
                    ? 'Signer and signed date are required when attaching a newly signed rules of engagement document.'
                    : !requestHasSignedBy
                      ? 'Signer is required when attaching a newly signed rules of engagement document.'
                      : 'Signed date is required when attaching a newly signed rules of engagement document.';
                throw new ApiError({
                  code: 'VALIDATION_ERROR',
                  status: 422,
                  message: msg,
                  fields: {
                    rulesOfEngagement: msg,
                  },
                });
              }

              txState.signatureOutcome = { kind: 'replaced', changedTerms };
            }
          }
        }

        if (hasDetailInputs || mustPersistObjectiveDetails) {
          const effectiveValidationProfile =
            lockedExisting.status === 'DRAFT'
              ? toDraftValidationProfile(lockedProfile)
              : lockedProfile;
          const detailsValidation = validateAuditDetails(
            effectiveValidationProfile,
            effectivePartyDetails,
            effectiveObjectiveDetails,
          );

          const combinedFieldErrors: Record<string, string> = {
            ...normalized.mismatchFieldErrors,
            ...detailsValidation.fieldErrors,
          };
          if (
            lockedExisting.status !== 'DRAFT' &&
            doesProfileRequireSignedRulesOfEngagement(lockedProfile) &&
            !isRulesOfEngagementSigned(effectiveObjectiveDetails) &&
            !Object.hasOwn(combinedFieldErrors, 'rulesOfEngagement')
          ) {
            combinedFieldErrors['rulesOfEngagement'] =
              'Rules of engagement must remain signed (with signedBy, signedDate, and documentEvidenceId) once an audit has left DRAFT';
          }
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
        }

        const nextFrameworkKeys =
          hasDetailInputs || mustPersistObjectiveDetails
            ? extractProfileFrameworkKeys(
                lockedProfile,
                effectivePartyDetails,
                effectiveObjectiveDetails,
              )
            : undefined;
        const txVerifyEvidenceIds =
          options.input.authorization !== undefined ||
          hasDetailInputs ||
          mustPersistObjectiveDetails
            ? extractReferencedEvidenceIdsFromAuditInput({
                profile: lockedProfile,
                partyDetails: effectivePartyDetails,
                objectiveDetails: effectiveObjectiveDetails,
                authorization:
                  options.input.authorization !== undefined
                    ? options.input.authorization
                    : parseAuthorizationOrNull(lockedExisting.authorization),
              })
            : [];

        return {
          ...(options.input.partyDetails !== undefined
            ? { partyDetails: effectivePartyDetails }
            : {}),
          ...(mustPersistObjectiveDetails ? { objectiveDetails: effectiveObjectiveDetails } : {}),
          ...(nextFrameworkKeys !== undefined ? { frameworkKeys: nextFrameworkKeys } : {}),
          verifyEvidenceIds: txVerifyEvidenceIds,
        };
      },
    },
  );

  const hasIndependenceAfter = (() => {
    const next = toPlainObject(updated.partyDetails)['independenceDeclaration'];
    return typeof next === 'string' && next.trim().length > 0;
  })();
  const recordedIndependenceDeclaration =
    !txState.hadIndependenceBefore &&
    hasIndependenceAfter &&
    options.input.partyDetails !== undefined &&
    Object.keys(options.input.partyDetails).length === 1 &&
    Object.hasOwn(options.input.partyDetails, 'independenceDeclaration');
  const signedRulesOfEngagement =
    !txState.hadSignedRoeBefore && isRulesOfEngagementSigned(updated.objectiveDetails);
  const signatureOutcome = txState.signatureOutcome;

  const updatedFields: string[] = [];
  if (options.input.title !== undefined) {
    updatedFields.push('title');
  }
  if (options.input.leadId !== undefined) {
    updatedFields.push('leadId');
  }
  if (options.input.partyDetails !== undefined) {
    updatedFields.push('partyDetails');
  }
  if (options.input.objectiveDetails !== undefined) {
    updatedFields.push('objectiveDetails');
  }
  if (options.input.scope !== undefined) {
    updatedFields.push('scope');
  }
  if (options.input.authorization !== undefined) {
    updatedFields.push('authorization');
  }
  if (options.input.methodology !== undefined) {
    updatedFields.push('methodology');
  }
  if (options.input.toolsUsed !== undefined) {
    updatedFields.push('toolsUsed');
  }

  if (updatedFields.length > 0) {
    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actorUserId,
      action: ActivityAction.AUDIT_UPDATED,
      entityType: ActivityEntityType.AUDIT,
      entityId: updated.id,
      clientIp: options.clientIp,
      meta: {
        auditId: updated.id,
        updatedFields,
        ...(recordedIndependenceDeclaration ? { recordedIndependenceDeclaration: true } : {}),
        ...(signedRulesOfEngagement ? { signedRulesOfEngagement: true } : {}),
        ...(signatureOutcome.kind === 'cleared'
          ? {
              signatureCleared: true,
              changedTerms: [...signatureOutcome.changedTerms],
            }
          : {}),
        ...(signatureOutcome.kind === 'replaced'
          ? {
              signatureReplaced: true,
              changedTerms: [...signatureOutcome.changedTerms],
            }
          : {}),
      },
    });
  }

  if (options.input.assigneeIds !== undefined) {
    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actorUserId,
      action: ActivityAction.AUDIT_ASSIGNED,
      entityType: ActivityEntityType.AUDIT,
      entityId: updated.id,
      clientIp: options.clientIp,
      meta: {
        auditId: updated.id,
        assigneeIds: updated.assignees.map((entry) => entry.user.id),
        assigneeCount: updated.assignees.length,
      },
    });
  }

  return buildAuditDetailEnvelope(options.orgId, updated);
}

export async function recordAuditOpinionForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: RecordAuditOpinionInput;
}): Promise<AuditDetailEnvelopeDto> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();
  const existing = await repos.audits.getById(options.orgId, options.auditId);

  const baseProfile = resolveProfile(getAuditProfiles(), existing.party, existing.objectives);
  if (!doesProfileIncludeOpinion(baseProfile)) {
    const msg = 'This audit profile does not use an external audit opinion';
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: msg,
      fields: {
        opinion: msg,
      },
    });
  }

  if (
    baseProfile.findingSchemeDef.opinions !== undefined &&
    !baseProfile.findingSchemeDef.opinions.includes(options.input.value)
  ) {
    const msg = `Opinion value "${options.input.value}" is not permitted by this audit profile`;
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: msg,
      fields: {
        value: msg,
      },
    });
  }

  if (!isAuditChecklistEditable(existing.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot record or modify audit opinion while audit is ${existing.status}`,
    });
  }

  const opinionRecord: AuditOpinionRecord = {
    value: options.input.value,
    statement: options.input.statement,
    decidedById: options.actorUserId,
    decidedAt: new Date().toISOString(),
  };

  const updated = await repos.audits.update(
    options.orgId,
    existing.id,
    {
      opinion: opinionRecord,
    },
    {
      requireEditableAudit: true,
    },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.AUDIT_OPINION_RECORDED,
    entityType: ActivityEntityType.AUDIT,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.id,
      opinion: opinionRecord.value,
    },
  });

  return buildAuditDetailEnvelope(options.orgId, updated);
}

export async function transitionAuditStatusForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: TransitionAuditInput;
}): Promise<AuditDetailEnvelopeDto & { readonly previousStatus: AuditStatus }> {
  if (!can(options.actorRole, 'audit.transition', { isAssignedToAudit: true })) {
    throw new ForbiddenError();
  }

  await ensureSystemCatalogSeeded();

  const transitioned = await getRepositories().audits.transitionStatus(
    options.orgId,
    options.auditId,
    {
      targetStatus: options.input.status,
      actorUserId: options.actorUserId,
      evaluateInTx: ({ audit, gateData }) => {
        const isAssignedToAudit = audit.assignees.some(
          (entry) => entry.user.id === options.actorUserId,
        );
        if (!can(options.actorRole, 'audit.transition', { isAssignedToAudit })) {
          throw new ForbiddenError();
        }

        // Enforce target-status RBAC (`audit.publish` / `audit.close`) before graph-edge checks
        // so an Auditor attempting to publish or close always receives 403 FORBIDDEN (PLAN 4.5).
        if (options.input.status === 'PUBLISHED' && !can(options.actorRole, 'audit.publish')) {
          throw new ForbiddenError('Only an Owner or Lead Auditor may publish an audit');
        }
        if (
          (options.input.status === 'CLOSED' || options.input.status === 'ARCHIVED') &&
          !can(options.actorRole, 'audit.close')
        ) {
          throw new ForbiddenError('Only an Owner or Lead Auditor may close or archive an audit');
        }

        const dto = toAuditDetailDto(audit);
        const profile = resolveProfileForAuditDto(dto);
        const auditForGate = {
          status: audit.status,
          partyDetails: audit.partyDetails,
          objectiveDetails: audit.objectiveDetails,
          opinion: audit.opinion,
          scope: audit.scope,
          authorization: audit.authorization,
        };

        const check = canTransition(
          audit.status,
          options.input.status,
          options.actorRole,
          profile,
          auditForGate,
          gateData,
        );

        if (!check.allowed) {
          if (check.reasonCode === 'FORBIDDEN_ROLE') {
            throw new ForbiddenError(
              check.reasons[0] ?? 'You do not have permission to perform this status transition',
            );
          }

          if (check.reasonCode === 'INVALID_TRANSITION') {
            throw new ApiError({
              code: 'CONFLICT',
              status: 409,
              message:
                check.reasons[0] ??
                `Cannot transition audit status from ${audit.status} to ${options.input.status}.`,
            });
          }

          const allBlockers = publishBlockers(auditForGate, profile, gateData);
          const reasonSet = new Set(check.reasons);
          const relevantBlockers =
            options.input.status === 'PUBLISHED'
              ? allBlockers
              : allBlockers.filter((blocker) => reasonSet.has(blocker.message));

          const fields: Record<string, string> = {};
          for (const blocker of relevantBlockers) {
            const key = blocker.field ?? blocker.gate ?? blocker.code;
            fields[key] = Object.hasOwn(fields, key)
              ? `${fields[key]} ${blocker.message}`
              : blocker.message;
          }
          if (Object.keys(fields).length === 0) {
            fields['status'] = check.reasons.join(' ') || 'Audit transition preconditions not met.';
          }

          throw new ApiError({
            code: 'VALIDATION_ERROR',
            status: 422,
            message: check.reasons.join(' ') || 'Audit transition preconditions not met.',
            fields,
          });
        }

        return profile;
      },
    },
  );

  if (transitioned.audit.status === 'PUBLISHED') {
    await ensureInitialSnapshotOnStatusPublishForOrg({
      orgId: options.orgId,
      auditId: transitioned.audit.id,
      actorUserId: options.actorUserId,
    });
  }

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.AUDIT_STATUS_CHANGED,
    entityType: ActivityEntityType.AUDIT,
    entityId: transitioned.audit.id,
    clientIp: options.clientIp,
    meta: {
      auditId: transitioned.audit.id,
      fromStatus: transitioned.previousStatus,
      toStatus: transitioned.audit.status,
    },
  });

  const envelope = await buildAuditDetailEnvelope(
    options.orgId,
    transitioned.audit,
    transitioned.gateData,
  );

  return {
    ...envelope,
    previousStatus: transitioned.previousStatus,
  };
}

function buildRulesOfEngagementHtmlFromAuditRow(options: {
  readonly organizationName: string;
  readonly auditRow: Awaited<ReturnType<typeof loadAuthorizedAuditRow>>;
  readonly scope: {
    readonly inScope: readonly string[];
    readonly outOfScope: readonly string[];
    readonly windowStart: string | null;
    readonly windowEnd: string | null;
  };
  readonly rulesOfEngagement: NonNullable<ReturnType<typeof extractRulesOfEngagementFromDetails>>;
  readonly proposed?: boolean | undefined;
  readonly cspNonce?: string | undefined;
}): string {
  const { auditRow } = options;
  const objectiveRec = toPlainObject(auditRow.objectiveDetails);
  const pentestBucket = Object.hasOwn(objectiveRec, 'PENETRATION_SOCIAL_ENGINEERING')
    ? toPlainObject(objectiveRec['PENETRATION_SOCIAL_ENGINEERING'])
    : objectiveRec;
  const testApproach =
    typeof pentestBucket['testApproach'] === 'string' ? pentestBucket['testApproach'] : null;

  const parsedContacts = z.array(ContactPersonSchema).safeParse(auditRow.auditee.contacts);
  const clientContacts = parsedContacts.success ? parsedContacts.data : [];

  const targets = auditRow.targets.map((entry) => {
    const parsedIds = TargetIdentifiersSchema.safeParse(entry.target.identifiers);
    const identifiers = parsedIds.success
      ? [
          ...parsedIds.data.urls,
          ...parsedIds.data.apiBaseUrls,
          ...parsedIds.data.domains,
          ...parsedIds.data.ipRanges,
          ...parsedIds.data.bundleIds,
          ...parsedIds.data.cloudAccounts,
        ]
      : [];
    return {
      name: entry.target.name,
      type: entry.target.type,
      environment: entry.target.environment,
      identifiers,
    };
  });

  return toRulesOfEngagementHtml(
    {
      organizationName: options.organizationName,
      clientName: auditRow.auditee.name,
      auditTitle: auditRow.title,
      leadName: auditRow.lead.name,
      leadEmail: auditRow.lead.email,
      clientContacts,
      authorization: parseAuthorizationOrNull(auditRow.authorization),
      targets,
      scope: options.scope,
      testApproach,
      rulesOfEngagement: options.rulesOfEngagement,
      ...(options.proposed === true ? { proposed: true } : {}),
    },
    options.cspNonce !== undefined ? { cspNonce: options.cspNonce } : undefined,
  );
}

export async function renderRulesOfEngagementHtmlForOrg(options: {
  readonly orgId: string;
  readonly organizationName: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly cspNonce?: string | undefined;
}): Promise<string> {
  const auditRow = await loadAuthorizedAuditRow({
    orgId: options.orgId,
    auditId: options.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    action: 'item.view',
  });

  const roe = extractRulesOfEngagementFromDetails(auditRow.objectiveDetails);
  if (roe === null) {
    const msg = 'Save the rules of engagement before opening the document for signature.';
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: msg,
      fields: {
        rulesOfEngagement: msg,
      },
    });
  }

  const parsedScope = ScopeInputSchema.safeParse(auditRow.scope);
  const scope = parsedScope.success
    ? {
        inScope: parsedScope.data.inScope,
        outOfScope: parsedScope.data.outOfScope,
        windowStart: parsedScope.data.windowStart ?? null,
        windowEnd: parsedScope.data.windowEnd ?? null,
      }
    : {
        inScope: [],
        outOfScope: [],
        windowStart: null,
        windowEnd: null,
      };

  return buildRulesOfEngagementHtmlFromAuditRow({
    organizationName: options.organizationName,
    auditRow,
    scope,
    rulesOfEngagement: roe,
    cspNonce: options.cspNonce,
  });
}

export async function renderProposedRulesOfEngagementHtmlForOrg(options: {
  readonly orgId: string;
  readonly organizationName: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly input: ProposedRulesOfEngagementHtmlInput;
  readonly cspNonce?: string | undefined;
}): Promise<string> {
  const auditRow = await loadAuthorizedAuditRow({
    orgId: options.orgId,
    auditId: options.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    action: 'audit.update',
  });

  const {
    signedBy: _sb,
    signedDate: _sd,
    documentEvidenceId: _docId,
    ...unsignedRoe
  } = options.input.rulesOfEngagement;

  return buildRulesOfEngagementHtmlFromAuditRow({
    organizationName: options.organizationName,
    auditRow,
    scope: {
      inScope: options.input.scope.inScope,
      outOfScope: options.input.scope.outOfScope,
      windowStart: options.input.scope.windowStart ?? null,
      windowEnd: options.input.scope.windowEnd ?? null,
    },
    rulesOfEngagement: unsignedRoe,
    proposed: true,
    cspNonce: options.cspNonce,
  });
}
