import {
  buildChecklistSections,
  generateAuditItems,
  type GeneratedAuditItem,
} from './checklist.js';
import {
  AuditObjectiveValues,
  EventTriggerSchema,
  ItemResult,
  ScheduledAuditKind,
  type AuditObjective,
  type AuditParty,
  type EventTrigger,
  type ItemResult as ItemResultType,
  type ScheduledAuditKind as ScheduledAuditKindType,
  type TargetType,
} from './enums.js';
import { clearRulesOfEngagementSignature } from './pentest.js';
import { resolveProfile, type ResolvedProfile, type ResolvedProfileField } from './profile.js';
import {
  type AuditProfilesConfig,
  type AuthorizationInput,
  type TemplateContent,
} from './schemas.js';

export interface NormalizedWizardDetailsResult {
  readonly partyDetails: Readonly<Record<string, unknown>>;
  readonly objectiveDetails: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  readonly mismatchFieldErrors: Readonly<Record<string, string>>;
}

export interface WizardAreaSummary {
  readonly areaKey: string;
  readonly number: number;
  readonly title: string;
  readonly objective: string;
  readonly itemCount: number;
  readonly hasApplicableItems: boolean;
  readonly emptyStateLabel: string | null;
}

export interface WizardTemplateSummary {
  readonly templateKey: string;
  readonly templateName: string;
  readonly version: number;
  readonly applicableItemCount: number;
  readonly areas: readonly WizardAreaSummary[];
}

export interface AuditWizardPreview {
  readonly profile: ResolvedProfile;
  readonly trigger?: EventTrigger;
  readonly frameworkKeys: readonly string[];
  readonly defaultTitle: string;
  readonly resolvedTitle: string;
  readonly totalItems: number;
  readonly items: readonly GeneratedAuditItem[];
  readonly templateSummaries: readonly WizardTemplateSummary[];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readFieldValueFromDetails(
  field: ResolvedProfileField,
  partyDetails: unknown,
  objectiveDetails: unknown,
): unknown {
  if (field.source.kind === 'party') {
    if (!isPlainRecord(partyDetails)) {
      return undefined;
    }
    return Object.hasOwn(partyDetails, field.key) ? partyDetails[field.key] : undefined;
  }

  if (!isPlainRecord(objectiveDetails)) {
    return undefined;
  }
  const objKey = field.source.objective;
  if (Object.hasOwn(objectiveDetails, objKey)) {
    const bucket = objectiveDetails[objKey];
    return isPlainRecord(bucket) && Object.hasOwn(bucket, field.key)
      ? bucket[field.key]
      : undefined;
  }

  const hasNestedObjectiveKeys = AuditObjectiveValues.some((candidate) =>
    Object.hasOwn(objectiveDetails, candidate),
  );
  if (!hasNestedObjectiveKeys && Object.hasOwn(objectiveDetails, field.key)) {
    return objectiveDetails[field.key];
  }
  return undefined;
}

/**
 * Normalizes `partyDetails` and `objectiveDetails` into canonical SPEC §8 JSON shapes driven
 * strictly by `ResolvedProfile` field definitions:
 * - Binds `type === 'auditee'` fields to `auditeeId` when omitted, or flags a mismatch if contradictory.
 * - Buckets objective fields under `objectiveDetails[objective][field.key]` while preserving any
 *   additional workspace keys inside existing objective buckets.
 */
export function normalizeWizardDetailsForProfile(
  profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'>,
  auditeeId: string,
  rawPartyDetails: unknown,
  rawObjectiveDetails: unknown,
): NormalizedWizardDetailsResult {
  const cleanAuditeeId = auditeeId.trim();
  const partyRecord = isPlainRecord(rawPartyDetails) ? rawPartyDetails : {};
  const objRecord = isPlainRecord(rawObjectiveDetails) ? rawObjectiveDetails : {};

  const partyEntries = new Map<string, unknown>(Object.entries(partyRecord));
  const objectiveBuckets = new Map<string, Map<string, unknown>>();

  for (const objKey of AuditObjectiveValues) {
    if (Object.hasOwn(objRecord, objKey)) {
      const existingBucket = objRecord[objKey];
      if (isPlainRecord(existingBucket)) {
        objectiveBuckets.set(objKey, new Map(Object.entries(existingBucket)));
      }
    }
  }

  const mismatchPairs: Array<readonly [string, string]> = [];
  const allFields = [...profile.requiredFields, ...profile.optionalFields];

  for (const field of allFields) {
    const value = readFieldValueFromDetails(field, partyRecord, objRecord);

    if (field.source.kind === 'party') {
      if (field.type === 'auditee') {
        if (
          value === undefined ||
          value === null ||
          (typeof value === 'string' && value.trim().length === 0)
        ) {
          if (cleanAuditeeId.length > 0) {
            partyEntries.set(field.key, cleanAuditeeId);
          }
        } else if (typeof value === 'string' && value.trim() !== cleanAuditeeId) {
          mismatchPairs.push([field.key, `${field.label} must match the selected audit auditee`]);
        }
      } else if (value !== undefined) {
        partyEntries.set(field.key, value);
      }
    } else {
      const objKey = field.source.objective;
      let bucket = objectiveBuckets.get(objKey);
      if (!bucket) {
        bucket = new Map<string, unknown>();
        objectiveBuckets.set(objKey, bucket);
      }
      if (value !== undefined) {
        bucket.set(field.key, value);
      }
    }
  }

  const frozenObjectivePairs: Array<readonly [string, Readonly<Record<string, unknown>>]> = [];
  for (const [objKey, bucket] of objectiveBuckets.entries()) {
    if (bucket.size > 0) {
      frozenObjectivePairs.push([objKey, Object.freeze(Object.fromEntries(bucket.entries()))]);
    }
  }

  return Object.freeze({
    partyDetails: Object.freeze(Object.fromEntries(partyEntries.entries())),
    objectiveDetails: Object.freeze(Object.fromEntries(frozenObjectivePairs)),
    mismatchFieldErrors: Object.freeze(Object.fromEntries(mismatchPairs)),
  });
}

/**
 * Extracts selected framework keys from any `frameworkList` fields on the resolved profile.
 */
export function extractProfileFrameworkKeys(
  profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'>,
  partyDetails: unknown,
  objectiveDetails: unknown,
): readonly string[] {
  const keys = new Set<string>();
  const allFields = [...profile.requiredFields, ...profile.optionalFields];

  for (const field of allFields) {
    if (field.type !== 'frameworkList') {
      continue;
    }
    const raw = readFieldValueFromDetails(field, partyDetails, objectiveDetails);
    if (Array.isArray(raw)) {
      for (const entry of raw) {
        if (typeof entry === 'string' && entry.trim().length > 0) {
          keys.add(entry.trim());
        }
      }
    }
  }

  return Object.freeze([...keys]);
}

/**
 * Extracts a validated `EventTrigger` from any `trigger` field on the resolved profile.
 */
export function extractProfileEventTrigger(
  profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'>,
  partyDetails: unknown,
  objectiveDetails: unknown,
): EventTrigger | undefined {
  const allFields = [...profile.requiredFields, ...profile.optionalFields];

  for (const field of allFields) {
    if (field.type !== 'trigger') {
      continue;
    }
    const raw = readFieldValueFromDetails(field, partyDetails, objectiveDetails);
    const parsed = EventTriggerSchema.safeParse(raw);
    if (parsed.success) {
      return parsed.data;
    }
  }

  return undefined;
}

/**
 * Collects all `Evidence` document IDs referenced across `authorization` and any
 * `rulesOfEngagement` profile fields so repositories can enforce `(orgId, id)` tenant isolation.
 */
export function extractReferencedEvidenceIdsFromAuditInput(options: {
  readonly profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'>;
  readonly partyDetails: unknown;
  readonly objectiveDetails: unknown;
  readonly authorization?: AuthorizationInput | null | undefined;
}): readonly string[] {
  const ids = new Set<string>();

  if (
    options.authorization?.documentEvidenceId &&
    options.authorization.documentEvidenceId.trim().length > 0
  ) {
    ids.add(options.authorization.documentEvidenceId.trim());
  }

  const allFields = [...options.profile.requiredFields, ...options.profile.optionalFields];
  for (const field of allFields) {
    if (field.type !== 'rulesOfEngagement') {
      continue;
    }
    const raw = readFieldValueFromDetails(field, options.partyDetails, options.objectiveDetails);
    if (isPlainRecord(raw) && typeof raw.documentEvidenceId === 'string') {
      const cleanId = raw.documentEvidenceId.trim();
      if (cleanId.length > 0) {
        ids.add(cleanId);
      }
    }
  }

  return Object.freeze([...ids]);
}

/**
 * Validates that the selected auditee's `isSelf` flag matches `profile.auditeeIsSelf`
 * (`content/audit-profiles.yaml` & SPEC §3 / FR-92).
 */
export function validateWizardAuditeeSelection(
  profile: Pick<ResolvedProfile, 'auditeeIsSelf'>,
  auditee: { readonly isSelf: boolean },
): string | null {
  if (profile.auditeeIsSelf && !auditee.isSelf) {
    return 'This audit type requires auditing your own organization.';
  }
  if (!profile.auditeeIsSelf && auditee.isSelf) {
    return 'This audit type requires selecting an external supplier or client auditee.';
  }
  return null;
}

/**
 * Resolves the profile with target/auditee/framework/trigger context, computes the default audit
 * title, generates applicable checklist items, and summarizes item counts per template and area
 * (SPEC FR-30, FR-91..FR-93 & PLAN 4.1).
 */
export function buildAuditWizardPreview(options: {
  readonly config: AuditProfilesConfig;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly auditeeName?: string | undefined;
  readonly targets: ReadonlyArray<{ readonly name: string; readonly type: TargetType }>;
  readonly templates: readonly TemplateContent[];
  readonly partyDetails?: unknown;
  readonly objectiveDetails?: unknown;
  readonly explicitTitle?: string | undefined;
}): AuditWizardPreview {
  const baseProfile = resolveProfile(options.config, options.party, options.objectives);
  const trigger = extractProfileEventTrigger(
    baseProfile,
    options.partyDetails,
    options.objectiveDetails,
  );
  const frameworkKeys = extractProfileFrameworkKeys(
    baseProfile,
    options.partyDetails,
    options.objectiveDetails,
  );

  const targetNames = options.targets.map((t) => t.name).filter((n) => n.trim().length > 0);
  const targetTypes = options.targets.map((t) => t.type);

  const profile = resolveProfile(options.config, options.party, options.objectives, {
    ...(targetNames.length > 0 ? { targets: targetNames } : {}),
    ...(targetTypes.length > 0 ? { targetTypes } : {}),
    ...(options.auditeeName && options.auditeeName.trim().length > 0
      ? { auditee: options.auditeeName.trim() }
      : {}),
    ...(frameworkKeys.length > 0 ? { frameworks: frameworkKeys } : {}),
    ...(trigger !== undefined ? { trigger } : {}),
  });

  const defaultTitle = profile.reportTitle;
  const trimmedExplicit = options.explicitTitle?.trim();
  const resolvedTitle =
    trimmedExplicit !== undefined && trimmedExplicit.length > 0 ? trimmedExplicit : defaultTitle;

  const items = generateAuditItems(options.templates, targetTypes, trigger);
  const grouped = buildChecklistSections(options.templates, items);

  const templateSummaries: WizardTemplateSummary[] = grouped.templates.map((tplSection) => {
    let applicableItemCount = 0;
    const areas: WizardAreaSummary[] = tplSection.areas.map((area) => {
      applicableItemCount += area.items.length;
      return Object.freeze({
        areaKey: area.areaKey,
        number: area.number,
        title: area.title,
        objective: area.objective,
        itemCount: area.items.length,
        hasApplicableItems: area.hasApplicableItems,
        emptyStateLabel: area.emptyStateLabel,
      });
    });

    return Object.freeze({
      templateKey: tplSection.templateKey,
      templateName: tplSection.templateName,
      version: tplSection.version,
      applicableItemCount,
      areas: Object.freeze(areas),
    });
  });

  return Object.freeze({
    profile,
    ...(trigger !== undefined ? { trigger } : {}),
    frameworkKeys,
    defaultTitle,
    resolvedTitle,
    totalItems: items.length,
    items,
    templateSummaries: Object.freeze(templateSummaries),
  });
}

// ---- Follow-up audit wizard pre-fill & failed-item highlighting (Task 6.3 / FR-52) ----

export interface FollowUpSourceItemInput {
  readonly itemKey: string;
  readonly areaKey: string;
  readonly templateKey?: string | null;
  readonly title: string;
  readonly result: ItemResultType;
  readonly isCustom?: boolean;
}

export interface FollowUpFailedItemSummary {
  readonly itemKey: string;
  readonly areaKey: string;
  readonly templateKey: string | null;
  readonly title: string;
  readonly isCustom: boolean;
}

export interface FollowUpSourceAuditPrefillInput {
  readonly id: string;
  readonly title: string;
  readonly auditeeId: string;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly targetIds: readonly string[];
  readonly templateVersionIds: readonly string[];
  readonly templateKeys: readonly string[];
  readonly partyDetails?: unknown;
  readonly objectiveDetails?: unknown;
  readonly scope?: unknown;
  readonly authorization?: unknown;
  readonly items: readonly FollowUpSourceItemInput[];
}

export interface FollowUpWizardPrefill {
  readonly followUpId: string;
  readonly kind: ScheduledAuditKindType;
  readonly dueDate: string;
  readonly sourceAuditId: string | null;
  readonly sourceAuditTitle: string | null;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly auditeeId: string;
  readonly targetIds: readonly string[];
  readonly templateVersionIds: readonly string[];
  readonly templateKeys: readonly string[];
  readonly partyDetails: Readonly<Record<string, unknown>>;
  readonly objectiveDetails: Readonly<Record<string, unknown>>;
  readonly scope: {
    readonly inScope: readonly string[];
    readonly outOfScope: readonly string[];
  };
  readonly authorization: {
    readonly name: string;
    readonly role: string;
  } | null;
  readonly suggestedTitle: string | null;
  readonly failedItems: readonly FollowUpFailedItemSummary[];
  readonly failedItemKeys: readonly string[];
}

function extractStringLines(raw: unknown): readonly string[] {
  if (!Array.isArray(raw)) {
    return Object.freeze([]);
  }
  const seen = new Set<string>();
  const lines: string[] = [];
  for (const item of raw) {
    if (typeof item === 'string') {
      const trimmed = item.trim();
      if (trimmed.length > 0 && !seen.has(trimmed)) {
        seen.add(trimmed);
        lines.push(trimmed);
      }
    }
  }
  return Object.freeze(lines);
}

function buildFollowUpSuggestedTitle(
  sourceTitle: string | null,
  kind: ScheduledAuditKindType,
): string | null {
  if (!sourceTitle || sourceTitle.trim().length === 0) {
    return null;
  }
  const suffix = kind === ScheduledAuditKind.RETEST ? 'Re-test' : 'Periodic Re-audit';
  const stripped = sourceTitle
    .trim()
    .replace(/\s+—\s+(?:Re-test|Periodic Re-audit)$/i, '')
    .trim();
  const candidate = `${stripped} — ${suffix}`;
  return candidate.length <= 2_000 ? candidate : candidate.slice(0, 2_000);
}

/**
 * Builds deterministic New Audit Wizard pre-fill state from a `ScheduledAudit` and its optional
 * `sourceAudit`, keeping the scheduled target(s), audit type, profile details, templates, and
 * scope while extracting every `FAIL` checklist item from the source audit for highlighting
 * (`SPEC FR-52`, `PLAN 6.3`).
 */
export function buildFollowUpWizardPrefill(options: {
  readonly followUpId: string;
  readonly kind: ScheduledAuditKindType;
  readonly dueDate: Date | string;
  readonly scheduledTarget: {
    readonly id: string;
    readonly auditeeId: string;
    readonly auditeeIsSelf: boolean;
  };
  readonly sourceAudit?: FollowUpSourceAuditPrefillInput | null;
}): FollowUpWizardPrefill {
  const dueIso =
    options.dueDate instanceof Date ? options.dueDate.toISOString() : options.dueDate.trim();
  const source = options.sourceAudit ?? null;
  const auditeeId =
    source && source.auditeeId === options.scheduledTarget.auditeeId
      ? source.auditeeId
      : options.scheduledTarget.auditeeId;

  const targetIds: string[] = [options.scheduledTarget.id.trim()];
  if (source && source.auditeeId === auditeeId) {
    for (const rawId of source.targetIds) {
      const cleanId = rawId.trim();
      if (cleanId.length > 0 && !targetIds.includes(cleanId)) {
        targetIds.push(cleanId);
      }
    }
  }

  const party: AuditParty = source
    ? source.party
    : options.scheduledTarget.auditeeIsSelf
      ? 'INTERNAL'
      : 'SECOND_PARTY';
  const objectives: readonly AuditObjective[] =
    source && source.objectives.length > 0
      ? Object.freeze([...source.objectives])
      : Object.freeze(['VULNERABILITY_CONFIGURATION'] as const);

  const templateVersionIds = source
    ? Object.freeze(source.templateVersionIds.map((id) => id.trim()).filter((id) => id.length > 0))
    : Object.freeze([]);
  const templateKeys = source
    ? Object.freeze(source.templateKeys.map((k) => k.trim()).filter((k) => k.length > 0))
    : Object.freeze([]);

  const partyDetails =
    source && isPlainRecord(source.partyDetails)
      ? Object.freeze({ ...source.partyDetails })
      : Object.freeze({});
  const objectiveDetails = (() => {
    if (!source || !isPlainRecord(source.objectiveDetails)) {
      return Object.freeze({});
    }
    const freezeDeep = (val: unknown): unknown => {
      if (Array.isArray(val)) {
        return Object.freeze(val.map(freezeDeep));
      }
      if (isPlainRecord(val)) {
        const clone: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(val)) {
          clone[k] = freezeDeep(v);
        }
        return Object.freeze(clone);
      }
      return val;
    };
    const sanitized = clearRulesOfEngagementSignature(source.objectiveDetails);
    return freezeDeep(sanitized) as Readonly<Record<string, unknown>>;
  })();

  const rawScope = source && isPlainRecord(source.scope) ? source.scope : null;
  const scope = Object.freeze({
    inScope: rawScope ? extractStringLines(rawScope['inScope']) : Object.freeze([]),
    outOfScope: rawScope ? extractStringLines(rawScope['outOfScope']) : Object.freeze([]),
  });

  let authorization: { readonly name: string; readonly role: string } | null = null;
  if (source && isPlainRecord(source.authorization)) {
    const rawName = source.authorization['name'];
    const rawRole = source.authorization['role'];
    if (
      typeof rawName === 'string' &&
      rawName.trim().length > 0 &&
      typeof rawRole === 'string' &&
      rawRole.trim().length > 0
    ) {
      authorization = Object.freeze({
        name: rawName.trim(),
        role: rawRole.trim(),
      });
    }
  }

  const failedItems: FollowUpFailedItemSummary[] = [];
  const failedItemKeySet = new Set<string>();
  for (const item of source?.items ?? []) {
    if (item.result !== ItemResult.FAIL) {
      continue;
    }
    const cleanKey = item.itemKey.trim();
    if (cleanKey.length === 0) {
      continue;
    }
    failedItems.push(
      Object.freeze({
        itemKey: cleanKey,
        areaKey: item.areaKey.trim(),
        templateKey:
          typeof item.templateKey === 'string' && item.templateKey.trim().length > 0
            ? item.templateKey.trim()
            : null,
        title: item.title.trim(),
        isCustom: Boolean(item.isCustom),
      }),
    );
    failedItemKeySet.add(cleanKey);
  }

  const sourceAuditTitle = source ? source.title.trim() : null;

  return Object.freeze({
    followUpId: options.followUpId.trim(),
    kind: options.kind,
    dueDate: dueIso,
    sourceAuditId: source ? source.id.trim() : null,
    sourceAuditTitle,
    party,
    objectives,
    auditeeId,
    targetIds: Object.freeze(targetIds),
    templateVersionIds,
    templateKeys,
    partyDetails,
    objectiveDetails,
    scope,
    authorization,
    suggestedTitle: buildFollowUpSuggestedTitle(sourceAuditTitle, options.kind),
    failedItems: Object.freeze(failedItems),
    failedItemKeys: Object.freeze([...failedItemKeySet]),
  });
}
