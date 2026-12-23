import { z } from 'zod';

import {
  AuditObjectiveValues,
  EventTriggerSchema,
  FindingScheme,
  SummaryPosition,
  type AuditObjective,
  type AuditOpinion,
  type AuditParty,
  type EventTrigger,
  type FindingScheme as FindingSchemeType,
  type GateKey,
  type ModuleKey,
  type ReportSectionKey,
  type SummaryPosition as SummaryPositionType,
  type TargetType,
} from './enums.js';
import { AutomatedScanningSchema } from './scan.js';
import {
  MAX_LIST_ITEMS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  MAX_SINGLE_LINE_TEXT_LENGTH,
  type AuditProfilesConfig,
  type FindingClassificationDef,
  type FindingSchemeDef,
  type ProfileFieldDef,
} from './schemas.js';

const shortString = z.string().trim().min(1).max(MAX_SHORT_TEXT_LENGTH);
const singleLineString = z.string().trim().min(1).max(MAX_SINGLE_LINE_TEXT_LENGTH);
const longTextString = z.string().trim().min(1).max(MAX_LONG_TEXT_LENGTH);
const isoDateOrDateTime = z.union([z.iso.datetime(), z.iso.date()]);
const frameworkKeyRegex = /^[^/\s]+$/;

/**
 * Canonical fixed order for profile-contributed report sections (SPEC FR-102):
 * assessor statement and opinion -> trigger summary and timeline ->
 * control conformity and coverage -> risk register and treatment plan ->
 * attack narrative and social engineering results -> area checklists ->
 * corrective action plan -> evidence request status.
 */
export const REPORT_SECTION_ORDER = [
  'assessor_statement',
  'opinion',
  'trigger_summary',
  'timeline',
  'root_cause_and_lessons',
  'contract_requirements',
  'control_conformity',
  'framework_coverage',
  'internal_readiness',
  'risk_register',
  'inherent_vs_residual_matrix',
  'treatment_plan',
  'retest_results',
  'engagement_overview',
  'attack_narrative',
  'finding_details',
  'social_engineering_results',
  'area_checklists',
  'scan_coverage',
  'corrective_action_plan',
  'evidence_request_status',
] as const satisfies readonly ReportSectionKey[];

/** Unrefined date-range object schema so Zod 4 `.partial()` works on derived update schemas. */
export const DateRangeBaseSchema = z.strictObject({
  start: isoDateOrDateTime,
  end: isoDateOrDateTime,
});

export function refineDateRange(
  range: { readonly start?: string | undefined; readonly end?: string | undefined },
  ctx: z.RefinementCtx,
): void {
  if (range.start !== undefined && range.end !== undefined) {
    if (Date.parse(range.end) < Date.parse(range.start)) {
      ctx.addIssue({
        code: 'custom',
        path: ['end'],
        message: 'end must not be earlier than start',
      });
    }
  }
}

export const DateRangeSchema = DateRangeBaseSchema.superRefine(refineDateRange);
export const DateRange = DateRangeSchema;
export type DateRange = z.infer<typeof DateRangeSchema>;

/** Unrefined rules-of-engagement object schema (SPEC FR-99); supports `.partial()` in Zod 4. */
export const RulesOfEngagementBaseSchema = z.strictObject({
  allowedTechniques: z.array(singleLineString).min(1).max(MAX_LIST_ITEMS),
  forbiddenTechniques: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
  testingWindows: singleLineString.optional(),
  sourceIps: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
  emergencyStopContact: singleLineString,
  dataHandling: longTextString,
  thirdPartyPermission: longTextString.optional(),
  stopConditions: longTextString.optional(),
  automatedScanning: AutomatedScanningSchema.optional(),
  signedBy: shortString.optional(),
  signedDate: isoDateOrDateTime.optional(),
  documentEvidenceId: shortString.optional(),
});

export function refineRulesOfEngagement(
  roe: {
    readonly signedBy?: string | undefined;
    readonly signedDate?: string | undefined;
    readonly documentEvidenceId?: string | undefined;
  },
  ctx: z.RefinementCtx,
): void {
  if (roe.signedDate !== undefined && roe.signedBy === undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['signedBy'],
      message: 'signedBy is required when signedDate is provided',
    });
  }
  if (roe.documentEvidenceId !== undefined && roe.signedBy === undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['signedBy'],
      message: 'signedBy is required when documentEvidenceId is provided',
    });
  }
}

export const RulesOfEngagementSchema =
  RulesOfEngagementBaseSchema.superRefine(refineRulesOfEngagement);
export const RulesOfEngagement = RulesOfEngagementSchema;
export type RulesOfEngagement = z.infer<typeof RulesOfEngagementSchema>;

export type ResolvedFieldSource =
  | { readonly kind: 'party'; readonly party: AuditParty }
  | { readonly kind: 'objective'; readonly objective: AuditObjective };

export interface ResolvedProfileField extends ProfileFieldDef {
  readonly source: ResolvedFieldSource;
}

export interface ResolvedFindingSchemeDef {
  readonly description: string;
  readonly classifications?: readonly Readonly<FindingClassificationDef>[];
  readonly opinions?: readonly AuditOpinion[];
}

export interface ResolvedRecommendation {
  readonly suggestObjectives?: readonly AuditObjective[];
  readonly suggestTemplates?: readonly string[];
  readonly note?: string;
}

export interface ProfileResolutionContext {
  readonly target?: string;
  readonly targets?: readonly string[];
  readonly targetKind?: string;
  readonly targetTypes?: readonly TargetType[];
  readonly auditee?: string;
  readonly frameworks?: string | readonly string[];
  readonly trigger?: EventTrigger;
  readonly triggerLabel?: string;
}

export interface ResolvedProfile {
  readonly auditeeIsSelf: boolean;
  readonly requiredFields: readonly ResolvedProfileField[];
  readonly optionalFields: readonly ResolvedProfileField[];
  readonly modules: readonly ModuleKey[];
  readonly suggestedTemplates: readonly string[];
  readonly findingScheme: FindingSchemeType;
  readonly findingSchemeDef: ResolvedFindingSchemeDef;
  readonly reportAudience: string;
  readonly reportTitle: string;
  readonly retestReportTitle: string | null;
  readonly summaryPosition: SummaryPositionType;
  readonly reportSections: readonly ReportSectionKey[];
  readonly publishGates: readonly GateKey[];
  readonly recommendations: readonly ResolvedRecommendation[];
}

export type AuditDetailErrorCode = 'REQUIRED' | 'INVALID_TYPE' | 'INVALID_VALUE';

export interface AuditDetailFieldError {
  readonly field: string;
  readonly path: string;
  readonly source: ResolvedFieldSource | null;
  readonly code: AuditDetailErrorCode;
  readonly message: string;
}

export interface AuditDetailsValidationResult {
  readonly valid: boolean;
  readonly errors: readonly AuditDetailFieldError[];
  readonly fieldErrors: Readonly<Record<string, string>>;
}

function dedupe<T>(items: readonly T[]): readonly T[] {
  return Object.freeze([...new Set(items)]);
}

function freezeFieldValue(value: ProfileFieldDef['default']): ProfileFieldDef['default'] {
  return Array.isArray(value) ? (Object.freeze([...value]) as string[]) : value;
}

function freezeResolvedField(
  field: ProfileFieldDef,
  source: ResolvedFieldSource,
): ResolvedProfileField {
  const clone: ResolvedProfileField = {
    key: field.key,
    label: field.label,
    type: field.type,
    ...(field.options !== undefined ? { options: [...field.options] } : {}),
    ...(field.default !== undefined ? { default: freezeFieldValue(field.default) } : {}),
    ...(field.help !== undefined ? { help: field.help } : {}),
    source,
  };
  if (clone.options !== undefined) {
    Object.freeze(clone.options);
  }
  return Object.freeze(clone);
}

function freezeFindingSchemeDef(schemeDef: FindingSchemeDef): ResolvedFindingSchemeDef {
  return Object.freeze({
    description: schemeDef.description,
    ...(schemeDef.classifications !== undefined
      ? {
          classifications: Object.freeze(
            schemeDef.classifications.map((c) =>
              Object.freeze({ key: c.key, label: c.label, help: c.help }),
            ),
          ),
        }
      : {}),
    ...(schemeDef.opinions !== undefined
      ? { opinions: Object.freeze([...schemeDef.opinions]) }
      : {}),
  });
}

function nonEmptyTrimmed(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function joinNonEmpty(values: readonly string[] | undefined): string | undefined {
  if (values === undefined) {
    return undefined;
  }
  const cleaned = values.map((v) => v.trim()).filter((v) => v.length > 0);
  return cleaned.length > 0 ? cleaned.join(', ') : undefined;
}

/**
 * Derives `{targetKind}` (`"App"` for mobile targets without a website, `"Website"` otherwise)
 * per SPEC FR-61 and PLAN 1.7.
 */
export function deriveTargetKind(targetTypes: readonly TargetType[]): 'Website' | 'App' {
  const hasWebsite = targetTypes.includes('WEBSITE');
  const hasMobile = targetTypes.includes('MOBILE_IOS') || targetTypes.includes('MOBILE_ANDROID');
  return hasMobile && !hasWebsite ? 'App' : 'Website';
}

/**
 * Single-pass placeholder formatter for objective/template `reportTitle` patterns
 * (`{target}`, `{targetKind}`, `{auditee}`, `{frameworks}`, `{trigger}`; SPEC §8.1, FR-61, FR-102).
 * Unprovided placeholders remain intact so partial wizard contexts do not corrupt patterns.
 */
export function formatReportTitle(pattern: string, context?: ProfileResolutionContext): string {
  if (!context) {
    return pattern;
  }

  const target = nonEmptyTrimmed(context.target) ?? joinNonEmpty(context.targets);
  const targetKind =
    nonEmptyTrimmed(context.targetKind) ??
    (context.targetTypes !== undefined && context.targetTypes.length > 0
      ? deriveTargetKind(context.targetTypes)
      : undefined);
  const auditee = nonEmptyTrimmed(context.auditee);
  const frameworks =
    typeof context.frameworks === 'string'
      ? nonEmptyTrimmed(context.frameworks)
      : joinNonEmpty(context.frameworks);
  const trigger = nonEmptyTrimmed(context.triggerLabel) ?? context.trigger;

  const values: Readonly<Record<string, string | undefined>> = {
    target,
    targetKind,
    auditee,
    frameworks,
    trigger,
  };

  return pattern.replace(/\{(target|targetKind|auditee|frameworks|trigger)\}/g, (match, token) => {
    const replacement = values[token as string];
    return replacement !== undefined ? replacement : match;
  });
}

function getPartyDef(config: AuditProfilesConfig, party: AuditParty) {
  const partyDef = config.parties.find((p) => p.key === party);
  if (!partyDef) {
    throw new Error(`Unknown audit party "${String(party)}"`);
  }
  return partyDef;
}

function getObjectiveMap(config: AuditProfilesConfig) {
  return new Map(config.objectives.map((o) => [o.key, o] as const));
}

/**
 * Evaluates non-blocking wizard suggestions for `(party, objectives, trigger?)` (SPEC §3A.3, PLAN 1.8).
 * Filters out objectives already present in `objectives` so accepted suggestions disappear cleanly.
 */
export function recommend(
  config: AuditProfilesConfig,
  party: AuditParty,
  objectives: readonly AuditObjective[],
  trigger?: EventTrigger,
): readonly ResolvedRecommendation[] {
  getPartyDef(config, party);
  const objectiveMap = getObjectiveMap(config);
  for (const objective of objectives) {
    if (!objectiveMap.has(objective)) {
      throw new Error(`Unknown audit objective "${String(objective)}"`);
    }
  }

  const selectedSet = new Set<AuditObjective>(objectives);
  const matched: ResolvedRecommendation[] = [];

  for (const rule of config.recommendations) {
    if (rule.when.party !== undefined && rule.when.party !== party) {
      continue;
    }
    if (rule.when.objective !== undefined && !selectedSet.has(rule.when.objective)) {
      continue;
    }
    if (
      rule.when.trigger !== undefined &&
      (trigger === undefined || rule.when.trigger !== trigger)
    ) {
      continue;
    }

    const remainingObjectives = rule.suggestObjectives?.filter((obj) => !selectedSet.has(obj));
    const hasObjectives = remainingObjectives !== undefined && remainingObjectives.length > 0;
    const hasTemplates = rule.suggestTemplates !== undefined && rule.suggestTemplates.length > 0;

    if (!hasObjectives && !hasTemplates) {
      continue;
    }

    matched.push(
      Object.freeze({
        ...(hasObjectives ? { suggestObjectives: Object.freeze([...remainingObjectives]) } : {}),
        ...(hasTemplates ? { suggestTemplates: Object.freeze([...rule.suggestTemplates!]) } : {}),
        ...(rule.note !== undefined ? { note: rule.note } : {}),
      }),
    );
  }

  return Object.freeze(matched);
}

const reportSectionRank = new Map<ReportSectionKey, number>(
  REPORT_SECTION_ORDER.map((key, idx) => [key, idx] as const),
);

function orderReportSections(sections: readonly ReportSectionKey[]): readonly ReportSectionKey[] {
  const unique = [...new Set(sections)];
  unique.sort((a, b) => {
    const rankA = reportSectionRank.get(a) ?? Number.MAX_SAFE_INTEGER;
    const rankB = reportSectionRank.get(b) ?? Number.MAX_SAFE_INTEGER;
    return rankA - rankB;
  });
  return Object.freeze(unique);
}

/**
 * Resolves `(party, objectives, context?)` against `content/audit-profiles.yaml` into a deeply
 * frozen `ResolvedProfile` (SPEC FR-90, FR-91, FR-95, FR-96, FR-102 & PLAN 1.8).
 *
 * - `objectives[0]` is the primary objective and determines `reportTitle`.
 * - All unioned collections (`requiredFields`, `optionalFields`, `modules`, `suggestedTemplates`,
 *   `reportSections`, `publishGates`, `recommendations`) follow canonical config / FR-102 order,
 *   guaranteeing that objective ordering changes **only** `reportTitle`.
 * - Finding scheme `CONFORMITY` wins over `RISK_LEVEL`.
 */
export function resolveProfile(
  config: AuditProfilesConfig,
  party: AuditParty,
  objectives: readonly AuditObjective[],
  context?: ProfileResolutionContext,
): ResolvedProfile {
  const partyDef = getPartyDef(config, party);

  if (objectives.length === 0) {
    throw new Error('At least one audit objective is required');
  }

  const objectiveMap = getObjectiveMap(config);
  for (const objective of objectives) {
    if (!objectiveMap.has(objective)) {
      throw new Error(`Unknown audit objective "${String(objective)}"`);
    }
  }

  const primaryObjectiveDef = objectiveMap.get(objectives[0]!)!;
  const selectedSet = new Set<AuditObjective>(objectives);
  const canonicalObjectives = config.objectives.filter((o) => selectedSet.has(o.key));

  const partySource: ResolvedFieldSource = Object.freeze({ kind: 'party', party: partyDef.key });

  const requiredFields: ResolvedProfileField[] = [
    ...partyDef.requiredFields.map((field) => freezeResolvedField(field, partySource)),
  ];
  const optionalFields: ResolvedProfileField[] = [
    ...(partyDef.optionalFields ?? []).map((field) => freezeResolvedField(field, partySource)),
  ];

  for (const objDef of canonicalObjectives) {
    const objSource: ResolvedFieldSource = Object.freeze({
      kind: 'objective',
      objective: objDef.key,
    });
    for (const field of objDef.requiredFields ?? []) {
      requiredFields.push(freezeResolvedField(field, objSource));
    }
    for (const field of objDef.optionalFields ?? []) {
      optionalFields.push(freezeResolvedField(field, objSource));
    }
  }

  const modules = dedupe<ModuleKey>([
    ...(partyDef.modules ?? []),
    ...canonicalObjectives.flatMap((o) => o.modules),
  ]);

  const suggestedTemplates = dedupe<string>(
    canonicalObjectives.flatMap((o) => o.suggestedTemplates),
  );

  const candidateSchemes: FindingSchemeType[] = [
    partyDef.findingScheme,
    ...canonicalObjectives.flatMap((o) => (o.findingScheme !== undefined ? [o.findingScheme] : [])),
  ];
  const findingScheme: FindingSchemeType = candidateSchemes.includes(FindingScheme.CONFORMITY)
    ? FindingScheme.CONFORMITY
    : FindingScheme.RISK_LEVEL;

  const rawSchemeDef = config.findingSchemes[findingScheme];
  if (!rawSchemeDef) {
    throw new Error(`Missing findingScheme definition "${findingScheme}" in audit profiles config`);
  }

  const reportSections = orderReportSections([
    ...partyDef.reportSections,
    ...canonicalObjectives.flatMap((o) => o.reportSections),
  ]);

  const publishGates = dedupe<GateKey>([
    ...partyDef.publishGates,
    ...canonicalObjectives.flatMap((o) => o.publishGates),
  ]);

  const reportTitle = formatReportTitle(primaryObjectiveDef.reportTitle, context);
  const retestReportTitle =
    primaryObjectiveDef.retestReportTitle !== undefined
      ? formatReportTitle(primaryObjectiveDef.retestReportTitle, context)
      : null;
  const summaryPosition: SummaryPositionType =
    primaryObjectiveDef.summaryPosition ?? SummaryPosition.AFTER_SECTIONS;
  const recommendations = recommend(config, party, objectives, context?.trigger);

  return Object.freeze({
    auditeeIsSelf: partyDef.auditeeIsSelf,
    requiredFields: Object.freeze(requiredFields),
    optionalFields: Object.freeze(optionalFields),
    modules,
    suggestedTemplates,
    findingScheme,
    findingSchemeDef: freezeFindingSchemeDef(rawSchemeDef),
    reportAudience: partyDef.reportAudience,
    reportTitle,
    retestReportTitle,
    summaryPosition,
    reportSections,
    publishGates,
    recommendations,
  });
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function fieldPath(field: ResolvedProfileField): string {
  return field.source.kind === 'party'
    ? `partyDetails.${field.key}`
    : `objectiveDetails.${field.source.objective}.${field.key}`;
}

function makeFieldError(
  field: ResolvedProfileField,
  code: AuditDetailErrorCode,
  message: string,
): AuditDetailFieldError {
  return Object.freeze({
    field: field.key,
    path: fieldPath(field),
    source: field.source,
    code,
    message,
  });
}

function validateSingleField(
  field: ResolvedProfileField,
  rawValue: unknown,
  isRequired: boolean,
): AuditDetailFieldError | null {
  if (rawValue === undefined || rawValue === null) {
    return isRequired
      ? makeFieldError(field, 'REQUIRED', `${field.label} (${field.key}) is required`)
      : null;
  }

  switch (field.type) {
    case 'text': {
      if (typeof rawValue !== 'string') {
        return makeFieldError(field, 'INVALID_TYPE', `${field.label} must be a string`);
      }
      if (rawValue.trim().length === 0) {
        return isRequired
          ? makeFieldError(field, 'REQUIRED', `${field.label} (${field.key}) is required`)
          : makeFieldError(field, 'INVALID_VALUE', `${field.label} must not be empty`);
      }
      if (rawValue.length > MAX_LONG_TEXT_LENGTH) {
        return makeFieldError(
          field,
          'INVALID_VALUE',
          `${field.label} must be at most ${MAX_LONG_TEXT_LENGTH} characters`,
        );
      }
      return null;
    }

    case 'auditee': {
      if (typeof rawValue !== 'string') {
        return makeFieldError(field, 'INVALID_TYPE', `${field.label} must be a string ID`);
      }
      const trimmed = rawValue.trim();
      if (trimmed.length === 0) {
        return isRequired
          ? makeFieldError(field, 'REQUIRED', `${field.label} (${field.key}) is required`)
          : makeFieldError(field, 'INVALID_VALUE', `${field.label} must not be empty`);
      }
      if (trimmed.length > MAX_SHORT_TEXT_LENGTH) {
        return makeFieldError(
          field,
          'INVALID_VALUE',
          `${field.label} must be at most ${MAX_SHORT_TEXT_LENGTH} characters`,
        );
      }
      return null;
    }

    case 'enum': {
      if (typeof rawValue !== 'string') {
        return makeFieldError(field, 'INVALID_TYPE', `${field.label} must be a string`);
      }
      if (rawValue.trim().length === 0) {
        return isRequired
          ? makeFieldError(field, 'REQUIRED', `${field.label} (${field.key}) is required`)
          : makeFieldError(field, 'INVALID_VALUE', `${field.label} must not be empty`);
      }
      const allowed = field.options ?? [];
      if (!allowed.includes(rawValue)) {
        return makeFieldError(
          field,
          'INVALID_VALUE',
          `${field.label} must be one of: ${allowed.join(', ')}`,
        );
      }
      return null;
    }

    case 'trigger': {
      if (typeof rawValue !== 'string') {
        return makeFieldError(field, 'INVALID_TYPE', `${field.label} must be a string`);
      }
      if (rawValue.trim().length === 0) {
        return isRequired
          ? makeFieldError(field, 'REQUIRED', `${field.label} (${field.key}) is required`)
          : makeFieldError(field, 'INVALID_VALUE', `${field.label} must not be empty`);
      }
      if (
        !EventTriggerSchema.safeParse(rawValue).success ||
        (field.options !== undefined && !field.options.includes(rawValue))
      ) {
        return makeFieldError(field, 'INVALID_VALUE', `${field.label} is not a valid trigger`);
      }
      return null;
    }

    case 'list': {
      if (!Array.isArray(rawValue)) {
        return makeFieldError(field, 'INVALID_TYPE', `${field.label} must be an array of strings`);
      }
      if (isRequired && rawValue.length === 0) {
        return makeFieldError(
          field,
          'REQUIRED',
          `${field.label} (${field.key}) requires at least one entry`,
        );
      }
      if (rawValue.length > MAX_LIST_ITEMS) {
        return makeFieldError(
          field,
          'INVALID_VALUE',
          `${field.label} must contain at most ${MAX_LIST_ITEMS} items`,
        );
      }
      for (const entry of rawValue) {
        if (typeof entry !== 'string') {
          return makeFieldError(field, 'INVALID_TYPE', `${field.label} items must all be strings`);
        }
        if (entry.trim().length === 0 || entry.length > MAX_SINGLE_LINE_TEXT_LENGTH) {
          return makeFieldError(
            field,
            'INVALID_VALUE',
            `${field.label} items must be non-empty strings of at most ${MAX_SINGLE_LINE_TEXT_LENGTH} characters`,
          );
        }
      }
      return null;
    }

    case 'frameworkList': {
      if (!Array.isArray(rawValue)) {
        return makeFieldError(
          field,
          'INVALID_TYPE',
          `${field.label} must be an array of framework keys`,
        );
      }
      if (isRequired && rawValue.length === 0) {
        return makeFieldError(
          field,
          'REQUIRED',
          `${field.label} (${field.key}) requires at least one framework`,
        );
      }
      if (rawValue.length > MAX_LIST_ITEMS) {
        return makeFieldError(
          field,
          'INVALID_VALUE',
          `${field.label} must contain at most ${MAX_LIST_ITEMS} frameworks`,
        );
      }
      const seen = new Set<string>();
      for (const entry of rawValue) {
        if (typeof entry !== 'string') {
          return makeFieldError(
            field,
            'INVALID_TYPE',
            `${field.label} items must all be framework key strings`,
          );
        }
        const trimmed = entry.trim();
        if (
          trimmed.length === 0 ||
          trimmed.length > MAX_SHORT_TEXT_LENGTH ||
          !frameworkKeyRegex.test(trimmed)
        ) {
          return makeFieldError(
            field,
            'INVALID_VALUE',
            `${field.label} contains invalid framework key "${entry}"`,
          );
        }
        if (seen.has(trimmed)) {
          return makeFieldError(
            field,
            'INVALID_VALUE',
            `${field.label} contains duplicate framework key "${trimmed}"`,
          );
        }
        seen.add(trimmed);
      }
      return null;
    }

    case 'number': {
      if (typeof rawValue !== 'number' || !Number.isFinite(rawValue)) {
        return makeFieldError(field, 'INVALID_TYPE', `${field.label} must be a finite number`);
      }
      if (field.key === 'riskAppetite') {
        if (!Number.isInteger(rawValue) || rawValue < 1 || rawValue > 25) {
          return makeFieldError(
            field,
            'INVALID_VALUE',
            `${field.label} must be an integer between 1 and 25`,
          );
        }
      } else if (field.key === 'correctiveActionDeadlineDays') {
        if (!Number.isInteger(rawValue) || rawValue < 1 || rawValue > 3650) {
          return makeFieldError(
            field,
            'INVALID_VALUE',
            `${field.label} must be an integer between 1 and 3650`,
          );
        }
      }
      return null;
    }

    case 'date': {
      if (typeof rawValue !== 'string') {
        return makeFieldError(field, 'INVALID_TYPE', `${field.label} must be a string`);
      }
      if (rawValue.trim().length === 0) {
        return isRequired
          ? makeFieldError(field, 'REQUIRED', `${field.label} (${field.key}) is required`)
          : makeFieldError(field, 'INVALID_VALUE', `${field.label} must not be empty`);
      }
      if (!isoDateOrDateTime.safeParse(rawValue).success) {
        return makeFieldError(
          field,
          'INVALID_VALUE',
          `${field.label} must be a valid ISO-8601 date or datetime`,
        );
      }
      return null;
    }

    case 'dateRange': {
      if (!isPlainRecord(rawValue)) {
        return makeFieldError(
          field,
          'INVALID_TYPE',
          `${field.label} must be an object with start and end dates`,
        );
      }
      const parsed = DateRangeSchema.safeParse(rawValue);
      if (!parsed.success) {
        const firstIssue = parsed.error.issues[0];
        const detail = firstIssue ? firstIssue.message : 'invalid date range';
        return makeFieldError(field, 'INVALID_VALUE', `${field.label}: ${detail}`);
      }
      return null;
    }

    case 'rulesOfEngagement': {
      if (!isPlainRecord(rawValue)) {
        return makeFieldError(
          field,
          'INVALID_TYPE',
          `${field.label} must be a rules of engagement object`,
        );
      }
      const parsed = RulesOfEngagementSchema.safeParse(rawValue);
      if (!parsed.success) {
        const firstIssue = parsed.error.issues[0];
        const subPath =
          firstIssue && firstIssue.path.length > 0 ? `${firstIssue.path.join('.')}: ` : '';
        const detail = firstIssue
          ? `${subPath}${firstIssue.message}`
          : 'invalid rules of engagement';
        return makeFieldError(field, 'INVALID_VALUE', `${field.label}: ${detail}`);
      }
      return null;
    }

    default: {
      const exhaustive: never = field.type;
      throw new RangeError(`Unknown profile field type: ${String(exhaustive)}`);
    }
  }
}

/**
 * Validates `partyDetails` and `objectiveDetails` against a `ResolvedProfile` (SPEC FR-91, PLAN 1.8).
 *
 * - Supports SPEC §8 nested `objectiveDetails` (`{ COMPLIANCE: { frameworks: [...] } }`) as well
 *   as flat `{ frameworks: [...] }` payloads when no objective-key buckets are used.
 * - Uses `Object.hasOwn` to prevent `Object.prototype` property leakage and `Object.fromEntries`
 *   so hostile field keys such as `"__proto__"` cannot mutate `fieldErrors`'s prototype.
 */
export function validateAuditDetails(
  profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'>,
  partyDetails: unknown,
  objectiveDetails: unknown,
): AuditDetailsValidationResult {
  const errors: AuditDetailFieldError[] = [];

  if (partyDetails !== undefined && partyDetails !== null && !isPlainRecord(partyDetails)) {
    errors.push(
      Object.freeze({
        field: 'partyDetails',
        path: 'partyDetails',
        source: null,
        code: 'INVALID_TYPE',
        message: 'partyDetails must be a JSON object',
      }),
    );
  }

  if (
    objectiveDetails !== undefined &&
    objectiveDetails !== null &&
    !isPlainRecord(objectiveDetails)
  ) {
    errors.push(
      Object.freeze({
        field: 'objectiveDetails',
        path: 'objectiveDetails',
        source: null,
        code: 'INVALID_TYPE',
        message: 'objectiveDetails must be a JSON object',
      }),
    );
  }

  const partyRecord = isPlainRecord(partyDetails) ? partyDetails : {};
  const objRecord = isPlainRecord(objectiveDetails) ? objectiveDetails : {};
  const hasNestedObjectiveKeys = AuditObjectiveValues.some((objKey) =>
    Object.hasOwn(objRecord, objKey),
  );

  const allProfileFields: readonly {
    readonly field: ResolvedProfileField;
    readonly required: boolean;
  }[] = [
    ...profile.requiredFields.map((field) => ({ field, required: true })),
    ...profile.optionalFields.map((field) => ({ field, required: false })),
  ];

  const referencedObjectives = new Set<AuditObjective>();
  for (const { field } of allProfileFields) {
    if (field.source.kind === 'objective') {
      referencedObjectives.add(field.source.objective);
    }
  }

  for (const objKey of referencedObjectives) {
    if (Object.hasOwn(objRecord, objKey)) {
      const bucket = objRecord[objKey];
      if (bucket !== undefined && bucket !== null && !isPlainRecord(bucket)) {
        errors.push(
          Object.freeze({
            field: objKey,
            path: `objectiveDetails.${objKey}`,
            source: Object.freeze({ kind: 'objective', objective: objKey }),
            code: 'INVALID_TYPE',
            message: `objectiveDetails.${objKey} must be a JSON object`,
          }),
        );
      }
    }
  }

  const resolvedValues = new Map<string, unknown>();

  for (const { field, required } of allProfileFields) {
    let rawValue: unknown;
    if (field.source.kind === 'party') {
      rawValue = Object.hasOwn(partyRecord, field.key) ? partyRecord[field.key] : undefined;
    } else {
      const objKey = field.source.objective;
      if (Object.hasOwn(objRecord, objKey)) {
        const bucket = objRecord[objKey];
        rawValue =
          isPlainRecord(bucket) && Object.hasOwn(bucket, field.key) ? bucket[field.key] : undefined;
      } else if (!hasNestedObjectiveKeys && Object.hasOwn(objRecord, field.key)) {
        rawValue = objRecord[field.key];
      } else {
        rawValue = undefined;
      }
    }

    const path = fieldPath(field);
    const error = validateSingleField(field, rawValue, required);
    if (error !== null) {
      errors.push(error);
    } else {
      resolvedValues.set(path, rawValue);
    }
  }

  // Cross-field check for EVENT_DRIVEN: completion deadline must not precede event triggerDate.
  const triggerDateField = allProfileFields.find(
    ({ field }) =>
      field.source.kind === 'objective' &&
      field.source.objective === 'EVENT_DRIVEN' &&
      field.key === 'triggerDate',
  )?.field;
  const deadlineField = allProfileFields.find(
    ({ field }) =>
      field.source.kind === 'objective' &&
      field.source.objective === 'EVENT_DRIVEN' &&
      field.key === 'deadline',
  )?.field;

  if (triggerDateField && deadlineField) {
    const triggerDateVal = resolvedValues.get(fieldPath(triggerDateField));
    const deadlineVal = resolvedValues.get(fieldPath(deadlineField));
    if (typeof triggerDateVal === 'string' && typeof deadlineVal === 'string') {
      if (Date.parse(deadlineVal) < Date.parse(triggerDateVal)) {
        errors.push(
          makeFieldError(
            deadlineField,
            'INVALID_VALUE',
            'Deadline for audit completion must not be earlier than the date of the event',
          ),
        );
      }
    }
  }

  // Validate optional EVENT_DRIVEN workspace narrative fields (`rootCause`, `lessonsLearned`) when supplied.
  const hasEventDrivenFields = allProfileFields.some(
    ({ field }) => field.source.kind === 'objective' && field.source.objective === 'EVENT_DRIVEN',
  );
  if (hasEventDrivenFields) {
    const eventBucket =
      Object.hasOwn(objRecord, 'EVENT_DRIVEN') && isPlainRecord(objRecord.EVENT_DRIVEN)
        ? objRecord.EVENT_DRIVEN
        : !hasNestedObjectiveKeys
          ? objRecord
          : null;
    if (eventBucket !== null) {
      for (const extraKey of ['rootCause', 'lessonsLearned'] as const) {
        if (!Object.hasOwn(eventBucket, extraKey)) {
          continue;
        }
        const rawExtra = eventBucket[extraKey];
        if (rawExtra === undefined || rawExtra === null) {
          continue;
        }
        if (typeof rawExtra !== 'string') {
          errors.push(
            Object.freeze({
              field: extraKey,
              path: `objectiveDetails.EVENT_DRIVEN.${extraKey}`,
              source: Object.freeze({ kind: 'objective', objective: 'EVENT_DRIVEN' }),
              code: 'INVALID_TYPE',
              message: `${extraKey} must be a string`,
            }),
          );
        } else if (rawExtra.trim().length > MAX_LONG_TEXT_LENGTH) {
          errors.push(
            Object.freeze({
              field: extraKey,
              path: `objectiveDetails.EVENT_DRIVEN.${extraKey}`,
              source: Object.freeze({ kind: 'objective', objective: 'EVENT_DRIVEN' }),
              code: 'INVALID_VALUE',
              message: `${extraKey} must be at most ${MAX_LONG_TEXT_LENGTH} characters`,
            }),
          );
        }
      }
    }
  }

  const keyCounts = new Map<string, number>();
  for (const { field } of allProfileFields) {
    keyCounts.set(field.key, (keyCounts.get(field.key) ?? 0) + 1);
  }

  const fieldErrorPairs: [string, string][] = [];
  const seenErrorKeys = new Set<string>();
  for (const err of errors) {
    const mapKey = (keyCounts.get(err.field) ?? 0) > 1 ? err.path : err.field;
    if (!seenErrorKeys.has(mapKey)) {
      seenErrorKeys.add(mapKey);
      fieldErrorPairs.push([mapKey, err.message]);
    }
  }

  return Object.freeze({
    valid: errors.length === 0,
    errors: Object.freeze(errors),
    fieldErrors: Object.freeze(Object.fromEntries(fieldErrorPairs)),
  });
}

// ---- Profile capability & draft-validation helpers (Task 5.4 / FR-95) ----

/**
 * Returns `true` when the resolved profile uses the `CONFORMITY` finding scheme, requiring a
 * conformity classification on every reportable finding (`FR-95`, `PLAN 5.4`).
 */
export function doesProfileUseConformityScheme(
  profile: Pick<ResolvedProfile, 'findingScheme'>,
): boolean {
  return profile.findingScheme === FindingScheme.CONFORMITY;
}

/**
 * Returns `true` when the resolved profile includes an external audit opinion section or gate
 * (`FR-95`, `PLAN 5.4`), driving the Opinion & attestation workspace module without hardcoded
 * party/objective checks.
 */
export function doesProfileIncludeOpinion(
  profile: Pick<ResolvedProfile, 'reportSections' | 'publishGates'>,
): boolean {
  return (
    profile.reportSections.includes('opinion') || profile.publishGates.includes('opinion_recorded')
  );
}

/**
 * Returns `true` when the resolved profile enforces an independence declaration before leaving
 * `DRAFT` (`FR-95`, `PLAN 5.4`).
 */
export function doesProfileRequireIndependenceDeclaration(
  profile: Pick<ResolvedProfile, 'publishGates'>,
): boolean {
  return profile.publishGates.includes('independence_declaration_present');
}

/**
 * Returns `true` when the resolved profile enforces signed Rules of Engagement before leaving
 * `DRAFT` (`FR-99`, `PLAN 5.8`).
 */
export function doesProfileRequireSignedRulesOfEngagement(
  profile: Pick<ResolvedProfile, 'publishGates'>,
): boolean {
  return profile.publishGates.includes('rules_of_engagement_signed');
}

/**
 * Derives a `DRAFT`-stage detail validation profile from `profile` (`FR-95`, `FR-99`, `PLAN 5.4`, `PLAN 5.8`):
 * - When `profile.publishGates` includes `independence_declaration_present`, `independenceDeclaration`
 *   may be deferred while the audit remains in `DRAFT`.
 * - When `profile.publishGates` includes `rules_of_engagement_signed`, `rulesOfEngagement`
 *   may be deferred while the audit remains in `DRAFT` (so the signed RoE document can be uploaded
 *   as audit evidence before transitioning `DRAFT -> IN_PROGRESS`).
 * Whenever provided in `DRAFT`, deferred fields are still validated against their profile schemas.
 */
export function toDraftValidationProfile(
  profile: Pick<ResolvedProfile, 'requiredFields' | 'optionalFields' | 'publishGates'>,
): Pick<ResolvedProfile, 'requiredFields' | 'optionalFields'> {
  const deferIndependence = doesProfileRequireIndependenceDeclaration(profile);
  const deferRoe = doesProfileRequireSignedRulesOfEngagement(profile);
  if (!deferIndependence && !deferRoe) {
    return {
      requiredFields: profile.requiredFields,
      optionalFields: profile.optionalFields,
    };
  }

  const deferredFields: ResolvedProfileField[] = [];
  const remainingRequired: ResolvedProfileField[] = [];
  for (const field of profile.requiredFields) {
    if (
      (deferIndependence && field.key === 'independenceDeclaration') ||
      (deferRoe && field.key === 'rulesOfEngagement')
    ) {
      deferredFields.push(field);
    } else {
      remainingRequired.push(field);
    }
  }

  if (deferredFields.length === 0) {
    return {
      requiredFields: profile.requiredFields,
      optionalFields: profile.optionalFields,
    };
  }

  return Object.freeze({
    requiredFields: Object.freeze(remainingRequired),
    optionalFields: Object.freeze([...profile.optionalFields, ...deferredFields]),
  });
}
