import { z } from 'zod';

import { parseCvss4Vector } from './cvss.js';
import {
  ActionStatusSchema,
  AuditObjectiveSchema,
  AuditObjectiveValues,
  AuditOpinionSchema,
  AuditPartySchema,
  AuditPartyValues,
  AuditStatusSchema,
  ControlStatusSchema,
  EventTriggerSchema,
  EvidenceRequestStatusSchema,
  FindingClassificationSchema,
  FindingSchemeSchema,
  FindingStatusSchema,
  FrameworkKindSchema,
  GateKeySchema,
  HttpMethodSchema,
  ItemResultSchema,
  ModuleKeySchema,
  ProfileFieldTypeSchema,
  ReportSectionKeySchema,
  RetestOutcomeSchema,
  RiskLevelSchema,
  SummaryPositionSchema,
  TargetTypeSchema,
  type TargetType,
} from './enums.js';
import { MAX_EVIDENCE_FILENAME_LENGTH, MAX_EVIDENCE_SIZE_BYTES } from './evidence.js';

export const MAX_SHORT_TEXT_LENGTH = 200;
export const MAX_SINGLE_LINE_TEXT_LENGTH = 2_000;
export const MAX_LONG_TEXT_LENGTH = 20_000;
export const MAX_LIST_ITEMS = 200;
export const MAX_FRAMEWORK_CONTROLS = 5_000;
export const MAX_TEMPLATE_YAML_LENGTH = 500_000;

const shortString = z.string().trim().min(1).max(MAX_SHORT_TEXT_LENGTH);
const singleLineString = z.string().trim().min(1).max(MAX_SINGLE_LINE_TEXT_LENGTH);
const longTextString = z.string().trim().min(1).max(MAX_LONG_TEXT_LENGTH);
const boundedUrl = z.url({ protocol: /^https?$/ }).max(MAX_SINGLE_LINE_TEXT_LENGTH);
const boundedEmail = z.email().max(320);
const isoDateOrDateTime = z.union([z.iso.datetime(), z.iso.date()]);

function stripTopLevelExtensionKeys(input: unknown): unknown {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    return input;
  }

  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (!key.startsWith('x-')) {
      cleaned[key] = value;
    }
  }
  return cleaned;
}

// ---- Template content schema (SPEC §8.1) ----

export const ControlReferenceSchema = z
  .string()
  .trim()
  .max(MAX_SHORT_TEXT_LENGTH)
  .regex(/^[^/\s]+\/[^/\s]+$/, 'Control reference must use "<frameworkKey>/<controlId>" format');

export const TemplateItemSchema = z.strictObject({
  key: shortString,
  title: singleLineString,
  why: longTextString,
  howToTest: z.array(longTextString).min(1).max(MAX_LIST_ITEMS),
  passCriteria: longTextString,
  tools: z.array(singleLineString).max(MAX_LIST_ITEMS),
  references: z.array(singleLineString).max(MAX_LIST_ITEMS),
  defaultSeverity: RiskLevelSchema,
  appliesTo: z.array(TargetTypeSchema).min(1).max(MAX_LIST_ITEMS),
  remediationHint: longTextString,
  controls: z.array(ControlReferenceSchema).max(MAX_LIST_ITEMS).optional(),
  triggers: z.array(EventTriggerSchema).min(1).max(MAX_LIST_ITEMS).optional(),
});
export type TemplateItem = z.infer<typeof TemplateItemSchema>;

export const TemplateAreaSchema = z.strictObject({
  key: shortString,
  number: z.number().int().min(1),
  title: singleLineString,
  objective: longTextString,
  items: z.array(TemplateItemSchema).min(1).max(MAX_LIST_ITEMS),
});
export type TemplateArea = z.infer<typeof TemplateAreaSchema>;

export const TemplateKeySchema = z
  .string()
  .trim()
  .max(MAX_SHORT_TEXT_LENGTH)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, 'Template key must be lowercase kebab-case');

function refineTemplateAreas(
  areas: readonly TemplateArea[],
  ownerLabel: string,
  ctx: z.RefinementCtx,
): void {
  const seenAreaKeys = new Set<string>();
  const seenItemKeys = new Set<string>();

  for (const [areaIdx, area] of areas.entries()) {
    if (area.number !== areaIdx + 1) {
      ctx.addIssue({
        code: 'custom',
        path: ['areas', areaIdx, 'number'],
        message: `Area numbers must be contiguous starting at 1 (expected ${areaIdx + 1}, got ${area.number})`,
      });
    }

    if (seenAreaKeys.has(area.key)) {
      ctx.addIssue({
        code: 'custom',
        path: ['areas', areaIdx, 'key'],
        message: `Duplicate area key "${area.key}" in ${ownerLabel}`,
      });
    }
    seenAreaKeys.add(area.key);

    for (const [itemIdx, item] of area.items.entries()) {
      if (seenItemKeys.has(item.key)) {
        ctx.addIssue({
          code: 'custom',
          path: ['areas', areaIdx, 'items', itemIdx, 'key'],
          message: `Duplicate item key "${item.key}" in ${ownerLabel}`,
        });
      }
      seenItemKeys.add(item.key);
    }
  }
}

const TemplateContentObjectSchema = z
  .strictObject({
    key: TemplateKeySchema,
    name: singleLineString,
    version: z.number().int().min(1),
    description: longTextString.optional(),
    objectives: z.array(AuditObjectiveSchema).min(1).max(MAX_LIST_ITEMS),
    recommendedParties: z.array(AuditPartySchema).min(1).max(MAX_LIST_ITEMS),
    reportTitle: singleLineString.optional(),
    areas: z.array(TemplateAreaSchema).min(1).max(MAX_LIST_ITEMS),
  })
  .superRefine((template, ctx) => {
    refineTemplateAreas(template.areas, `template "${template.key}"`, ctx);
  });

export const TemplateContentSchema = z.preprocess(
  stripTopLevelExtensionKeys,
  TemplateContentObjectSchema,
);
export type TemplateContent = z.infer<typeof TemplateContentSchema>;

export const TemplateVersionInputSchema = z
  .strictObject({
    key: TemplateKeySchema.optional(),
    version: z.number().int().min(1).optional(),
    name: singleLineString,
    description: longTextString.optional(),
    objectives: z.array(AuditObjectiveSchema).min(1).max(MAX_LIST_ITEMS),
    recommendedParties: z.array(AuditPartySchema).min(1).max(MAX_LIST_ITEMS),
    reportTitle: singleLineString.optional(),
    areas: z.array(TemplateAreaSchema).min(1).max(MAX_LIST_ITEMS),
  })
  .superRefine((draft, ctx) => {
    refineTemplateAreas(
      draft.areas,
      draft.key !== undefined ? `template "${draft.key}"` : 'template',
      ctx,
    );
  });
export type TemplateVersionInput = z.infer<typeof TemplateVersionInputSchema>;

export const CloneTemplateInputSchema = z.strictObject({
  key: TemplateKeySchema.optional(),
  name: singleLineString.optional(),
});
export type CloneTemplateInput = z.infer<typeof CloneTemplateInputSchema>;

export const ImportTemplateInputSchema = z.strictObject({
  yaml: z.string().min(1, 'YAML content must not be empty').max(MAX_TEMPLATE_YAML_LENGTH),
});
export type ImportTemplateInput = z.infer<typeof ImportTemplateInputSchema>;

export const ExportTemplateQuerySchema = z.strictObject({
  version: z.coerce.number().int().min(1).optional(),
});
export type ExportTemplateQuery = z.infer<typeof ExportTemplateQuerySchema>;

export const TemplateListQuerySchema = z.strictObject({
  includeSystem: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
});
export type TemplateListQuery = z.infer<typeof TemplateListQuerySchema>;

// ---- Audit profiles config schema (SPEC §8.2) ----

export const ProfileFieldDefSchema = z
  .strictObject({
    key: shortString,
    label: singleLineString,
    type: ProfileFieldTypeSchema,
    options: z.array(shortString).min(1).max(MAX_LIST_ITEMS).optional(),
    default: z
      .union([
        z.string().max(MAX_SINGLE_LINE_TEXT_LENGTH),
        z.number(),
        z.boolean(),
        z.array(z.string().max(MAX_SINGLE_LINE_TEXT_LENGTH)).max(MAX_LIST_ITEMS),
      ])
      .optional(),
    help: longTextString.optional(),
  })
  .superRefine((field, ctx) => {
    if (field.type === 'enum' && (!field.options || field.options.length === 0)) {
      ctx.addIssue({
        code: 'custom',
        path: ['options'],
        message: `Enum field "${field.key}" must declare non-empty options`,
      });
    }

    if (field.type === 'trigger' && field.options) {
      for (const [idx, opt] of field.options.entries()) {
        if (!EventTriggerSchema.safeParse(opt).success) {
          ctx.addIssue({
            code: 'custom',
            path: ['options', idx],
            message: `Unknown trigger option "${opt}" on field "${field.key}"`,
          });
        }
      }
    }
  });
export type ProfileFieldDef = z.infer<typeof ProfileFieldDefSchema>;

function checkUniqueFieldKeys(
  fields: readonly ProfileFieldDef[],
  ctx: z.RefinementCtx,
  ownerLabel: string,
): void {
  const seen = new Set<string>();
  for (const field of fields) {
    if (seen.has(field.key)) {
      ctx.addIssue({
        code: 'custom',
        path: ['requiredFields'],
        message: `Duplicate field key "${field.key}" in ${ownerLabel}`,
      });
    }
    seen.add(field.key);
  }
}

export const PartyProfileDefSchema = z
  .strictObject({
    key: AuditPartySchema,
    label: singleLineString,
    description: longTextString,
    auditeeIsSelf: z.boolean(),
    requiredFields: z.array(ProfileFieldDefSchema).max(MAX_LIST_ITEMS),
    optionalFields: z.array(ProfileFieldDefSchema).max(MAX_LIST_ITEMS).optional(),
    findingScheme: FindingSchemeSchema,
    modules: z.array(ModuleKeySchema).max(MAX_LIST_ITEMS).optional(),
    reportAudience: singleLineString,
    reportSections: z.array(ReportSectionKeySchema).max(MAX_LIST_ITEMS),
    publishGates: z.array(GateKeySchema).max(MAX_LIST_ITEMS),
  })
  .superRefine((party, ctx) => {
    checkUniqueFieldKeys(
      [...party.requiredFields, ...(party.optionalFields ?? [])],
      ctx,
      `party "${party.key}"`,
    );
  });
export type PartyProfileDef = z.infer<typeof PartyProfileDefSchema>;

export const ObjectiveProfileDefSchema = z
  .strictObject({
    key: AuditObjectiveSchema,
    label: singleLineString,
    question: singleLineString,
    findingScheme: FindingSchemeSchema.optional(),
    modules: z.array(ModuleKeySchema).max(MAX_LIST_ITEMS),
    suggestedTemplates: z.array(shortString).min(1).max(MAX_LIST_ITEMS),
    requiredFields: z.array(ProfileFieldDefSchema).max(MAX_LIST_ITEMS).optional(),
    optionalFields: z.array(ProfileFieldDefSchema).max(MAX_LIST_ITEMS).optional(),
    reportTitle: singleLineString,
    retestReportTitle: singleLineString.optional(),
    summaryPosition: SummaryPositionSchema.optional(),
    reportSections: z.array(ReportSectionKeySchema).max(MAX_LIST_ITEMS),
    publishGates: z.array(GateKeySchema).max(MAX_LIST_ITEMS),
  })
  .superRefine((objective, ctx) => {
    checkUniqueFieldKeys(
      [...(objective.requiredFields ?? []), ...(objective.optionalFields ?? [])],
      ctx,
      `objective "${objective.key}"`,
    );
  });
export type ObjectiveProfileDef = z.infer<typeof ObjectiveProfileDefSchema>;

export const FindingClassificationDefSchema = z.strictObject({
  key: FindingClassificationSchema,
  label: singleLineString,
  help: longTextString,
});
export type FindingClassificationDef = z.infer<typeof FindingClassificationDefSchema>;

export const FindingSchemeDefSchema = z.strictObject({
  description: longTextString,
  classifications: z.array(FindingClassificationDefSchema).min(1).max(MAX_LIST_ITEMS).optional(),
  opinions: z.array(AuditOpinionSchema).min(1).max(MAX_LIST_ITEMS).optional(),
});
export type FindingSchemeDef = z.infer<typeof FindingSchemeDefSchema>;

export const ProfileRecommendationSchema = z.strictObject({
  when: z
    .strictObject({
      party: AuditPartySchema.optional(),
      objective: AuditObjectiveSchema.optional(),
      trigger: EventTriggerSchema.optional(),
    })
    .refine(
      (when) =>
        when.party !== undefined || when.objective !== undefined || when.trigger !== undefined,
      {
        message:
          'Recommendation condition must define at least one of party, objective, or trigger',
      },
    ),
  suggestObjectives: z.array(AuditObjectiveSchema).min(1).max(MAX_LIST_ITEMS).optional(),
  suggestTemplates: z.array(shortString).min(1).max(MAX_LIST_ITEMS).optional(),
  note: longTextString.optional(),
});
export type ProfileRecommendation = z.infer<typeof ProfileRecommendationSchema>;

export const AuditProfilesConfigSchema = z
  .strictObject({
    version: z.number().int().min(1),
    parties: z.array(PartyProfileDefSchema).min(1).max(MAX_LIST_ITEMS),
    objectives: z.array(ObjectiveProfileDefSchema).min(1).max(MAX_LIST_ITEMS),
    findingSchemes: z.partialRecord(FindingSchemeSchema, FindingSchemeDefSchema),
    recommendations: z.array(ProfileRecommendationSchema).max(MAX_LIST_ITEMS),
  })
  .superRefine((config, ctx) => {
    const seenParties = new Set<string>();
    for (const [idx, party] of config.parties.entries()) {
      if (seenParties.has(party.key)) {
        ctx.addIssue({
          code: 'custom',
          path: ['parties', idx, 'key'],
          message: `Duplicate party "${party.key}" in audit profiles config`,
        });
      }
      seenParties.add(party.key);

      if (!config.findingSchemes[party.findingScheme]) {
        ctx.addIssue({
          code: 'custom',
          path: ['parties', idx, 'findingScheme'],
          message: `Party "${party.key}" references undefined findingScheme "${party.findingScheme}"`,
        });
      }
    }

    for (const expectedParty of AuditPartyValues) {
      if (!seenParties.has(expectedParty)) {
        ctx.addIssue({
          code: 'custom',
          path: ['parties'],
          message: `Missing required party definition "${expectedParty}"`,
        });
      }
    }

    const seenObjectives = new Set<string>();
    for (const [idx, objective] of config.objectives.entries()) {
      if (seenObjectives.has(objective.key)) {
        ctx.addIssue({
          code: 'custom',
          path: ['objectives', idx, 'key'],
          message: `Duplicate objective "${objective.key}" in audit profiles config`,
        });
      }
      seenObjectives.add(objective.key);

      if (objective.findingScheme && !config.findingSchemes[objective.findingScheme]) {
        ctx.addIssue({
          code: 'custom',
          path: ['objectives', idx, 'findingScheme'],
          message: `Objective "${objective.key}" references undefined findingScheme "${objective.findingScheme}"`,
        });
      }
    }

    for (const expectedObjective of AuditObjectiveValues) {
      if (!seenObjectives.has(expectedObjective)) {
        ctx.addIssue({
          code: 'custom',
          path: ['objectives'],
          message: `Missing required objective definition "${expectedObjective}"`,
        });
      }
    }
  });
export type AuditProfilesConfig = z.infer<typeof AuditProfilesConfigSchema>;

// ---- Framework catalog schema (SPEC FR-97) ----

export const FrameworkControlDefSchema = z.strictObject({
  id: z
    .string()
    .trim()
    .min(1)
    .max(MAX_SHORT_TEXT_LENGTH)
    .regex(/^[^/\s]+$/, 'Control ID must not contain "/" or whitespace'),
  title: singleLineString,
});
export type FrameworkControlDef = z.infer<typeof FrameworkControlDefSchema>;

export const FrameworkDefSchema = z
  .strictObject({
    key: z
      .string()
      .trim()
      .min(1)
      .max(MAX_SHORT_TEXT_LENGTH)
      .regex(/^[^/\s]+$/, 'Framework key must not contain "/" or whitespace'),
    name: singleLineString,
    kind: FrameworkKindSchema,
    version: z.number().int().min(1).optional(),
    controls: z.array(FrameworkControlDefSchema).min(1).max(MAX_FRAMEWORK_CONTROLS),
  })
  .superRefine((framework, ctx) => {
    const seenControls = new Set<string>();
    for (const [idx, control] of framework.controls.entries()) {
      if (seenControls.has(control.id)) {
        ctx.addIssue({
          code: 'custom',
          path: ['controls', idx, 'id'],
          message: `Duplicate control ID "${control.id}" in framework "${framework.key}"`,
        });
      }
      seenControls.add(control.id);
    }
  });
export type FrameworkDef = z.infer<typeof FrameworkDefSchema>;

export const FrameworkCatalogSchema = z
  .strictObject({
    version: z.number().int().min(1),
    frameworks: z.array(FrameworkDefSchema).min(1).max(MAX_LIST_ITEMS),
  })
  .superRefine((catalog, ctx) => {
    const seenFrameworks = new Set<string>();
    for (const [idx, framework] of catalog.frameworks.entries()) {
      if (seenFrameworks.has(framework.key)) {
        ctx.addIssue({
          code: 'custom',
          path: ['frameworks', idx, 'key'],
          message: `Duplicate framework key "${framework.key}" in catalog`,
        });
      }
      seenFrameworks.add(framework.key);
    }
  });
export type FrameworkCatalog = z.infer<typeof FrameworkCatalogSchema>;

// ---- Domain input and settings schemas (SPEC §4 & §8) ----

export const ContactPersonSchema = z.strictObject({
  name: shortString,
  email: boundedEmail.optional(),
  role: shortString.optional(),
});
export type ContactPerson = z.infer<typeof ContactPersonSchema>;

export const AuditeeInputSchema = z.strictObject({
  name: shortString,
  isSelf: z.boolean().default(false),
  contacts: z.array(ContactPersonSchema).max(MAX_LIST_ITEMS).optional(),
});
export const AuditeeInput = AuditeeInputSchema;
export type AuditeeInput = z.infer<typeof AuditeeInputSchema>;

export const AuditeeUpdateInputSchema = z
  .strictObject({
    name: shortString.optional(),
    contacts: z.array(ContactPersonSchema).max(MAX_LIST_ITEMS).nullable().optional(),
  })
  .superRefine((val, ctx) => {
    if (val.name === undefined && val.contacts === undefined) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one auditee field must be provided',
      });
    }
  });
export type AuditeeUpdateInput = z.infer<typeof AuditeeUpdateInputSchema>;

export const TargetIdentifiersSchema = z.strictObject({
  urls: z.array(boundedUrl).max(MAX_LIST_ITEMS).default([]),
  domains: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
  bundleIds: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
  apiBaseUrls: z.array(boundedUrl).max(MAX_LIST_ITEMS).default([]),
  ipRanges: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
  cloudAccounts: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
});
export type TargetIdentifiers = z.infer<typeof TargetIdentifiersSchema>;
export type TargetIdentifierField = keyof TargetIdentifiers;

/**
 * Per-target-type applicable identifier keys (FR-10, FR-92 & PLAN 3.1):
 * - Web (`WEBSITE` / `WEB_API`): URLs / API base URLs and domains
 * - Mobile (`MOBILE_IOS` / `MOBILE_ANDROID`): bundle/package IDs and store links (`urls`)
 * - Infrastructure (`INFRASTRUCTURE`): IP ranges and cloud accounts
 * - Organization (`ORGANIZATION`): none (whole-org policies, people, and processes)
 * - Other (`OTHER`): URLs, domains, and IP ranges
 */
export const TARGET_IDENTIFIER_FIELDS_BY_TYPE: Readonly<
  Record<TargetType, readonly TargetIdentifierField[]>
> = Object.freeze({
  WEBSITE: Object.freeze(['urls', 'domains'] as const),
  WEB_API: Object.freeze(['apiBaseUrls', 'domains'] as const),
  MOBILE_IOS: Object.freeze(['bundleIds', 'urls'] as const),
  MOBILE_ANDROID: Object.freeze(['bundleIds', 'urls'] as const),
  INFRASTRUCTURE: Object.freeze(['ipRanges', 'cloudAccounts'] as const),
  ORGANIZATION: Object.freeze([] as const),
  OTHER: Object.freeze(['urls', 'domains', 'ipRanges'] as const),
});

export function getIdentifierFieldsForTargetType(
  type: TargetType,
): readonly TargetIdentifierField[] {
  return TARGET_IDENTIFIER_FIELDS_BY_TYPE[type] ?? [];
}

export function normalizeTargetIdentifiersForType(
  type: TargetType,
  rawIdentifiers?: Partial<TargetIdentifiers> | undefined,
): TargetIdentifiers {
  const parsed = TargetIdentifiersSchema.parse(rawIdentifiers ?? {});
  const allowed = new Set<TargetIdentifierField>(getIdentifierFieldsForTargetType(type));

  return {
    urls: allowed.has('urls') ? parsed.urls : [],
    domains: allowed.has('domains') ? parsed.domains : [],
    bundleIds: allowed.has('bundleIds') ? parsed.bundleIds : [],
    apiBaseUrls: allowed.has('apiBaseUrls') ? parsed.apiBaseUrls : [],
    ipRanges: allowed.has('ipRanges') ? parsed.ipRanges : [],
    cloudAccounts: allowed.has('cloudAccounts') ? parsed.cloudAccounts : [],
  };
}

export const TargetTechStackSchema = z.strictObject({
  notes: longTextString.optional(),
  technologies: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
});
export type TargetTechStack = z.infer<typeof TargetTechStackSchema>;

export const TargetInputSchema = z.strictObject({
  auditeeId: shortString,
  name: shortString,
  type: TargetTypeSchema,
  identifiers: TargetIdentifiersSchema.default({
    urls: [],
    domains: [],
    bundleIds: [],
    apiBaseUrls: [],
    ipRanges: [],
    cloudAccounts: [],
  }),
  environment: z.string().trim().min(1).max(100),
  techStack: TargetTechStackSchema.optional(),
  ownerContact: ContactPersonSchema.optional(),
});
export const TargetInput = TargetInputSchema;
export type TargetInput = z.infer<typeof TargetInputSchema>;

export const TargetUpdateInputSchema = z
  .strictObject({
    auditeeId: shortString.optional(),
    name: shortString.optional(),
    type: TargetTypeSchema.optional(),
    identifiers: TargetIdentifiersSchema.optional(),
    environment: z.string().trim().min(1).max(100).optional(),
    techStack: TargetTechStackSchema.nullable().optional(),
    ownerContact: ContactPersonSchema.nullable().optional(),
  })
  .superRefine((val, ctx) => {
    const hasAnyField =
      val.auditeeId !== undefined ||
      val.name !== undefined ||
      val.type !== undefined ||
      val.identifiers !== undefined ||
      val.environment !== undefined ||
      val.techStack !== undefined ||
      val.ownerContact !== undefined;
    if (!hasAnyField) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one target field must be provided',
      });
    }
  });
export type TargetUpdateInput = z.infer<typeof TargetUpdateInputSchema>;

export const TargetListQuerySchema = z.strictObject({
  auditeeId: shortString.optional(),
  type: TargetTypeSchema.optional(),
});
export type TargetListQuery = z.infer<typeof TargetListQuerySchema>;

export const ScopeInputSchema = z
  .strictObject({
    inScope: z.array(singleLineString).min(1).max(MAX_LIST_ITEMS),
    outOfScope: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
    windowStart: isoDateOrDateTime.optional(),
    windowEnd: isoDateOrDateTime.optional(),
  })
  .superRefine((scope, ctx) => {
    if (scope.windowStart && scope.windowEnd) {
      if (Date.parse(scope.windowEnd) < Date.parse(scope.windowStart)) {
        ctx.addIssue({
          code: 'custom',
          path: ['windowEnd'],
          message: 'windowEnd must not be earlier than windowStart',
        });
      }
    }
  });
export const ScopeInput = ScopeInputSchema;
export type ScopeInput = z.infer<typeof ScopeInputSchema>;

export const AuthorizationInputSchema = z.strictObject({
  name: shortString,
  role: shortString,
  date: isoDateOrDateTime,
  documentEvidenceId: shortString.optional(),
});
export const AuthorizationInput = AuthorizationInputSchema;
export type AuthorizationInput = z.infer<typeof AuthorizationInputSchema>;

export const MAX_FINDING_LOCATIONS = 50;
export const CweIdRegex = /^CWE-[1-9][0-9]{0,5}$/;

export const CweIdSchema = z
  .string()
  .trim()
  .regex(CweIdRegex, 'cweId must match CWE-<number> (e.g. CWE-89)');

const singleLineLocationUrl = z
  .string()
  .refine((raw) => !/[\r\n]/.test(raw), 'Location url must be a single line')
  .trim()
  .min(1, 'Location url must not be empty')
  .max(MAX_SINGLE_LINE_TEXT_LENGTH);

const singleLineLocationParameter = z
  .string()
  .refine((raw) => !/[\r\n]/.test(raw), 'Location parameter must be a single line')
  .trim()
  .min(1, 'Location parameter must not be empty')
  .max(MAX_SHORT_TEXT_LENGTH);

export const FindingLocationSchema = z.strictObject({
  url: singleLineLocationUrl,
  method: HttpMethodSchema.optional(),
  parameter: singleLineLocationParameter.optional(),
});
export const FindingLocation = FindingLocationSchema;
export type FindingLocation = z.infer<typeof FindingLocationSchema>;

export const Cvss4VectorInputSchema = z
  .string()
  .trim()
  .max(MAX_SHORT_TEXT_LENGTH)
  .superRefine((val, ctx) => {
    const parsed = parseCvss4Vector(val);
    if (!parsed.ok) {
      ctx.addIssue({
        code: 'custom',
        message: parsed.message,
      });
    }
  });

export const HttpProofTextSchema = z
  .string()
  .max(MAX_LONG_TEXT_LENGTH)
  .refine((val) => !val.includes('\u0000'), {
    message: 'HTTP proof must not contain NUL characters',
  });

/**
 * Unrefined field set for findings. Zod 4 refuses `.partial()`, `.pick()` and `.omit()` on an
 * object that carries refinements, so update/PATCH schemas derive from this base and re-apply
 * `refineFindingInput`.
 *
 * Note (`FR-112`): `cvssScore` is intentionally omitted — the server computes and persists the
 * score exclusively from `cvssVector` via `scoreCvss4`.
 */
export const FindingInputBaseSchema = z.strictObject({
  title: z.string().trim().min(1).max(300),
  description: longTextString,
  affectedAsset: singleLineString.optional(),
  areaKey: shortString,
  linkedItemIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
  likelihood: z.number().int().min(1).max(5),
  impact: z.number().int().min(1).max(5),
  cvssVector: Cvss4VectorInputSchema.optional(),
  cweId: CweIdSchema.optional(),
  affectedLocations: z.array(FindingLocationSchema).max(MAX_FINDING_LOCATIONS).default([]),
  proofRequest: HttpProofTextSchema.optional(),
  proofResponse: HttpProofTextSchema.optional(),
  classification: FindingClassificationSchema.optional(),
  sharedWithAuditee: z.boolean().default(false),
  stepsToReproduce: longTextString.optional(),
  remediation: longTextString.optional(),
  references: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
  internalOnly: z.boolean().default(false),
});

export function refineFindingInput(_finding: unknown, _ctx: z.RefinementCtx): void {
  // Retained as a composable refinement hook for partial/derived finding schemas.
}

export const FindingInputSchema = FindingInputBaseSchema.superRefine(refineFindingInput);
export const FindingInput = FindingInputSchema;
export type FindingInput = z.infer<typeof FindingInputSchema>;
export type FindingCreateRequestInput = z.input<typeof FindingInputSchema>;

export const UpdateFindingInputBaseSchema = z.strictObject({
  title: z.string().trim().min(1).max(300).optional(),
  description: longTextString.optional(),
  affectedAsset: singleLineString.nullable().optional(),
  areaKey: shortString.optional(),
  linkedItemIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
  likelihood: z.number().int().min(1).max(5).optional(),
  impact: z.number().int().min(1).max(5).optional(),
  cvssVector: Cvss4VectorInputSchema.nullable().optional(),
  cweId: CweIdSchema.nullable().optional(),
  affectedLocations: z.array(FindingLocationSchema).max(MAX_FINDING_LOCATIONS).optional(),
  proofRequest: HttpProofTextSchema.nullable().optional(),
  proofResponse: HttpProofTextSchema.nullable().optional(),
  classification: FindingClassificationSchema.nullable().optional(),
  sharedWithAuditee: z.boolean().optional(),
  stepsToReproduce: longTextString.nullable().optional(),
  remediation: longTextString.nullable().optional(),
  references: z.array(singleLineString).max(MAX_LIST_ITEMS).optional(),
  internalOnly: z.boolean().optional(),
  status: FindingStatusSchema.optional(),
});

export const UpdateFindingInputSchema = UpdateFindingInputBaseSchema.superRefine((val, ctx) => {
  const hasAnyField =
    val.title !== undefined ||
    val.description !== undefined ||
    val.affectedAsset !== undefined ||
    val.areaKey !== undefined ||
    val.linkedItemIds !== undefined ||
    val.likelihood !== undefined ||
    val.impact !== undefined ||
    val.cvssVector !== undefined ||
    val.cweId !== undefined ||
    val.affectedLocations !== undefined ||
    val.proofRequest !== undefined ||
    val.proofResponse !== undefined ||
    val.classification !== undefined ||
    val.sharedWithAuditee !== undefined ||
    val.stepsToReproduce !== undefined ||
    val.remediation !== undefined ||
    val.references !== undefined ||
    val.internalOnly !== undefined ||
    val.status !== undefined;
  if (!hasAnyField) {
    ctx.addIssue({
      code: 'custom',
      message: 'At least one finding field must be provided',
    });
  }
});
export const UpdateFindingInput = UpdateFindingInputSchema;
export type UpdateFindingInput = z.infer<typeof UpdateFindingInputSchema>;

export const AuditFindingListQuerySchema = z.strictObject({
  riskLevel: RiskLevelSchema.optional(),
  status: FindingStatusSchema.optional(),
  areaKey: shortString.optional(),
  linkedItemId: shortString.optional(),
  likelihood: z.coerce.number().int().min(1).max(5).optional(),
  impact: z.coerce.number().int().min(1).max(5).optional(),
  openOnly: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
});
export type AuditFindingListQuery = z.infer<typeof AuditFindingListQuerySchema>;

export const VerifyFindingInputSchema = z.strictObject({
  note: z.string().trim().max(MAX_LONG_TEXT_LENGTH).optional(),
});
export const VerifyFindingInput = VerifyFindingInputSchema;
export type VerifyFindingInput = z.infer<typeof VerifyFindingInputSchema>;
export type VerifyFindingRequestInput = z.input<typeof VerifyFindingInputSchema>;

export const ExternalOwnerSchema = z.strictObject({
  name: shortString,
  email: boundedEmail.optional(),
});
export type ExternalOwner = z.infer<typeof ExternalOwnerSchema>;

/** Unrefined field set for actions; see `FindingInputBaseSchema` for why it is exported. */
export const ActionInputBaseSchema = z.strictObject({
  title: z.string().trim().min(1).max(300),
  description: longTextString.optional(),
  linkedFindingIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
  ownerUserId: shortString.optional(),
  ownerExternal: ExternalOwnerSchema.optional(),
  dueDate: isoDateOrDateTime,
  resources: longTextString.optional(),
});

export function refineActionInput(
  action: { readonly ownerUserId?: string | undefined; readonly ownerExternal?: unknown },
  ctx: z.RefinementCtx,
): void {
  if (action.ownerUserId !== undefined && action.ownerExternal !== undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['ownerExternal'],
      message: 'Specify at most one of ownerUserId or ownerExternal',
    });
  }
}

export const ActionInputSchema = ActionInputBaseSchema.superRefine(refineActionInput);
export const ActionInput = ActionInputSchema;
export type ActionInput = z.infer<typeof ActionInputSchema>;

/**
 * Request body schema for `POST /api/v1/audits/:id/actions` (SPEC FR-50 & PLAN 6.1).
 * `dueDate` may be omitted when `linkedFindingIds` is non-empty so the server defaults it
 * from the SLA of the highest-risk linked finding (`defaultActionDueDate`).
 */
export const CreateActionInputBaseSchema = z.strictObject({
  title: z.string().trim().min(1).max(300),
  description: longTextString.optional(),
  linkedFindingIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
  ownerUserId: shortString.optional(),
  ownerExternal: ExternalOwnerSchema.optional(),
  dueDate: isoDateOrDateTime.optional(),
  resources: longTextString.optional(),
});

export const CreateActionInputSchema = CreateActionInputBaseSchema.superRefine((val, ctx) => {
  refineActionInput(val, ctx);
  if (val.dueDate === undefined && val.linkedFindingIds.length === 0) {
    ctx.addIssue({
      code: 'custom',
      path: ['dueDate'],
      message: 'dueDate is required when no findings are linked',
    });
  }
});
export const CreateActionInput = CreateActionInputSchema;
export type CreateActionInput = z.output<typeof CreateActionInputSchema>;
export type CreateActionRequestInput = z.input<typeof CreateActionInputSchema>;

export const UpdateActionInputBaseSchema = z.strictObject({
  title: z.string().trim().min(1).max(300).optional(),
  description: longTextString.nullable().optional(),
  linkedFindingIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
  ownerUserId: shortString.nullable().optional(),
  ownerExternal: ExternalOwnerSchema.nullable().optional(),
  dueDate: isoDateOrDateTime.optional(),
  resources: longTextString.nullable().optional(),
  status: ActionStatusSchema.optional(),
});

export const UpdateActionInputSchema = UpdateActionInputBaseSchema.superRefine((val, ctx) => {
  const hasAnyField =
    val.title !== undefined ||
    val.description !== undefined ||
    val.linkedFindingIds !== undefined ||
    val.ownerUserId !== undefined ||
    val.ownerExternal !== undefined ||
    val.dueDate !== undefined ||
    val.resources !== undefined ||
    val.status !== undefined;

  if (!hasAnyField) {
    ctx.addIssue({
      code: 'custom',
      message: 'At least one action field must be provided',
    });
  }

  if (
    val.ownerUserId !== undefined &&
    val.ownerUserId !== null &&
    val.ownerExternal !== undefined &&
    val.ownerExternal !== null
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['ownerExternal'],
      message: 'Specify at most one of ownerUserId or ownerExternal',
    });
  }
});
export const UpdateActionInput = UpdateActionInputSchema;
export type UpdateActionInput = z.output<typeof UpdateActionInputSchema>;
export type UpdateActionRequestInput = z.input<typeof UpdateActionInputSchema>;

export const SlaDaysSchema = z.strictObject({
  CRITICAL: z.number().int().min(1).max(3_650).default(7),
  HIGH: z.number().int().min(1).max(3_650).default(30),
  MEDIUM: z.number().int().min(1).max(3_650).default(90),
  LOW: z.number().int().min(1).max(3_650).default(180),
});
export type SlaDays = z.infer<typeof SlaDaysSchema>;

export const DEFAULT_SLA_DAYS: Readonly<SlaDays> = Object.freeze({
  CRITICAL: 7,
  HIGH: 30,
  MEDIUM: 90,
  LOW: 180,
});

export const OrgSettingsSchema = z.strictObject({
  slaDays: SlaDaysSchema.default(DEFAULT_SLA_DAYS),
  reauditMonths: z.number().int().min(1).max(60).default(12),
  evidenceRetentionDays: z.number().int().min(1).max(3_650).nullable().default(null),
  requireMfaForAllMembers: z.boolean().default(false),
  aiAssistEnabled: z.boolean().default(false),
  allowIndividualSeMetrics: z.boolean().default(false),
});
export const OrgSettings = OrgSettingsSchema;
export type OrgSettings = z.infer<typeof OrgSettingsSchema>;

export const PartialSlaDaysInputSchema = z.strictObject({
  CRITICAL: z.number().int().min(1).max(3_650).optional(),
  HIGH: z.number().int().min(1).max(3_650).optional(),
  MEDIUM: z.number().int().min(1).max(3_650).optional(),
  LOW: z.number().int().min(1).max(3_650).optional(),
});
export type PartialSlaDaysInput = z.infer<typeof PartialSlaDaysInputSchema>;

export const OrgSettingsUpdateInputSchema = z
  .strictObject({
    slaDays: PartialSlaDaysInputSchema.optional(),
    reauditMonths: z.number().int().min(1).max(60).optional(),
    evidenceRetentionDays: z.number().int().min(1).max(3_650).nullable().optional(),
    requireMfaForAllMembers: z.boolean().optional(),
    aiAssistEnabled: z.boolean().optional(),
    allowIndividualSeMetrics: z.boolean().optional(),
  })
  .superRefine((val, ctx) => {
    const hasSlaField =
      val.slaDays !== undefined && Object.values(val.slaDays).some((entry) => entry !== undefined);
    const hasAnyField =
      hasSlaField ||
      val.reauditMonths !== undefined ||
      val.evidenceRetentionDays !== undefined ||
      val.requireMfaForAllMembers !== undefined ||
      val.aiAssistEnabled !== undefined ||
      val.allowIndividualSeMetrics !== undefined;
    if (!hasAnyField) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one organization setting must be provided',
      });
    }
  });
export type OrgSettingsUpdateInput = z.infer<typeof OrgSettingsUpdateInputSchema>;

/**
 * Organization-wide member roles managed via `/api/v1/org/members` (FR-3 / PLAN 2.5).
 * `AUDITEE_RESPONDER` is audit-scoped and invited via `/api/v1/audits/:id/responders` (FR-94).
 */
export const OrgMemberRoleValues = ['OWNER', 'LEAD_AUDITOR', 'AUDITOR', 'VIEWER'] as const;
export const OrgMemberRoleSchema = z.enum(OrgMemberRoleValues);
export type OrgMemberRole = z.infer<typeof OrgMemberRoleSchema>;

export const InviteMemberInputSchema = z.strictObject({
  email: z.string().trim().toLowerCase().pipe(boundedEmail),
  role: OrgMemberRoleSchema,
});
export type InviteMemberInput = z.infer<typeof InviteMemberInputSchema>;

export const UpdateMemberRoleInputSchema = z.strictObject({
  role: OrgMemberRoleSchema,
});
export type UpdateMemberRoleInput = z.infer<typeof UpdateMemberRoleInputSchema>;

export const AcceptInvitationInputSchema = z.strictObject({
  token: z.string().trim().min(1).max(1_024),
});
export type AcceptInvitationInput = z.infer<typeof AcceptInvitationInputSchema>;

// ---- Audit profile resolution & New Audit Wizard schemas (Task 4.1) ----

export const ProfileResolutionContextInputSchema = z.strictObject({
  target: singleLineString.optional(),
  targets: z.array(singleLineString).max(MAX_LIST_ITEMS).optional(),
  targetKind: shortString.optional(),
  targetTypes: z.array(TargetTypeSchema).max(MAX_LIST_ITEMS).optional(),
  auditee: singleLineString.optional(),
  frameworks: z.union([singleLineString, z.array(shortString).max(MAX_LIST_ITEMS)]).optional(),
  trigger: EventTriggerSchema.optional(),
  triggerLabel: singleLineString.optional(),
});
export type ProfileResolutionContextInput = z.infer<typeof ProfileResolutionContextInputSchema>;

export const ResolveAuditProfileInputSchema = z.strictObject({
  party: AuditPartySchema,
  objectives: z.array(AuditObjectiveSchema).min(1).max(MAX_LIST_ITEMS),
  context: ProfileResolutionContextInputSchema.optional(),
});
export type ResolveAuditProfileInput = z.infer<typeof ResolveAuditProfileInputSchema>;

export const CreateAuditInputSchema = z.strictObject({
  title: singleLineString.optional(),
  auditeeId: shortString,
  targetIds: z.array(shortString).min(1).max(MAX_LIST_ITEMS),
  party: AuditPartySchema,
  objectives: z.array(AuditObjectiveSchema).min(1).max(MAX_LIST_ITEMS),
  partyDetails: z.record(z.string(), z.unknown()).default({}),
  objectiveDetails: z.record(z.string(), z.unknown()).default({}),
  templateVersionIds: z.array(shortString).min(1).max(MAX_LIST_ITEMS),
  scope: ScopeInputSchema,
  authorization: AuthorizationInputSchema.nullable().optional(),
  methodology: longTextString.nullable().optional(),
  toolsUsed: z.array(singleLineString).max(MAX_LIST_ITEMS).default([]),
  scheduledAuditId: shortString.optional(),
});
export type CreateAuditInput = z.infer<typeof CreateAuditInputSchema>;

// ---- Follow-up scheduled audit schemas (Task 6.3 / FR-52) ----

export const UpdateFollowUpInputSchema = z.strictObject({
  dueDate: isoDateOrDateTime,
});
export const UpdateFollowUpInput = UpdateFollowUpInputSchema;
export type UpdateFollowUpInput = z.infer<typeof UpdateFollowUpInputSchema>;

export const FollowUpListQuerySchema = z.strictObject({
  pendingOnly: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
  sourceAuditId: shortString.optional(),
});
export type FollowUpListQuery = z.infer<typeof FollowUpListQuerySchema>;

const optionalSearchQuery = z
  .string()
  .trim()
  .max(MAX_SHORT_TEXT_LENGTH)
  .transform((value) => (value.length > 0 ? value : undefined))
  .optional();

export const AuditListQuerySchema = z.strictObject({
  status: AuditStatusSchema.optional(),
  party: AuditPartySchema.optional(),
  objective: AuditObjectiveSchema.optional(),
  auditeeId: shortString.optional(),
  q: optionalSearchQuery,
});
export type AuditListQuery = z.infer<typeof AuditListQuerySchema>;

export const DashboardQuerySchema = z.strictObject({
  party: AuditPartySchema.optional(),
  objective: AuditObjectiveSchema.optional(),
  status: AuditStatusSchema.optional(),
  q: optionalSearchQuery,
});
export type DashboardQuery = z.infer<typeof DashboardQuerySchema>;

// ---- Audit workspace & checklist item result updates (Task 4.2 / FR-32, FR-33, FR-37) ----

export const UpdateAuditItemInputBaseSchema = z.strictObject({
  result: ItemResultSchema.optional(),
  notes: z.string().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
});

export const UpdateAuditItemInputSchema = UpdateAuditItemInputBaseSchema.superRefine((val, ctx) => {
  if (val.result === undefined && val.notes === undefined) {
    ctx.addIssue({
      code: 'custom',
      message: 'At least one of result or notes must be provided',
    });
  }
});
export const UpdateAuditItemInput = UpdateAuditItemInputSchema;
export type UpdateAuditItemInput = z.infer<typeof UpdateAuditItemInputSchema>;

// ---- Audit comments & activity feed schemas (Task 4.3 / FR-35, FR-36) ----

export const CreateAuditCommentInputSchema = z
  .strictObject({
    body: longTextString,
    auditItemId: shortString.nullable().optional(),
    findingId: shortString.nullable().optional(),
  })
  .superRefine((val, ctx) => {
    if (
      val.auditItemId !== undefined &&
      val.auditItemId !== null &&
      val.findingId !== undefined &&
      val.findingId !== null
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['findingId'],
        message: 'Comment may target either an auditItemId or a findingId, not both',
      });
    }
  });
export const CreateAuditCommentInput = CreateAuditCommentInputSchema;
export type CreateAuditCommentInput = z.infer<typeof CreateAuditCommentInputSchema>;

export const AuditCommentListQuerySchema = z.strictObject({
  auditItemId: shortString.optional(),
  findingId: shortString.optional(),
});
export type AuditCommentListQuery = z.infer<typeof AuditCommentListQuerySchema>;

export const AuditActivityListQuerySchema = z.strictObject({
  limit: z.coerce.number().int().min(1).max(MAX_LIST_ITEMS).default(100),
});
export type AuditActivityListQuery = z.infer<typeof AuditActivityListQuerySchema>;

// ---- Evidence presign, confirm, toggle & list schemas (Task 4.4 / FR-33, NFR-1, SPEC §7.3) ----

export const EvidenceSha256Regex = /^[0-9a-f]{64}$/i;

export const PresignEvidenceInputSchema = z.strictObject({
  auditId: shortString,
  auditItemId: shortString.nullable().optional(),
  findingId: shortString.nullable().optional(),
  evidenceRequestId: shortString.nullable().optional(),
  fileName: z.string().trim().min(1).max(MAX_EVIDENCE_FILENAME_LENGTH),
  contentType: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).optional(),
  size: z.number().int().min(1).max(MAX_EVIDENCE_SIZE_BYTES),
  sha256: z
    .string()
    .trim()
    .regex(EvidenceSha256Regex, 'sha256 must be a 64-character hexadecimal SHA-256 digest')
    .transform((val) => val.toLowerCase()),
  internalOnly: z.boolean().default(false),
});
export const PresignEvidenceInput = PresignEvidenceInputSchema;
export type PresignEvidenceInput = z.output<typeof PresignEvidenceInputSchema>;
export type PresignEvidenceRequestInput = z.input<typeof PresignEvidenceInputSchema>;

export const ConfirmEvidenceInputSchema = z.strictObject({
  uploadToken: z.string().trim().min(1).max(4_096),
  internalOnly: z.boolean().optional(),
});
export const ConfirmEvidenceInput = ConfirmEvidenceInputSchema;
export type ConfirmEvidenceInput = z.infer<typeof ConfirmEvidenceInputSchema>;

export const UpdateEvidenceInputSchema = z.strictObject({
  internalOnly: z.boolean(),
});
export const UpdateEvidenceInput = UpdateEvidenceInputSchema;
export type UpdateEvidenceInput = z.infer<typeof UpdateEvidenceInputSchema>;

export const AuditEvidenceListQuerySchema = z.strictObject({
  auditItemId: shortString.optional(),
  findingId: shortString.optional(),
});
export type AuditEvidenceListQuery = z.infer<typeof AuditEvidenceListQuerySchema>;

// ---- Audit assignment, metadata update & status transition schemas (Task 4.5 / FR-31, FR-11) ----

export const AssignAuditInputSchema = z.strictObject({
  assigneeIds: z.array(shortString).max(MAX_LIST_ITEMS),
});
export const AssignAuditInput = AssignAuditInputSchema;
export type AssignAuditInput = z.infer<typeof AssignAuditInputSchema>;

export const TransitionAuditInputSchema = z.strictObject({
  status: AuditStatusSchema,
});
export const TransitionAuditInput = TransitionAuditInputSchema;
export type TransitionAuditInput = z.infer<typeof TransitionAuditInputSchema>;

// ---- External audit opinion schema (Task 5.4 / FR-95) ----

export const RecordAuditOpinionInputSchema = z.strictObject({
  value: AuditOpinionSchema,
  statement: longTextString,
});
export const RecordAuditOpinionInput = RecordAuditOpinionInputSchema;
export type RecordAuditOpinionInput = z.infer<typeof RecordAuditOpinionInputSchema>;

// ---- Compliance framework import & control status override schemas (Task 5.5 / FR-97) ----

export const ImportFrameworkInputSchema = z.strictObject({
  yaml: z.string().min(1).max(MAX_TEMPLATE_YAML_LENGTH),
});
export const ImportFrameworkInput = ImportFrameworkInputSchema;
export type ImportFrameworkInput = z.infer<typeof ImportFrameworkInputSchema>;

export const OverrideControlStatusInputSchema = z
  .strictObject({
    overrideStatus: ControlStatusSchema.nullable(),
    overrideJustification: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
  })
  .superRefine((val, ctx) => {
    if (val.overrideStatus !== null) {
      const justification = val.overrideJustification?.trim() ?? '';
      if (justification.length === 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['overrideJustification'],
          message: 'A written justification is required when overriding a control status.',
        });
      }
    }
  });
export const OverrideControlStatusInput = OverrideControlStatusInputSchema;
export type OverrideControlStatusInput = z.infer<typeof OverrideControlStatusInputSchema>;

// ---- Evidence requests & audit-scoped responder invitation schemas (Task 5.6 / FR-94, FR-97) ----

export const InviteAuditResponderInputSchema = z.strictObject({
  email: z.string().trim().toLowerCase().pipe(boundedEmail),
});
export const InviteAuditResponderInput = InviteAuditResponderInputSchema;
export type InviteAuditResponderInput = z.infer<typeof InviteAuditResponderInputSchema>;

export const CreateEvidenceRequestInputSchema = z.strictObject({
  title: z.string().trim().min(1).max(300),
  description: longTextString.nullable().optional(),
  controlRefs: z.array(ControlReferenceSchema).max(MAX_LIST_ITEMS).default([]),
  auditItemIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
  requestedFromUserId: shortString.nullable().optional(),
  requestedFromName: shortString.nullable().optional(),
  dueDate: isoDateOrDateTime.nullable().optional(),
});
export const CreateEvidenceRequestInput = CreateEvidenceRequestInputSchema;
export type CreateEvidenceRequestInput = z.output<typeof CreateEvidenceRequestInputSchema>;
export type CreateEvidenceRequestRequestInput = z.input<typeof CreateEvidenceRequestInputSchema>;

export const UpdateEvidenceRequestInputBaseSchema = z.strictObject({
  title: z.string().trim().min(1).max(300).optional(),
  description: longTextString.nullable().optional(),
  controlRefs: z.array(ControlReferenceSchema).max(MAX_LIST_ITEMS).optional(),
  auditItemIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
  requestedFromUserId: shortString.nullable().optional(),
  requestedFromName: shortString.nullable().optional(),
  dueDate: isoDateOrDateTime.nullable().optional(),
  status: EvidenceRequestStatusSchema.optional(),
  evidenceIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
});

export const UpdateEvidenceRequestInputSchema = UpdateEvidenceRequestInputBaseSchema.superRefine(
  (val, ctx) => {
    const hasAnyField =
      val.title !== undefined ||
      val.description !== undefined ||
      val.controlRefs !== undefined ||
      val.auditItemIds !== undefined ||
      val.requestedFromUserId !== undefined ||
      val.requestedFromName !== undefined ||
      val.dueDate !== undefined ||
      val.status !== undefined ||
      val.evidenceIds !== undefined;
    if (!hasAnyField) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one evidence request field must be provided',
      });
    }
  },
);
export const UpdateEvidenceRequestInput = UpdateEvidenceRequestInputSchema;
export type UpdateEvidenceRequestInput = z.output<typeof UpdateEvidenceRequestInputSchema>;
export type UpdateEvidenceRequestRequestInput = z.input<typeof UpdateEvidenceRequestInputSchema>;

// ---- Second-party corrective action plan schemas (Task 5.7 / FR-94) ----

export const CreateCorrectiveActionPlanInputSchema = z.strictObject({
  plannedAction: longTextString,
  ownerName: shortString,
  targetDate: isoDateOrDateTime,
  comment: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
});
export const CreateCorrectiveActionPlanInput = CreateCorrectiveActionPlanInputSchema;
export type CreateCorrectiveActionPlanInput = z.output<
  typeof CreateCorrectiveActionPlanInputSchema
>;
export type CreateCorrectiveActionPlanRequestInput = z.input<
  typeof CreateCorrectiveActionPlanInputSchema
>;

export const CapDecisionOutcomeValues = ['ACCEPTED', 'REJECTED'] as const;
export const CapDecisionOutcomeSchema = z.enum(CapDecisionOutcomeValues);
export type CapDecisionOutcome = z.infer<typeof CapDecisionOutcomeSchema>;

export const DecideCorrectiveActionPlanInputSchema = z.strictObject({
  decision: CapDecisionOutcomeSchema,
  decisionComment: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
});
export const DecideCorrectiveActionPlanInput = DecideCorrectiveActionPlanInputSchema;
export type DecideCorrectiveActionPlanInput = z.output<
  typeof DecideCorrectiveActionPlanInputSchema
>;
export type DecideCorrectiveActionPlanRequestInput = z.input<
  typeof DecideCorrectiveActionPlanInputSchema
>;

// ---- Penetration testing attack narrative schemas (Task 5.8 / FR-99) ----

export const CreateAttackStepInputSchema = z.strictObject({
  description: longTextString,
  at: isoDateOrDateTime.nullable().optional(),
  order: z.number().int().min(1).max(MAX_LIST_ITEMS).optional(),
  findingIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
  evidenceIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
});
export const CreateAttackStepInput = CreateAttackStepInputSchema;
export type CreateAttackStepInput = z.output<typeof CreateAttackStepInputSchema>;
export type CreateAttackStepRequestInput = z.input<typeof CreateAttackStepInputSchema>;

export const UpdateAttackStepInputBaseSchema = z.strictObject({
  description: longTextString.optional(),
  at: isoDateOrDateTime.nullable().optional(),
  order: z.number().int().min(1).max(MAX_LIST_ITEMS).optional(),
  findingIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
  evidenceIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
});

export const UpdateAttackStepInputSchema = UpdateAttackStepInputBaseSchema.superRefine(
  (val, ctx) => {
    const hasAnyField =
      val.description !== undefined ||
      val.at !== undefined ||
      val.order !== undefined ||
      val.findingIds !== undefined ||
      val.evidenceIds !== undefined;
    if (!hasAnyField) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one attack step field must be provided',
      });
    }
  },
);
export const UpdateAttackStepInput = UpdateAttackStepInputSchema;
export type UpdateAttackStepInput = z.output<typeof UpdateAttackStepInputSchema>;
export type UpdateAttackStepRequestInput = z.input<typeof UpdateAttackStepInputSchema>;

export const UpdateAuditInputBaseSchema = z.strictObject({
  title: singleLineString.optional(),
  leadId: shortString.optional(),
  partyDetails: z.record(z.string(), z.unknown()).optional(),
  objectiveDetails: z.record(z.string(), z.unknown()).optional(),
  scope: ScopeInputSchema.optional(),
  authorization: AuthorizationInputSchema.nullable().optional(),
  methodology: longTextString.nullable().optional(),
  toolsUsed: z.array(singleLineString).max(MAX_LIST_ITEMS).optional(),
  assigneeIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
});

export const UpdateAuditInputSchema = UpdateAuditInputBaseSchema.superRefine((val, ctx) => {
  const hasAnyField =
    val.title !== undefined ||
    val.leadId !== undefined ||
    val.partyDetails !== undefined ||
    val.objectiveDetails !== undefined ||
    val.scope !== undefined ||
    val.authorization !== undefined ||
    val.methodology !== undefined ||
    val.toolsUsed !== undefined ||
    val.assigneeIds !== undefined;
  if (!hasAnyField) {
    ctx.addIssue({
      code: 'custom',
      message: 'At least one audit field must be provided',
    });
  }
});
export const UpdateAuditInput = UpdateAuditInputSchema;
export type UpdateAuditInput = z.infer<typeof UpdateAuditInputSchema>;

// ---- Penetration test re-test item update schema (Task 10.4 / FR-113) ----

const nonNulEvidenceIdString = shortString.refine((val) => !val.includes('\u0000'), {
  message: 'Evidence IDs must not contain NUL characters',
});

export const UpdateRetestItemInputBaseSchema = z.strictObject({
  outcome: RetestOutcomeSchema.optional(),
  notes: z
    .string()
    .max(MAX_LONG_TEXT_LENGTH)
    .refine((val) => !val.includes('\u0000'), {
      message: 'Notes must not contain NUL characters',
    })
    .nullable()
    .optional(),
  evidenceIds: z.array(nonNulEvidenceIdString).max(MAX_LIST_ITEMS).optional(),
});

export const UpdateRetestItemInputSchema = UpdateRetestItemInputBaseSchema.superRefine(
  (val, ctx) => {
    const hasAnyField =
      val.outcome !== undefined || val.notes !== undefined || val.evidenceIds !== undefined;
    if (!hasAnyField) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one of outcome, notes, or evidenceIds must be provided',
      });
    }
  },
);
export const UpdateRetestItemInput = UpdateRetestItemInputSchema;
export type UpdateRetestItemInput = z.output<typeof UpdateRetestItemInputSchema>;
export type UpdateRetestItemRequestInput = z.input<typeof UpdateRetestItemInputSchema>;
