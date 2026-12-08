import { z } from 'zod';

import {
  ActionStatusSchema,
  AuditObjectiveSchema,
  AuditObjectiveValues,
  AuditOpinionSchema,
  AuditPartySchema,
  AuditPartyValues,
  EventTriggerSchema,
  FindingClassificationSchema,
  FindingSchemeSchema,
  FindingStatusSchema,
  FrameworkKindSchema,
  GateKeySchema,
  ModuleKeySchema,
  ProfileFieldTypeSchema,
  ReportSectionKeySchema,
  RiskLevelSchema,
  TargetTypeSchema,
} from './enums.js';

const nonEmptyTrimmedString = z.string().trim().min(1);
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
  .regex(/^[^/\s]+\/[^/\s]+$/, 'Control reference must use "<frameworkKey>/<controlId>" format');

export const TemplateItemSchema = z.strictObject({
  key: nonEmptyTrimmedString,
  title: nonEmptyTrimmedString,
  why: nonEmptyTrimmedString,
  howToTest: z.array(nonEmptyTrimmedString).min(1),
  passCriteria: nonEmptyTrimmedString,
  tools: z.array(nonEmptyTrimmedString),
  references: z.array(nonEmptyTrimmedString),
  defaultSeverity: RiskLevelSchema,
  appliesTo: z.array(TargetTypeSchema).min(1),
  remediationHint: nonEmptyTrimmedString,
  controls: z.array(ControlReferenceSchema).optional(),
  triggers: z.array(EventTriggerSchema).min(1).optional(),
});
export type TemplateItem = z.infer<typeof TemplateItemSchema>;

export const TemplateAreaSchema = z.strictObject({
  key: nonEmptyTrimmedString,
  number: z.number().int().min(1),
  title: nonEmptyTrimmedString,
  objective: nonEmptyTrimmedString,
  items: z.array(TemplateItemSchema).min(1),
});
export type TemplateArea = z.infer<typeof TemplateAreaSchema>;

const TemplateContentObjectSchema = z
  .strictObject({
    key: z
      .string()
      .trim()
      .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, 'Template key must be lowercase kebab-case'),
    name: nonEmptyTrimmedString,
    version: z.number().int().min(1),
    description: nonEmptyTrimmedString.optional(),
    objectives: z.array(AuditObjectiveSchema).min(1),
    recommendedParties: z.array(AuditPartySchema).min(1),
    reportTitle: nonEmptyTrimmedString.optional(),
    areas: z.array(TemplateAreaSchema).min(1),
  })
  .superRefine((template, ctx) => {
    const seenAreaKeys = new Set<string>();
    const seenItemKeys = new Set<string>();

    for (const [areaIdx, area] of template.areas.entries()) {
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
          message: `Duplicate area key "${area.key}" in template "${template.key}"`,
        });
      }
      seenAreaKeys.add(area.key);

      for (const [itemIdx, item] of area.items.entries()) {
        if (seenItemKeys.has(item.key)) {
          ctx.addIssue({
            code: 'custom',
            path: ['areas', areaIdx, 'items', itemIdx, 'key'],
            message: `Duplicate item key "${item.key}" in template "${template.key}"`,
          });
        }
        seenItemKeys.add(item.key);
      }
    }
  });

export const TemplateContentSchema = z.preprocess(
  stripTopLevelExtensionKeys,
  TemplateContentObjectSchema,
);
export type TemplateContent = z.infer<typeof TemplateContentSchema>;

// ---- Audit profiles config schema (SPEC §8.2) ----

export const ProfileFieldDefSchema = z
  .strictObject({
    key: nonEmptyTrimmedString,
    label: nonEmptyTrimmedString,
    type: ProfileFieldTypeSchema,
    options: z.array(nonEmptyTrimmedString).min(1).optional(),
    default: z.union([z.string(), z.number(), z.boolean(), z.array(z.string())]).optional(),
    help: nonEmptyTrimmedString.optional(),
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
    label: nonEmptyTrimmedString,
    description: nonEmptyTrimmedString,
    auditeeIsSelf: z.boolean(),
    requiredFields: z.array(ProfileFieldDefSchema),
    optionalFields: z.array(ProfileFieldDefSchema).optional(),
    findingScheme: FindingSchemeSchema,
    modules: z.array(ModuleKeySchema).optional(),
    reportAudience: nonEmptyTrimmedString,
    reportSections: z.array(ReportSectionKeySchema),
    publishGates: z.array(GateKeySchema),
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
    label: nonEmptyTrimmedString,
    question: nonEmptyTrimmedString,
    modules: z.array(ModuleKeySchema),
    suggestedTemplates: z.array(nonEmptyTrimmedString).min(1),
    requiredFields: z.array(ProfileFieldDefSchema).optional(),
    optionalFields: z.array(ProfileFieldDefSchema).optional(),
    reportTitle: nonEmptyTrimmedString,
    reportSections: z.array(ReportSectionKeySchema),
    publishGates: z.array(GateKeySchema),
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
  label: nonEmptyTrimmedString,
  help: nonEmptyTrimmedString,
});
export type FindingClassificationDef = z.infer<typeof FindingClassificationDefSchema>;

export const FindingSchemeDefSchema = z.strictObject({
  description: nonEmptyTrimmedString,
  classifications: z.array(FindingClassificationDefSchema).min(1).optional(),
  opinions: z.array(AuditOpinionSchema).min(1).optional(),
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
  suggestObjectives: z.array(AuditObjectiveSchema).min(1).optional(),
  suggestTemplates: z.array(nonEmptyTrimmedString).min(1).optional(),
  note: nonEmptyTrimmedString.optional(),
});
export type ProfileRecommendation = z.infer<typeof ProfileRecommendationSchema>;

export const AuditProfilesConfigSchema = z
  .strictObject({
    version: z.number().int().min(1),
    parties: z.array(PartyProfileDefSchema).min(1),
    objectives: z.array(ObjectiveProfileDefSchema).min(1),
    findingSchemes: z.partialRecord(FindingSchemeSchema, FindingSchemeDefSchema),
    recommendations: z.array(ProfileRecommendationSchema),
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
    .regex(/^[^/\s]+$/, 'Control ID must not contain "/" or whitespace'),
  title: nonEmptyTrimmedString,
});
export type FrameworkControlDef = z.infer<typeof FrameworkControlDefSchema>;

export const FrameworkDefSchema = z
  .strictObject({
    key: z
      .string()
      .trim()
      .min(1)
      .regex(/^[^/\s]+$/, 'Framework key must not contain "/" or whitespace'),
    name: nonEmptyTrimmedString,
    kind: FrameworkKindSchema,
    version: z.number().int().min(1).optional(),
    controls: z.array(FrameworkControlDefSchema).min(1),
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
    frameworks: z.array(FrameworkDefSchema).min(1),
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
  name: nonEmptyTrimmedString,
  email: z.email().optional(),
  role: nonEmptyTrimmedString.optional(),
});
export type ContactPerson = z.infer<typeof ContactPersonSchema>;

export const AuditeeInputSchema = z.strictObject({
  name: nonEmptyTrimmedString.max(200),
  isSelf: z.boolean().default(false),
  contacts: z.array(ContactPersonSchema).optional(),
});
export const AuditeeInput = AuditeeInputSchema;
export type AuditeeInput = z.infer<typeof AuditeeInputSchema>;

export const TargetIdentifiersSchema = z.strictObject({
  urls: z.array(z.url()).default([]),
  domains: z.array(nonEmptyTrimmedString).default([]),
  bundleIds: z.array(nonEmptyTrimmedString).default([]),
  apiBaseUrls: z.array(z.url()).default([]),
  ipRanges: z.array(nonEmptyTrimmedString).default([]),
  cloudAccounts: z.array(nonEmptyTrimmedString).default([]),
});
export type TargetIdentifiers = z.infer<typeof TargetIdentifiersSchema>;

export const TargetTechStackSchema = z.strictObject({
  notes: nonEmptyTrimmedString.optional(),
  technologies: z.array(nonEmptyTrimmedString).default([]),
});
export type TargetTechStack = z.infer<typeof TargetTechStackSchema>;

export const TargetInputSchema = z.strictObject({
  auditeeId: nonEmptyTrimmedString,
  name: nonEmptyTrimmedString.max(200),
  type: TargetTypeSchema,
  identifiers: TargetIdentifiersSchema.default({
    urls: [],
    domains: [],
    bundleIds: [],
    apiBaseUrls: [],
    ipRanges: [],
    cloudAccounts: [],
  }),
  environment: nonEmptyTrimmedString.max(100),
  techStack: TargetTechStackSchema.optional(),
  ownerContact: ContactPersonSchema.optional(),
});
export const TargetInput = TargetInputSchema;
export type TargetInput = z.infer<typeof TargetInputSchema>;

export const ScopeInputSchema = z
  .strictObject({
    inScope: z.array(nonEmptyTrimmedString).min(1),
    outOfScope: z.array(nonEmptyTrimmedString).default([]),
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
  name: nonEmptyTrimmedString,
  role: nonEmptyTrimmedString,
  date: isoDateOrDateTime,
  documentEvidenceId: nonEmptyTrimmedString.optional(),
});
export const AuthorizationInput = AuthorizationInputSchema;
export type AuthorizationInput = z.infer<typeof AuthorizationInputSchema>;

export const Cvss4VectorRegex = /^CVSS:4\.0\/[A-Za-z0-9:/._-]+$/;

export const FindingInputSchema = z.strictObject({
  title: nonEmptyTrimmedString.max(300),
  description: nonEmptyTrimmedString,
  affectedAsset: nonEmptyTrimmedString.optional(),
  areaKey: nonEmptyTrimmedString,
  linkedItemIds: z.array(nonEmptyTrimmedString).default([]),
  likelihood: z.number().int().min(1).max(5),
  impact: z.number().int().min(1).max(5),
  cvssVector: z
    .string()
    .trim()
    .regex(Cvss4VectorRegex, 'cvssVector must be a valid CVSS:4.0/... vector')
    .optional(),
  cvssScore: z.number().min(0).max(10).optional(),
  classification: FindingClassificationSchema.optional(),
  sharedWithAuditee: z.boolean().default(false),
  stepsToReproduce: nonEmptyTrimmedString.optional(),
  remediation: nonEmptyTrimmedString.optional(),
  references: z.array(nonEmptyTrimmedString).default([]),
  status: FindingStatusSchema.default('OPEN'),
  internalOnly: z.boolean().default(false),
});
export const FindingInput = FindingInputSchema;
export type FindingInput = z.infer<typeof FindingInputSchema>;

export const ExternalOwnerSchema = z.strictObject({
  name: nonEmptyTrimmedString,
  email: z.email().optional(),
});
export type ExternalOwner = z.infer<typeof ExternalOwnerSchema>;

export const ActionInputSchema = z.strictObject({
  title: nonEmptyTrimmedString.max(300),
  description: nonEmptyTrimmedString.optional(),
  linkedFindingIds: z.array(nonEmptyTrimmedString).default([]),
  ownerUserId: nonEmptyTrimmedString.optional(),
  ownerExternal: ExternalOwnerSchema.optional(),
  dueDate: isoDateOrDateTime,
  resources: nonEmptyTrimmedString.optional(),
  status: ActionStatusSchema.default('TODO'),
});
export const ActionInput = ActionInputSchema;
export type ActionInput = z.infer<typeof ActionInputSchema>;

export const SlaDaysSchema = z.strictObject({
  CRITICAL: z.number().int().min(1).default(7),
  HIGH: z.number().int().min(1).default(30),
  MEDIUM: z.number().int().min(1).default(90),
  LOW: z.number().int().min(1).default(180),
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
  evidenceRetentionDays: z.number().int().min(1).nullable().default(null),
  requireMfaForAllMembers: z.boolean().default(false),
  aiAssistEnabled: z.boolean().default(false),
  allowIndividualSeMetrics: z.boolean().default(false),
});
export const OrgSettings = OrgSettingsSchema;
export type OrgSettings = z.infer<typeof OrgSettingsSchema>;
