import { z } from 'zod';

import {
  ModuleKey,
  RiskStatus,
  RiskStatusSchema,
  RiskTreatment,
  RiskTreatmentSchema,
  type RiskLevel,
  type RiskStatus as RiskStatusType,
  type RiskTreatment as RiskTreatmentType,
} from './enums.js';
import {
  aboveAppetite,
  buildRiskMatrices,
  riskEntryLevels,
  type RiskEntryCoordinatesInput,
  type RiskEntryLevels,
} from './modules.js';
import { MAX_ACTION_TITLE_LENGTH } from './next-steps.js';
import { type ResolvedProfile } from './profile.js';
import {
  dueDateFor,
  riskLevel,
  riskScore,
  type RiskMatrix,
  type RiskMatrixCell,
  type RiskScaleValue,
} from './risk.js';
import {
  DEFAULT_SLA_DAYS,
  MAX_LIST_ITEMS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  type OrgSettings,
} from './schemas.js';

export const DEFAULT_RISK_APPETITE = 9;

const shortString = z.string().trim().min(1).max(MAX_SHORT_TEXT_LENGTH);
const longTextString = z.string().trim().min(1).max(MAX_LONG_TEXT_LENGTH);
const isoDateOrDateTime = z.union([z.iso.datetime(), z.iso.date()]);
const scale1To5Field = z.number().int().min(1).max(5);

/**
 * Returns `true` when the resolved audit profile includes the `asset_register` module (`FR-100`).
 */
export function doesProfileIncludeAssetRegister(
  profile: Pick<ResolvedProfile, 'modules'>,
): boolean {
  return profile.modules.includes(ModuleKey.asset_register);
}

/**
 * Returns `true` when the resolved audit profile includes the `risk_register` module (`FR-100`).
 */
export function doesProfileIncludeRiskRegister(profile: Pick<ResolvedProfile, 'modules'>): boolean {
  return profile.modules.includes(ModuleKey.risk_register);
}

/**
 * Extracts the validated `riskAppetite` (`integer 1..25`) from `objectiveDetails.RISK_ASSESSMENT`,
 * falling back to `DEFAULT_RISK_APPETITE` (`9`) when omitted or malformed (`FR-100`).
 */
export function extractAuditRiskAppetite(objectiveDetails: unknown): number {
  if (
    typeof objectiveDetails === 'object' &&
    objectiveDetails !== null &&
    !Array.isArray(objectiveDetails) &&
    Object.hasOwn(objectiveDetails, 'RISK_ASSESSMENT')
  ) {
    const riskAssessment = (objectiveDetails as Record<string, unknown>).RISK_ASSESSMENT;
    if (
      typeof riskAssessment === 'object' &&
      riskAssessment !== null &&
      !Array.isArray(riskAssessment) &&
      Object.hasOwn(riskAssessment, 'riskAppetite')
    ) {
      const appetite = (riskAssessment as Record<string, unknown>).riskAppetite;
      if (
        typeof appetite === 'number' &&
        Number.isInteger(appetite) &&
        appetite >= 1 &&
        appetite <= 25
      ) {
        return appetite;
      }
    }
  }
  return DEFAULT_RISK_APPETITE;
}

// ---- Asset register schemas (`POST /api/v1/auditees/:id/assets`, `PATCH /api/v1/assets/:id`) ----

export const CreateAssetInputSchema = z.strictObject({
  name: shortString,
  type: shortString,
  owner: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).nullable().optional(),
  confidentiality: scale1To5Field,
  integrity: scale1To5Field,
  availability: scale1To5Field,
});
export const CreateAssetInput = CreateAssetInputSchema;
export type CreateAssetInput = z.output<typeof CreateAssetInputSchema>;
export type CreateAssetRequestInput = z.input<typeof CreateAssetInputSchema>;

export const UpdateAssetInputBaseSchema = z.strictObject({
  name: shortString.optional(),
  type: shortString.optional(),
  owner: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).nullable().optional(),
  confidentiality: scale1To5Field.optional(),
  integrity: scale1To5Field.optional(),
  availability: scale1To5Field.optional(),
});

export const UpdateAssetInputSchema = UpdateAssetInputBaseSchema.superRefine((val, ctx) => {
  const hasAnyField =
    val.name !== undefined ||
    val.type !== undefined ||
    val.owner !== undefined ||
    val.confidentiality !== undefined ||
    val.integrity !== undefined ||
    val.availability !== undefined;
  if (!hasAnyField) {
    ctx.addIssue({
      code: 'custom',
      message: 'At least one asset field must be provided',
    });
  }
});
export const UpdateAssetInput = UpdateAssetInputSchema;
export type UpdateAssetInput = z.output<typeof UpdateAssetInputSchema>;
export type UpdateAssetRequestInput = z.input<typeof UpdateAssetInputSchema>;

// ---- Risk entry schemas (`POST /api/v1/audits/:id/risks`, `PATCH /api/v1/risks/:id`) ----

export const CreateRiskEntryInputBaseSchema = z.strictObject({
  title: z.string().trim().min(1).max(300),
  assetIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
  threat: longTextString,
  vulnerability: longTextString,
  existingControls: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
  inherentLikelihood: scale1To5Field,
  inherentImpact: scale1To5Field,
  residualLikelihood: scale1To5Field,
  residualImpact: scale1To5Field,
  treatment: RiskTreatmentSchema.nullable().optional(),
  treatmentDetails: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
  ownerName: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).nullable().optional(),
  dueDate: isoDateOrDateTime.nullable().optional(),
  acceptedById: shortString.nullable().optional(),
  acceptedByExternal: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).nullable().optional(),
  acceptedAt: isoDateOrDateTime.nullable().optional(),
  status: RiskStatusSchema.default(RiskStatus.OPEN),
  findingIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
});

function refineRiskAcceptanceInputs(
  val: {
    readonly acceptedById?: string | null | undefined;
    readonly acceptedByExternal?: string | null | undefined;
  },
  ctx: z.RefinementCtx,
): void {
  const hasInternal = typeof val.acceptedById === 'string' && val.acceptedById.trim().length > 0;
  const hasExternal =
    typeof val.acceptedByExternal === 'string' && val.acceptedByExternal.trim().length > 0;
  if (hasInternal && hasExternal) {
    ctx.addIssue({
      code: 'custom',
      path: ['acceptedByExternal'],
      message: 'Specify at most one of acceptedById or acceptedByExternal',
    });
  }
}

export const CreateRiskEntryInputSchema = CreateRiskEntryInputBaseSchema.superRefine(
  refineRiskAcceptanceInputs,
);
export const CreateRiskEntryInput = CreateRiskEntryInputSchema;
export type CreateRiskEntryInput = z.output<typeof CreateRiskEntryInputSchema>;
export type CreateRiskEntryRequestInput = z.input<typeof CreateRiskEntryInputSchema>;

export const UpdateRiskEntryInputBaseSchema = z.strictObject({
  title: z.string().trim().min(1).max(300).optional(),
  assetIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
  threat: longTextString.optional(),
  vulnerability: longTextString.optional(),
  existingControls: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
  inherentLikelihood: scale1To5Field.optional(),
  inherentImpact: scale1To5Field.optional(),
  residualLikelihood: scale1To5Field.optional(),
  residualImpact: scale1To5Field.optional(),
  treatment: RiskTreatmentSchema.nullable().optional(),
  treatmentDetails: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
  ownerName: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).nullable().optional(),
  dueDate: isoDateOrDateTime.nullable().optional(),
  acceptedById: shortString.nullable().optional(),
  acceptedByExternal: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).nullable().optional(),
  acceptedAt: isoDateOrDateTime.nullable().optional(),
  status: RiskStatusSchema.optional(),
  findingIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
});

export const UpdateRiskEntryInputSchema = UpdateRiskEntryInputBaseSchema.superRefine((val, ctx) => {
  const hasAnyField =
    val.title !== undefined ||
    val.assetIds !== undefined ||
    val.threat !== undefined ||
    val.vulnerability !== undefined ||
    val.existingControls !== undefined ||
    val.inherentLikelihood !== undefined ||
    val.inherentImpact !== undefined ||
    val.residualLikelihood !== undefined ||
    val.residualImpact !== undefined ||
    val.treatment !== undefined ||
    val.treatmentDetails !== undefined ||
    val.ownerName !== undefined ||
    val.dueDate !== undefined ||
    val.acceptedById !== undefined ||
    val.acceptedByExternal !== undefined ||
    val.acceptedAt !== undefined ||
    val.status !== undefined ||
    val.findingIds !== undefined;

  if (!hasAnyField) {
    ctx.addIssue({
      code: 'custom',
      message: 'At least one risk entry field must be provided',
    });
  }

  refineRiskAcceptanceInputs(val, ctx);
});
export const UpdateRiskEntryInput = UpdateRiskEntryInputSchema;
export type UpdateRiskEntryInput = z.output<typeof UpdateRiskEntryInputSchema>;
export type UpdateRiskEntryRequestInput = z.input<typeof UpdateRiskEntryInputSchema>;

// ---- `GET /api/v1/audits/:id/risk-matrix?kind=inherent|residual` query schema ----

export const RiskMatrixKindValues = ['findings', 'inherent', 'residual'] as const;
export const RiskMatrixKindSchema = z.enum(RiskMatrixKindValues);
export type RiskMatrixKind = z.infer<typeof RiskMatrixKindSchema>;

export const AuditRiskMatrixQuerySchema = z.strictObject({
  kind: RiskMatrixKindSchema.optional(),
});
export type AuditRiskMatrixQuery = z.infer<typeof AuditRiskMatrixQuerySchema>;

// ---- Enriched risk entry & matrix summary helpers (`FR-100`, `PLAN 5.10`) ----

export type EnrichedRiskEntry<T extends RiskEntryCoordinatesInput> = T &
  RiskEntryLevels & {
    readonly aboveAppetite: boolean;
  };

/**
 * Attaches `inherentScore`, `inherentLevel`, `residualScore`, `residualLevel`, and `aboveAppetite`
 * to a risk entry (`FR-100`).
 */
export function enrichRiskEntryWithLevels<T extends RiskEntryCoordinatesInput>(
  entry: T,
  appetite: number = DEFAULT_RISK_APPETITE,
): EnrichedRiskEntry<T> {
  const levels = riskEntryLevels(entry);
  const exceeds = aboveAppetite(entry, appetite);
  return Object.freeze({
    ...entry,
    ...levels,
    aboveAppetite: exceeds,
  });
}

export interface RiskRegisterMatrixCell extends RiskMatrixCell {
  readonly aboveAppetite: boolean;
}

export interface RiskRegisterMatrixRow {
  readonly likelihood: RiskScaleValue;
  readonly rowTotal: number;
  readonly cells: readonly [
    RiskRegisterMatrixCell,
    RiskRegisterMatrixCell,
    RiskRegisterMatrixCell,
    RiskRegisterMatrixCell,
    RiskRegisterMatrixCell,
  ];
}

export interface RiskRegisterSingleMatrixSummary {
  readonly kind: 'inherent' | 'residual';
  readonly appetite: number;
  readonly matrix: RiskMatrix;
  readonly rowsDescending: readonly [
    RiskRegisterMatrixRow,
    RiskRegisterMatrixRow,
    RiskRegisterMatrixRow,
    RiskRegisterMatrixRow,
    RiskRegisterMatrixRow,
  ];
  readonly columnTotals: readonly [number, number, number, number, number];
  readonly totalRisks: number;
  readonly aboveAppetiteCount: number;
  readonly byLevel: Readonly<Record<RiskLevel, number>>;
}

const LIKELIHOOD_DESCENDING: readonly [5, 4, 3, 2, 1] = [5, 4, 3, 2, 1];
const IMPACT_ASCENDING: readonly [1, 2, 3, 4, 5] = [1, 2, 3, 4, 5];

/**
 * Summarizes either the `inherent` or `residual` 5×5 risk matrix across an audit's risk register
 * (`FR-100`, `PLAN 5.10`).
 */
export function summarizeRiskRegisterMatrix(
  entries: readonly RiskEntryCoordinatesInput[],
  kind: 'inherent' | 'residual',
  appetite: number = DEFAULT_RISK_APPETITE,
): RiskRegisterSingleMatrixSummary {
  if (!Number.isInteger(appetite) || appetite < 1 || appetite > 25) {
    throw new RangeError(
      `Risk appetite must be an integer between 1 and 25 (received ${String(appetite)})`,
    );
  }

  const paired = buildRiskMatrices(entries);
  const matrix = paired[kind];
  const columnTotals: [number, number, number, number, number] = [0, 0, 0, 0, 0];
  const byLevel: Record<RiskLevel, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  let aboveAppetiteCount = 0;

  const rows = LIKELIHOOD_DESCENDING.map((likelihood) => {
    let rowTotal = 0;
    const cells = IMPACT_ASCENDING.map((impact) => {
      const score = riskScore(likelihood, impact);
      const level = riskLevel(score);
      const count = matrix[likelihood - 1]![impact - 1]!;
      const cellAboveAppetite = score > appetite;
      rowTotal += count;
      columnTotals[impact - 1]! += count;
      byLevel[level] += count;
      if (cellAboveAppetite) {
        aboveAppetiteCount += count;
      }
      return Object.freeze({
        likelihood,
        impact,
        score,
        level,
        count,
        aboveAppetite: cellAboveAppetite,
      });
    }) as unknown as readonly [
      RiskRegisterMatrixCell,
      RiskRegisterMatrixCell,
      RiskRegisterMatrixCell,
      RiskRegisterMatrixCell,
      RiskRegisterMatrixCell,
    ];

    return Object.freeze({
      likelihood,
      rowTotal,
      cells: Object.freeze(cells),
    });
  }) as unknown as readonly [
    RiskRegisterMatrixRow,
    RiskRegisterMatrixRow,
    RiskRegisterMatrixRow,
    RiskRegisterMatrixRow,
    RiskRegisterMatrixRow,
  ];

  return Object.freeze({
    kind,
    appetite,
    matrix,
    rowsDescending: Object.freeze(rows),
    columnTotals: Object.freeze(columnTotals) as readonly [number, number, number, number, number],
    totalRisks: entries.length,
    aboveAppetiteCount,
    byLevel: Object.freeze(byLevel),
  });
}

// ---- "Create actions from mitigations" helper (`FR-100`, `PLAN 5.10`) ----

export interface RiskMitigationCandidateInput {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly threat: string;
  readonly vulnerability: string;
  readonly inherentLikelihood: number;
  readonly inherentImpact: number;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly treatment: RiskTreatmentType | null;
  readonly treatmentDetails?: string | null;
  readonly ownerName?: string | null;
  readonly dueDate?: Date | string | null;
  readonly status: RiskStatusType;
  readonly findingIds?: readonly string[];
}

export interface ExistingActionTitleInput {
  readonly title: string;
}

export interface RiskMitigationDraftAction {
  readonly riskId: string;
  readonly riskCode: string;
  readonly title: string;
  readonly description: string;
  readonly ownerExternal: { readonly name: string } | null;
  readonly dueDate: Date;
  readonly linkedFindingIds: readonly string[];
}

export interface DraftActionsFromMitigatedRisksResult {
  readonly drafts: readonly RiskMitigationDraftAction[];
  readonly skippedCoveredRiskCount: number;
}

function truncateRiskActionTitle(rawTitle: string): string {
  const normalized = rawTitle.replace(/\s+/g, ' ').trim();
  if (normalized.length <= MAX_ACTION_TITLE_LENGTH) {
    return normalized;
  }
  return `${normalized.slice(0, MAX_ACTION_TITLE_LENGTH - 1).trimEnd()}…`;
}

function resolveMitigationDueDate(
  rawDueDate: Date | string | null | undefined,
  residualLevel: RiskLevel,
  now: Date,
  settings: Pick<OrgSettings, 'slaDays'>,
): Date {
  if (rawDueDate instanceof Date && !Number.isNaN(rawDueDate.getTime())) {
    return new Date(rawDueDate.getTime());
  }
  if (typeof rawDueDate === 'string' && rawDueDate.trim().length > 0) {
    const ms = Date.parse(rawDueDate.trim());
    if (!Number.isNaN(ms)) {
      return new Date(ms);
    }
  }
  return dueDateFor(residualLevel, now, settings);
}

/**
 * Drafts idempotent Next Steps remediation actions for non-closed risks whose `treatment` is
 * `MITIGATE` (`FR-100`, `PLAN 5.10`). Existing actions whose normalized title starts with
 * `[R-XXX]` (case-insensitive) are recognized as already covering that risk so repeated invocations
 * do not duplicate remediation actions.
 */
export function draftActionsFromMitigatedRisks(options: {
  readonly risks: readonly RiskMitigationCandidateInput[];
  readonly existingActions?: readonly ExistingActionTitleInput[];
  readonly settings?: Pick<OrgSettings, 'slaDays'>;
  readonly now?: Date;
}): DraftActionsFromMitigatedRisksResult {
  const now = options.now ?? new Date();
  const settings = options.settings ?? { slaDays: DEFAULT_SLA_DAYS };
  const normalizedExistingTitles = (options.existingActions ?? []).map((a) =>
    a.title.trim().toLowerCase(),
  );

  const drafts: RiskMitigationDraftAction[] = [];
  let skippedCoveredRiskCount = 0;

  for (const risk of options.risks) {
    if (risk.treatment !== RiskTreatment.MITIGATE || risk.status === RiskStatus.CLOSED) {
      continue;
    }

    const codePrefix = `[${risk.code.trim()}]`.toLowerCase();
    const alreadyCovered = normalizedExistingTitles.some(
      (existingTitle) => existingTitle === codePrefix || existingTitle.startsWith(`${codePrefix} `),
    );
    if (alreadyCovered) {
      skippedCoveredRiskCount += 1;
      continue;
    }

    const levels = riskEntryLevels(risk);
    const title = truncateRiskActionTitle(`[${risk.code.trim()}] ${risk.title.trim()}`);
    const cleanDetails = risk.treatmentDetails?.trim() ?? '';
    const description =
      cleanDetails.length > 0
        ? cleanDetails
        : `Mitigate risk ${risk.code.trim()}: ${risk.threat.trim()} (${risk.vulnerability.trim()})`;
    const cleanOwner = risk.ownerName?.trim() ?? '';
    const ownerExternal = cleanOwner.length > 0 ? Object.freeze({ name: cleanOwner }) : null;
    const dueDate = resolveMitigationDueDate(risk.dueDate, levels.residualLevel, now, settings);
    const uniqueFindingIds = [
      ...new Set((risk.findingIds ?? []).map((id) => id.trim()).filter((id) => id.length > 0)),
    ];

    drafts.push(
      Object.freeze({
        riskId: risk.id,
        riskCode: risk.code.trim(),
        title,
        description,
        ownerExternal,
        dueDate,
        linkedFindingIds: Object.freeze(uniqueFindingIds),
      }),
    );
  }

  return Object.freeze({
    drafts: Object.freeze(drafts),
    skippedCoveredRiskCount,
  });
}
