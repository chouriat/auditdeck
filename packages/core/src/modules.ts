import { z } from 'zod';

import {
  ControlStatus,
  ControlStatusSchema,
  ControlStatusValues,
  DeadlineStatus,
  ItemResult,
  ItemResultSchema,
  type ControlStatus as ControlStatusType,
  type DeadlineStatus as DeadlineStatusType,
  type ItemResult as ItemResultType,
  type RiskLevel,
} from './enums.js';
import { buildRiskMatrix, riskLevel, riskScore, type RiskMatrix } from './risk.js';
import { MAX_SHORT_TEXT_LENGTH } from './schemas.js';

const MS_PER_DAY = 86_400_000;
const isoDateOrDateTime = z.union([z.iso.datetime(), z.iso.date()]);
const isoDateOnly = z.iso.date();

export const DUE_SOON_THRESHOLD_DAYS = 3;
export const MAX_CAMPAIGN_COUNT = 10_000_000;
export const MAX_CAMPAIGN_MINUTES = 525_600;

// ---- Compliance module (SPEC FR-97) ----

export type MappedControlItemInput =
  | ItemResultType
  | {
      readonly result: ItemResultType;
    };

export type CoverageControlInput =
  | {
      readonly frameworkKey?: string;
      readonly derivedStatus: ControlStatusType;
      readonly overrideStatus?: ControlStatusType | null;
    }
  | {
      readonly frameworkKey?: string;
      readonly status: ControlStatusType;
    };

export interface ControlCoverageSummary {
  readonly assessed: number;
  readonly total: number;
  readonly percent: number;
  readonly byStatus: Readonly<Record<ControlStatusType, number>>;
}

function extractValidatedItemResult(item: MappedControlItemInput): ItemResultType {
  const raw = typeof item === 'string' ? item : item?.result;
  const parsed = ItemResultSchema.safeParse(raw);
  if (!parsed.success) {
    throw new RangeError(`Invalid checklist item result: ${String(raw)}`);
  }
  return parsed.data;
}

function extractEffectiveControlStatus(control: CoverageControlInput): ControlStatusType {
  let raw: unknown;
  if ('status' in control) {
    raw = control.status;
  } else {
    raw =
      control.overrideStatus !== undefined && control.overrideStatus !== null
        ? control.overrideStatus
        : control.derivedStatus;
  }
  const parsed = ControlStatusSchema.safeParse(raw);
  if (!parsed.success) {
    throw new RangeError(`Invalid control status: ${String(raw)}`);
  }
  return parsed.data;
}

/**
 * Derives a framework control's compliance status from its mapped audit items (SPEC FR-97 & PLAN 1.9):
 * - No mapped items (`[]`) -> `NOT_COVERED`
 * - Any `FAIL` -> `NOT_MET`
 * - Else any `PARTIAL` -> `PARTIALLY_MET`
 * - Else all `PASS` or `NA` -> `MET`
 * - Otherwise (e.g. `NOT_STARTED` or `NEEDS_REVIEW` remaining) -> `NOT_ASSESSED`
 */
export function deriveControlStatus(
  mappedItems: readonly MappedControlItemInput[],
): ControlStatusType {
  if (mappedItems.length === 0) {
    return ControlStatus.NOT_COVERED;
  }

  let hasFail = false;
  let hasPartial = false;
  let allPassOrNa = true;

  for (const entry of mappedItems) {
    const result = extractValidatedItemResult(entry);
    if (result === ItemResult.FAIL) {
      hasFail = true;
    } else if (result === ItemResult.PARTIAL) {
      hasPartial = true;
    }

    if (result !== ItemResult.PASS && result !== ItemResult.NA) {
      allPassOrNa = false;
    }
  }

  if (hasFail) {
    return ControlStatus.NOT_MET;
  }
  if (hasPartial) {
    return ControlStatus.PARTIALLY_MET;
  }
  if (allPassOrNa) {
    return ControlStatus.MET;
  }
  return ControlStatus.NOT_ASSESSED;
}

/**
 * Computes framework control coverage (`controls assessed / controls in scope`; SPEC FR-97 & PLAN 1.9).
 * - Uses `overrideStatus ?? derivedStatus` as each control's effective status.
 * - Counts `MET`, `PARTIALLY_MET`, and `NOT_MET` as assessed; `NOT_ASSESSED` and `NOT_COVERED` are unassessed.
 * - Clamps incomplete (`< 100%`) percentages to at most `99` so `100%` appears only when `assessed === total > 0`.
 */
export function coverage(controls: readonly CoverageControlInput[]): ControlCoverageSummary {
  const counts: Record<ControlStatusType, number> = {
    MET: 0,
    PARTIALLY_MET: 0,
    NOT_MET: 0,
    NOT_ASSESSED: 0,
    NOT_COVERED: 0,
  };

  for (const ctrl of controls) {
    const status = extractEffectiveControlStatus(ctrl);
    counts[status] += 1;
  }

  const total = controls.length;
  const assessed = counts.MET + counts.PARTIALLY_MET + counts.NOT_MET;

  let percent = 0;
  if (total > 0 && assessed > 0) {
    percent = assessed === total ? 100 : Math.min(99, Math.round((assessed / total) * 100));
  }

  const byStatus = Object.freeze(
    Object.fromEntries(ControlStatusValues.map((key) => [key, counts[key]])) as Record<
      ControlStatusType,
      number
    >,
  );

  return Object.freeze({
    assessed,
    total,
    percent,
    byStatus,
  });
}

/**
 * Groups control statuses by `frameworkKey` and returns per-framework `ControlCoverageSummary`
 * records using `Object.fromEntries` (safe against prototype keys such as `"__proto__"`).
 */
export function coverageByFramework(
  controls: readonly (CoverageControlInput & { readonly frameworkKey: string })[],
): Readonly<Record<string, ControlCoverageSummary>> {
  const grouped = new Map<string, CoverageControlInput[]>();

  for (const ctrl of controls) {
    if (
      typeof ctrl.frameworkKey !== 'string' ||
      ctrl.frameworkKey.trim().length === 0 ||
      ctrl.frameworkKey.trim().length > MAX_SHORT_TEXT_LENGTH
    ) {
      throw new RangeError('frameworkKey must be a non-empty string of at most 200 characters');
    }
    const key = ctrl.frameworkKey.trim();
    let bucket = grouped.get(key);
    if (!bucket) {
      bucket = [];
      grouped.set(key, bucket);
    }
    bucket.push(ctrl);
  }

  return Object.freeze(
    Object.fromEntries(
      [...grouped.entries()].map(([fwKey, fwControls]) => [fwKey, coverage(fwControls)]),
    ),
  );
}

// ---- Social engineering module (SPEC FR-99) ----

const campaignCountField = z.number().int().min(0).max(MAX_CAMPAIGN_COUNT);

/**
 * Unrefined social-engineering aggregate metrics schema; supports Zod 4 `.partial()` derivation.
 */
export const SeCampaignMetricsBaseSchema = z.strictObject({
  populationSize: campaignCountField.optional(),
  sent: campaignCountField,
  delivered: campaignCountField,
  opened: campaignCountField,
  clicked: campaignCountField,
  submitted: campaignCountField,
  reported: campaignCountField,
  minutesToFirstReport: z.number().min(0).max(MAX_CAMPAIGN_MINUTES).nullable().optional(),
});

export function refineSeCampaignMetrics(
  metrics: {
    readonly populationSize?: number | undefined;
    readonly sent?: number | undefined;
    readonly delivered?: number | undefined;
    readonly opened?: number | undefined;
    readonly clicked?: number | undefined;
    readonly submitted?: number | undefined;
    readonly reported?: number | undefined;
  },
  ctx: z.RefinementCtx,
): void {
  if (
    metrics.populationSize !== undefined &&
    metrics.sent !== undefined &&
    metrics.sent > metrics.populationSize
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['sent'],
      message: 'sent cannot exceed populationSize',
    });
  }
  if (
    metrics.delivered !== undefined &&
    metrics.sent !== undefined &&
    metrics.delivered > metrics.sent
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['delivered'],
      message: 'delivered cannot exceed sent',
    });
  }
  if (
    metrics.opened !== undefined &&
    metrics.delivered !== undefined &&
    metrics.opened > metrics.delivered
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['opened'],
      message: 'opened cannot exceed delivered',
    });
  }
  if (
    metrics.clicked !== undefined &&
    metrics.delivered !== undefined &&
    metrics.clicked > metrics.delivered
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['clicked'],
      message: 'clicked cannot exceed delivered',
    });
  }
  if (
    metrics.submitted !== undefined &&
    metrics.clicked !== undefined &&
    metrics.submitted > metrics.clicked
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['submitted'],
      message: 'submitted cannot exceed clicked',
    });
  }
  if (
    metrics.reported !== undefined &&
    metrics.delivered !== undefined &&
    metrics.reported > metrics.delivered
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['reported'],
      message: 'reported cannot exceed delivered',
    });
  }
}

export const SeCampaignMetricsSchema =
  SeCampaignMetricsBaseSchema.superRefine(refineSeCampaignMetrics);
export const SeCampaignMetrics = SeCampaignMetricsSchema;
export type SeCampaignMetrics = z.infer<typeof SeCampaignMetricsSchema>;

export interface SeCampaignRates {
  /** `delivered / sent` percentage (`0..100`, 2 decimals; `0` when `sent === 0`). */
  readonly deliveryRate: number;
  /** `opened / delivered` percentage (`0..100`, 2 decimals; `0` when `delivered === 0`). */
  readonly openRate: number;
  /** `clicked / delivered` percentage (`0..100`, 2 decimals; `0` when `delivered === 0`). */
  readonly clickRate: number;
  /** `submitted / delivered` percentage (`0..100`, 2 decimals; `0` when `delivered === 0`). */
  readonly submitRate: number;
  /** `reported / delivered` percentage (`0..100`, 2 decimals; `0` when `delivered === 0`). */
  readonly reportRate: number;
}

function toRatePercent(numerator: number, denominator: number): number {
  if (denominator === 0 || numerator === 0) {
    return 0;
  }
  return Math.round((numerator * 10_000) / denominator) / 100;
}

/**
 * Validates social-engineering campaign funnel counts (e.g. `submitted <= clicked <= delivered <= sent`,
 * `opened <= delivered`, `reported <= delivered`) and returns `0..100` percentage rates rounded to
 * 2 decimal places (SPEC FR-99 & PLAN 1.9).
 */
export function campaignRates(rawMetrics: SeCampaignMetrics): SeCampaignRates {
  const parsed = SeCampaignMetricsSchema.safeParse(rawMetrics);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) =>
        issue.path.length > 0 ? `${issue.path.join('.')}: ${issue.message}` : issue.message,
      )
      .join('; ');
    throw new RangeError(`Invalid social engineering campaign metrics (${details})`);
  }

  const { sent, delivered, opened, clicked, submitted, reported } = parsed.data;

  return Object.freeze({
    deliveryRate: toRatePercent(delivered, sent),
    openRate: toRatePercent(opened, delivered),
    clickRate: toRatePercent(clicked, delivered),
    submitRate: toRatePercent(submitted, delivered),
    reportRate: toRatePercent(reported, delivered),
  });
}

// ---- Risk register module (SPEC FR-100) ----

export interface RiskEntryCoordinatesInput {
  readonly inherentLikelihood: number;
  readonly inherentImpact: number;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
}

export interface ResidualRiskCoordinatesInput {
  readonly residualLikelihood: number;
  readonly residualImpact: number;
}

export interface RiskEntryLevels {
  readonly inherentScore: number;
  readonly inherentLevel: RiskLevel;
  readonly residualScore: number;
  readonly residualLevel: RiskLevel;
}

export interface RiskRegisterMatrices {
  readonly inherent: RiskMatrix;
  readonly residual: RiskMatrix;
}

/**
 * Computes inherent and residual 1–25 scores and `RiskLevel`s for a risk-register entry
 * via the Task 1.2 risk engine (SPEC FR-100 & PLAN 1.9).
 */
export function riskEntryLevels(entry: RiskEntryCoordinatesInput): RiskEntryLevels {
  const inherentScore = riskScore(entry.inherentLikelihood, entry.inherentImpact);
  const residualScore = riskScore(entry.residualLikelihood, entry.residualImpact);

  return Object.freeze({
    inherentScore,
    inherentLevel: riskLevel(inherentScore),
    residualScore,
    residualLevel: riskLevel(residualScore),
  });
}

/**
 * Returns `true` iff the entry's residual risk score strictly exceeds `appetite` (`1..25` int;
 * SPEC FR-100 & PLAN 1.9).
 */
export function aboveAppetite(entry: ResidualRiskCoordinatesInput, appetite: number): boolean {
  if (!Number.isInteger(appetite) || appetite < 1 || appetite > 25) {
    throw new RangeError(
      `Risk appetite must be an integer between 1 and 25 (received ${String(appetite)})`,
    );
  }
  const residualScore = riskScore(entry.residualLikelihood, entry.residualImpact);
  return residualScore > appetite;
}

/**
 * Builds paired inherent and residual 5×5 risk matrices (`matrix[likelihood - 1][impact - 1]`)
 * for a risk register (SPEC FR-100 & PLAN 1.9).
 */
export function buildRiskMatrices(
  entries: readonly RiskEntryCoordinatesInput[],
): RiskRegisterMatrices {
  const inherentInputs = entries.map((entry) => ({
    likelihood: entry.inherentLikelihood,
    impact: entry.inherentImpact,
  }));
  const residualInputs = entries.map((entry) => ({
    likelihood: entry.residualLikelihood,
    impact: entry.residualImpact,
  }));

  return Object.freeze({
    inherent: buildRiskMatrix(inherentInputs),
    residual: buildRiskMatrix(residualInputs),
  });
}

// ---- Event-driven module (SPEC FR-101) ----

function parseStrictUtcDate(value: Date | string, label: string): Date {
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new RangeError(`Invalid "${label}" date`);
    }
    return value;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (isoDateOrDateTime.safeParse(trimmed).success) {
      const ms = Date.parse(trimmed);
      if (!Number.isNaN(ms)) {
        // A date-only deadline (the profile's `deadline` field is `type: date`) means "by the end of
        // that UTC day", so the audit is not OVERDUE while the deadline day is still running.
        return new Date(isoDateOnly.safeParse(trimmed).success ? ms + MS_PER_DAY - 1 : ms);
      }
    }
  }
  throw new RangeError(`Invalid "${label}" date`);
}

/**
 * Evaluates an event-driven audit's completion deadline status in UTC (SPEC FR-101 & PLAN 1.9):
 * A date-only `deadline` (`YYYY-MM-DD`) counts as the end of that UTC day (`23:59:59.999Z`).
 * - `deadline < now` -> `'OVERDUE'`
 * - `0 <= deadline - now <= 3 days` -> `'DUE_SOON'`
 * - `deadline - now > 3 days` -> `'ON_TRACK'`
 */
export function deadlineStatus(
  deadline: Date | string,
  now: Date = new Date(),
): DeadlineStatusType {
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
    throw new RangeError('Invalid "now" date');
  }
  const deadlineDate = parseStrictUtcDate(deadline, 'deadline');
  const remainingMs = deadlineDate.getTime() - now.getTime();

  if (remainingMs < 0) {
    return DeadlineStatus.OVERDUE;
  }
  if (remainingMs <= DUE_SOON_THRESHOLD_DAYS * MS_PER_DAY) {
    return DeadlineStatus.DUE_SOON;
  }
  return DeadlineStatus.ON_TRACK;
}
