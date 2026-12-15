import {
  FindingStatus,
  RiskLevel,
  type FindingStatus as FindingStatusType,
  type RiskLevel as RiskLevelType,
} from './enums.js';
import { DEFAULT_SLA_DAYS, type OrgSettings } from './schemas.js';

const MS_PER_DAY = 86_400_000;

export interface LikelihoodImpact {
  readonly likelihood: 2 | 3 | 4 | 5;
  readonly impact: 2 | 3 | 4 | 5;
}

export type RiskMatrixRow = readonly [number, number, number, number, number];
export type RiskMatrix = readonly [
  RiskMatrixRow,
  RiskMatrixRow,
  RiskMatrixRow,
  RiskMatrixRow,
  RiskMatrixRow,
];

export interface RiskMatrixFindingInput {
  readonly likelihood: number;
  readonly impact: number;
  readonly status?: FindingStatusType;
}

export const OPEN_FINDING_STATUSES = [FindingStatus.OPEN, FindingStatus.IN_REMEDIATION] as const;

export function isOpenFindingStatus(status: FindingStatusType): boolean {
  return status === FindingStatus.OPEN || status === FindingStatus.IN_REMEDIATION;
}

function assertScale1To5(value: number, label: 'likelihood' | 'impact'): 1 | 2 | 3 | 4 | 5 {
  if (!Number.isInteger(value) || value < 1 || value > 5) {
    throw new RangeError(`${label} must be an integer between 1 and 5 (received ${String(value)})`);
  }
  return value as 1 | 2 | 3 | 4 | 5;
}

/**
 * Computes the 1–25 risk score as `likelihood * impact` (SPEC FR-41).
 * Throws `RangeError` if either input is not an integer in `1..5`.
 */
export function riskScore(likelihood: number, impact: number): number {
  const validLikelihood = assertScale1To5(likelihood, 'likelihood');
  const validImpact = assertScale1To5(impact, 'impact');
  return validLikelihood * validImpact;
}

/**
 * Maps a 1–25 integer risk score to its risk level (SPEC FR-41):
 * - 1–4: `LOW`
 * - 5–9: `MEDIUM`
 * - 10–19: `HIGH` (15 and 16 are `HIGH`; 17–19 are unreachable from `1..5 × 1..5`)
 * - 20–25: `CRITICAL` (20 and 25 are `CRITICAL`)
 */
export function riskLevel(score: number): RiskLevelType {
  if (!Number.isInteger(score) || score < 1 || score > 25) {
    throw new RangeError(
      `Risk score must be an integer between 1 and 25 (received ${String(score)})`,
    );
  }
  if (score <= 4) {
    return RiskLevel.LOW;
  }
  if (score <= 9) {
    return RiskLevel.MEDIUM;
  }
  if (score <= 19) {
    return RiskLevel.HIGH;
  }
  return RiskLevel.CRITICAL;
}

/**
 * Pre-fills suggested `likelihood` and `impact` from a checklist item's default severity
 * (SPEC §8.2: CRITICAL 5×5, HIGH 4×4, MEDIUM 3×3, LOW 2×2).
 */
export function severityToLikelihoodImpact(severity: RiskLevelType): LikelihoodImpact {
  switch (severity) {
    case RiskLevel.CRITICAL:
      return { likelihood: 5, impact: 5 };
    case RiskLevel.HIGH:
      return { likelihood: 4, impact: 4 };
    case RiskLevel.MEDIUM:
      return { likelihood: 3, impact: 3 };
    case RiskLevel.LOW:
      return { likelihood: 2, impact: 2 };
    default: {
      const exhaustive: never = severity;
      throw new RangeError(`Unknown risk severity: ${String(exhaustive)}`);
    }
  }
}

/**
 * Builds an immutable 5×5 count grid indexed as `matrix[likelihood - 1][impact - 1]` (SPEC FR-42).
 * Counts findings whose `status` is omitted or active (`OPEN` | `IN_REMEDIATION`), while still
 * validating `1..5` coordinates on every input entry.
 */
export function buildRiskMatrix(findings: readonly RiskMatrixFindingInput[]): RiskMatrix {
  const grid: [
    [number, number, number, number, number],
    [number, number, number, number, number],
    [number, number, number, number, number],
    [number, number, number, number, number],
    [number, number, number, number, number],
  ] = [
    [0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0],
  ];

  for (const finding of findings) {
    const likelihood = assertScale1To5(finding.likelihood, 'likelihood');
    const impact = assertScale1To5(finding.impact, 'impact');

    if (finding.status !== undefined && !isOpenFindingStatus(finding.status)) {
      continue;
    }

    const rowIndex = (likelihood - 1) as 0 | 1 | 2 | 3 | 4;
    const colIndex = (impact - 1) as 0 | 1 | 2 | 3 | 4;
    grid[rowIndex][colIndex] += 1;
  }

  return Object.freeze([
    Object.freeze(grid[0]),
    Object.freeze(grid[1]),
    Object.freeze(grid[2]),
    Object.freeze(grid[3]),
    Object.freeze(grid[4]),
  ]) as RiskMatrix;
}

export type RiskScaleValue = 1 | 2 | 3 | 4 | 5;

export interface RiskMatrixCellSelection {
  readonly likelihood: RiskScaleValue;
  readonly impact: RiskScaleValue;
}

export interface RiskMatrixCell extends RiskMatrixCellSelection {
  readonly score: number;
  readonly level: RiskLevelType;
  readonly count: number;
}

export interface RiskMatrixSummaryRow {
  readonly likelihood: RiskScaleValue;
  readonly rowTotal: number;
  readonly cells: readonly [
    RiskMatrixCell,
    RiskMatrixCell,
    RiskMatrixCell,
    RiskMatrixCell,
    RiskMatrixCell,
  ];
}

export interface RiskMatrixSummary {
  readonly matrix: RiskMatrix;
  /** Rows ordered top-to-bottom (`likelihood = 5` down to `1`), columns left-to-right (`impact = 1` to `5`). */
  readonly rowsDescending: readonly [
    RiskMatrixSummaryRow,
    RiskMatrixSummaryRow,
    RiskMatrixSummaryRow,
    RiskMatrixSummaryRow,
    RiskMatrixSummaryRow,
  ];
  /** Column totals indexed by `impact - 1` (`impact = 1..5`). */
  readonly columnTotals: readonly [number, number, number, number, number];
  readonly totalOpenFindings: number;
  readonly totalAllFindings: number;
  readonly openByLevel: Readonly<Record<RiskLevelType, number>>;
}

const LIKELIHOOD_DESCENDING: readonly [5, 4, 3, 2, 1] = [5, 4, 3, 2, 1];
const IMPACT_ASCENDING: readonly [1, 2, 3, 4, 5] = [1, 2, 3, 4, 5];

/**
 * Computes the complete 5×5 open-findings risk matrix summary — including top-to-bottom
 * `rowsDescending` (`likelihood = 5..1`), left-to-right cells (`impact = 1..5`), row/column totals,
 * and open counts grouped by `RiskLevel` (SPEC FR-41, FR-42 & PLAN 5.3).
 */
export function summarizeFindingsRiskMatrix(
  findings: readonly RiskMatrixFindingInput[],
): RiskMatrixSummary {
  const matrix = buildRiskMatrix(findings);
  const columnTotals: [number, number, number, number, number] = [0, 0, 0, 0, 0];
  const openByLevel: Record<RiskLevelType, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  let totalOpenFindings = 0;

  const rows = LIKELIHOOD_DESCENDING.map((likelihood) => {
    let rowTotal = 0;
    const cells = IMPACT_ASCENDING.map((impact) => {
      const score = riskScore(likelihood, impact);
      const level = riskLevel(score);
      const count = matrix[likelihood - 1]![impact - 1]!;
      rowTotal += count;
      columnTotals[impact - 1]! += count;
      totalOpenFindings += count;
      openByLevel[level] += count;
      return Object.freeze({
        likelihood,
        impact,
        score,
        level,
        count,
      });
    }) as unknown as readonly [
      RiskMatrixCell,
      RiskMatrixCell,
      RiskMatrixCell,
      RiskMatrixCell,
      RiskMatrixCell,
    ];

    return Object.freeze({
      likelihood,
      rowTotal,
      cells: Object.freeze(cells),
    });
  }) as unknown as readonly [
    RiskMatrixSummaryRow,
    RiskMatrixSummaryRow,
    RiskMatrixSummaryRow,
    RiskMatrixSummaryRow,
    RiskMatrixSummaryRow,
  ];

  return Object.freeze({
    matrix,
    rowsDescending: Object.freeze(rows),
    columnTotals: Object.freeze(columnTotals) as readonly [number, number, number, number, number],
    totalOpenFindings,
    totalAllFindings: findings.length,
    openByLevel: Object.freeze(openByLevel),
  });
}

/**
 * Filters a findings collection down to a clicked 5×5 risk matrix cell `(likelihood, impact)`.
 * Defaults `openOnly` to `true` so the filtered list matches the cell's open-finding count (FR-42).
 */
export function filterFindingsByMatrixCell<
  TFinding extends {
    readonly likelihood: number;
    readonly impact: number;
    readonly status?: FindingStatusType;
  },
>(
  findings: readonly TFinding[],
  cell: RiskMatrixCellSelection,
  options?: { readonly openOnly?: boolean },
): readonly TFinding[] {
  const validLikelihood = assertScale1To5(cell.likelihood, 'likelihood');
  const validImpact = assertScale1To5(cell.impact, 'impact');
  const openOnly = options?.openOnly ?? true;

  return Object.freeze(
    findings.filter((finding) => {
      if (finding.likelihood !== validLikelihood || finding.impact !== validImpact) {
        return false;
      }
      if (openOnly && finding.status !== undefined && !isOpenFindingStatus(finding.status)) {
        return false;
      }
      return true;
    }),
  );
}

/**
 * Computes the remediation SLA due date in UTC from `from` plus `settings.slaDays[level]` days
 * (SPEC FR-44 & NFR-6). Does not mutate `from`.
 */
export function dueDateFor(
  level: RiskLevelType,
  from: Date,
  settings: Pick<OrgSettings, 'slaDays'> = { slaDays: DEFAULT_SLA_DAYS },
): Date {
  if (!(from instanceof Date) || Number.isNaN(from.getTime())) {
    throw new RangeError('Invalid "from" date');
  }

  let slaDays: number;
  switch (level) {
    case RiskLevel.CRITICAL:
    case RiskLevel.HIGH:
    case RiskLevel.MEDIUM:
    case RiskLevel.LOW:
      slaDays = settings.slaDays[level];
      break;
    default: {
      const exhaustive: never = level;
      throw new RangeError(`Unknown risk level: ${String(exhaustive)}`);
    }
  }

  if (!Number.isInteger(slaDays) || slaDays < 1) {
    throw new RangeError(
      `SLA days for ${level} must be a positive integer (received ${String(slaDays)})`,
    );
  }

  return new Date(from.getTime() + slaDays * MS_PER_DAY);
}
