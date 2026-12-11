import { describe, expect, it } from 'vitest';

import {
  aboveAppetite,
  buildRiskMatrices,
  campaignRates,
  ControlStatus,
  coverage,
  coverageByFramework,
  DeadlineStatus,
  deadlineStatus,
  deriveControlStatus,
  DUE_SOON_THRESHOLD_DAYS,
  refineSeCampaignMetrics,
  riskEntryLevels,
  SeCampaignMetricsBaseSchema,
  type ControlStatus as ControlStatusType,
  type ItemResult,
  type RiskMatrix,
  type SeCampaignMetrics,
} from '../src/index.js';

const MS_PER_DAY = 86_400_000;

function sumMatrix(matrix: RiskMatrix): number {
  let total = 0;
  for (const row of matrix) {
    for (const cell of row) {
      total += cell;
    }
  }
  return total;
}

describe('Task 1.9: Compliance module — deriveControlStatus & coverage (FR-97)', () => {
  const precedenceCases: ReadonlyArray<{
    readonly name: string;
    readonly items: readonly ItemResult[];
    readonly expected: ControlStatusType;
  }> = [
    { name: 'empty mapped items -> NOT_COVERED', items: [], expected: ControlStatus.NOT_COVERED },
    { name: 'single PASS -> MET', items: ['PASS'], expected: ControlStatus.MET },
    { name: 'single NA -> MET', items: ['NA'], expected: ControlStatus.MET },
    { name: 'all PASS and NA -> MET', items: ['PASS', 'NA', 'PASS'], expected: ControlStatus.MET },
    {
      name: 'single NOT_STARTED -> NOT_ASSESSED',
      items: ['NOT_STARTED'],
      expected: ControlStatus.NOT_ASSESSED,
    },
    {
      name: 'single NEEDS_REVIEW -> NOT_ASSESSED',
      items: ['NEEDS_REVIEW'],
      expected: ControlStatus.NOT_ASSESSED,
    },
    {
      name: 'PASS + NOT_STARTED -> NOT_ASSESSED',
      items: ['PASS', 'NOT_STARTED'],
      expected: ControlStatus.NOT_ASSESSED,
    },
    {
      name: 'PASS + NEEDS_REVIEW -> NOT_ASSESSED',
      items: ['PASS', 'NEEDS_REVIEW'],
      expected: ControlStatus.NOT_ASSESSED,
    },
    {
      name: 'PARTIAL beats NOT_STARTED, NEEDS_REVIEW, PASS, and NA -> PARTIALLY_MET',
      items: ['PASS', 'NOT_STARTED', 'NEEDS_REVIEW', 'PARTIAL', 'NA'],
      expected: ControlStatus.PARTIALLY_MET,
    },
    {
      name: 'FAIL beats PARTIAL, NOT_STARTED, NEEDS_REVIEW, PASS, and NA -> NOT_MET',
      items: ['PASS', 'PARTIAL', 'NOT_STARTED', 'NEEDS_REVIEW', 'FAIL', 'NA'],
      expected: ControlStatus.NOT_MET,
    },
  ];

  it.each(precedenceCases)('$name', ({ items, expected }) => {
    expect(deriveControlStatus(items)).toBe(expected);
    // Also verify object items ({ result }) yield identical derived status
    expect(deriveControlStatus(items.map((result) => ({ result })))).toBe(expected);
  });

  it('rejects unknown runtime item results', () => {
    expect(() => deriveControlStatus(['BOGUS' as ItemResult])).toThrow(RangeError);
  });

  const coverageCases = [
    {
      name: 'empty framework control list -> 0%',
      controls: [],
      expected: {
        assessed: 0,
        total: 0,
        percent: 0,
        byStatus: { MET: 0, PARTIALLY_MET: 0, NOT_MET: 0, NOT_ASSESSED: 0, NOT_COVERED: 0 },
      },
    },
    {
      name: 'mixed derived and overridden statuses (MET, PARTIALLY_MET, NOT_MET count as assessed)',
      controls: [
        { derivedStatus: 'MET' as const },
        { derivedStatus: 'PARTIALLY_MET' as const },
        { derivedStatus: 'NOT_MET' as const },
        { derivedStatus: 'NOT_ASSESSED' as const },
        { derivedStatus: 'NOT_COVERED' as const },
        // Overridden NOT_COVERED -> MET counts as assessed!
        { derivedStatus: 'NOT_COVERED' as const, overrideStatus: 'MET' as const },
      ],
      expected: {
        assessed: 4,
        total: 6,
        percent: 67,
        byStatus: { MET: 2, PARTIALLY_MET: 1, NOT_MET: 1, NOT_ASSESSED: 1, NOT_COVERED: 1 },
      },
    },
    {
      name: 'all controls assessed -> 100%',
      controls: [
        { status: 'MET' as const },
        { status: 'NOT_MET' as const },
        { status: 'PARTIALLY_MET' as const },
      ],
      expected: {
        assessed: 3,
        total: 3,
        percent: 100,
        byStatus: { MET: 1, PARTIALLY_MET: 1, NOT_MET: 1, NOT_ASSESSED: 0, NOT_COVERED: 0 },
      },
    },
    {
      name: '199 of 200 controls assessed clamps to 99% instead of premature 100%',
      controls: Array.from({ length: 200 }, (_, idx) => ({
        derivedStatus: (idx < 199 ? 'MET' : 'NOT_COVERED') as ControlStatusType,
      })),
      expected: {
        assessed: 199,
        total: 200,
        percent: 99,
        byStatus: { MET: 199, PARTIALLY_MET: 0, NOT_MET: 0, NOT_ASSESSED: 0, NOT_COVERED: 1 },
      },
    },
  ];

  it.each(coverageCases)('coverage(): $name', ({ controls, expected }) => {
    const summary = coverage(controls);
    expect(summary).toEqual(expected);
    expect(Object.isFrozen(summary)).toBe(true);
    expect(Object.isFrozen(summary.byStatus)).toBe(true);
  });

  it('computes coverage per framework safely (including "__proto__" frameworkKey)', () => {
    const perFw = coverageByFramework([
      { frameworkKey: 'ISO27001-2022', derivedStatus: 'MET' },
      { frameworkKey: 'ISO27001-2022', derivedStatus: 'NOT_COVERED' },
      { frameworkKey: 'SOC2', derivedStatus: 'NOT_MET' },
      { frameworkKey: '__proto__', derivedStatus: 'PARTIALLY_MET' },
    ]);

    expect(Object.getPrototypeOf(perFw)).toBe(Object.prototype);
    expect(Object.keys(perFw).sort()).toEqual(['ISO27001-2022', 'SOC2', '__proto__']);
    expect(perFw['ISO27001-2022']).toMatchObject({ assessed: 1, total: 2, percent: 50 });
    expect(perFw['SOC2']).toMatchObject({ assessed: 1, total: 1, percent: 100 });
    expect(Object.getOwnPropertyDescriptor(perFw, '__proto__')?.value).toMatchObject({
      assessed: 1,
      total: 1,
      percent: 100,
    });

    expect(() => coverage([{ status: 'INVALID' as ControlStatusType }])).toThrow(RangeError);
    expect(() => coverageByFramework([{ frameworkKey: '  ', status: 'MET' }])).toThrow(RangeError);
  });
});

describe('Task 1.9: Social engineering module — campaignRates (FR-99)', () => {
  const validCampaignCases: ReadonlyArray<{
    readonly name: string;
    readonly metrics: SeCampaignMetrics;
    readonly expected: ReturnType<typeof campaignRates>;
  }> = [
    {
      name: 'standard phishing funnel with bounces',
      metrics: {
        populationSize: 250,
        sent: 200,
        delivered: 190,
        opened: 95,
        clicked: 38,
        submitted: 19,
        reported: 57,
        minutesToFirstReport: 4.5,
      },
      expected: {
        deliveryRate: 95,
        openRate: 50,
        clickRate: 20,
        submitRate: 10,
        reportRate: 30,
      },
    },
    {
      name: 'image-blocking mail clients where clicked > opened and reported > opened',
      metrics: {
        sent: 100,
        delivered: 100,
        opened: 12,
        clicked: 25,
        submitted: 5,
        reported: 40,
        minutesToFirstReport: 2,
      },
      expected: {
        deliveryRate: 100,
        openRate: 12,
        clickRate: 25,
        submitRate: 5,
        reportRate: 40,
      },
    },
    {
      name: 'two-decimal rounding without IEEE-754 floating-point noise (14/100 and 1/3)',
      metrics: {
        sent: 300,
        delivered: 300,
        opened: 100, // 33.33%
        clicked: 42, // 14%
        submitted: 1, // 0.33%
        reported: 87, // 29%
      },
      expected: {
        deliveryRate: 100,
        openRate: 33.33,
        clickRate: 14,
        submitRate: 0.33,
        reportRate: 29,
      },
    },
    {
      name: 'zero delivered / zero sent returns 0 rates without NaN',
      metrics: {
        sent: 10,
        delivered: 0,
        opened: 0,
        clicked: 0,
        submitted: 0,
        reported: 0,
        minutesToFirstReport: null,
      },
      expected: {
        deliveryRate: 0,
        openRate: 0,
        clickRate: 0,
        submitRate: 0,
        reportRate: 0,
      },
    },
  ];

  it.each(validCampaignCases)('$name', ({ metrics, expected }) => {
    const rates = campaignRates(metrics);
    expect(rates).toEqual(expected);
    expect(Object.isFrozen(rates)).toBe(true);
  });

  const invalidCampaignCases: ReadonlyArray<{
    readonly name: string;
    readonly metrics: SeCampaignMetrics;
    readonly errorPattern: RegExp;
  }> = [
    {
      name: 'sent > populationSize',
      metrics: {
        populationSize: 50,
        sent: 51,
        delivered: 50,
        opened: 10,
        clicked: 5,
        submitted: 1,
        reported: 2,
      },
      errorPattern: /sent cannot exceed populationSize/,
    },
    {
      name: 'delivered > sent',
      metrics: {
        sent: 50,
        delivered: 51,
        opened: 10,
        clicked: 5,
        submitted: 1,
        reported: 2,
      },
      errorPattern: /delivered cannot exceed sent/,
    },
    {
      name: 'opened > delivered',
      metrics: {
        sent: 50,
        delivered: 40,
        opened: 41,
        clicked: 5,
        submitted: 1,
        reported: 2,
      },
      errorPattern: /opened cannot exceed delivered/,
    },
    {
      name: 'clicked > delivered',
      metrics: {
        sent: 50,
        delivered: 40,
        opened: 20,
        clicked: 41,
        submitted: 1,
        reported: 2,
      },
      errorPattern: /clicked cannot exceed delivered/,
    },
    {
      name: 'submitted > clicked',
      metrics: {
        sent: 50,
        delivered: 40,
        opened: 20,
        clicked: 5,
        submitted: 6,
        reported: 2,
      },
      errorPattern: /submitted cannot exceed clicked/,
    },
    {
      name: 'reported > delivered',
      metrics: {
        sent: 50,
        delivered: 40,
        opened: 20,
        clicked: 5,
        submitted: 1,
        reported: 41,
      },
      errorPattern: /reported cannot exceed delivered/,
    },
    {
      name: 'negative count',
      metrics: {
        sent: 50,
        delivered: 40,
        opened: -1,
        clicked: 5,
        submitted: 1,
        reported: 2,
      },
      errorPattern: /opened/,
    },
    {
      name: 'non-integer count',
      metrics: {
        sent: 50,
        delivered: 40,
        opened: 10,
        clicked: 5.5,
        submitted: 1,
        reported: 2,
      },
      errorPattern: /clicked/,
    },
    {
      name: 'negative minutesToFirstReport',
      metrics: {
        sent: 50,
        delivered: 40,
        opened: 10,
        clicked: 5,
        submitted: 1,
        reported: 2,
        minutesToFirstReport: -0.5,
      },
      errorPattern: /minutesToFirstReport/,
    },
  ];

  it.each(invalidCampaignCases)('rejects invalid metrics: $name', ({ metrics, errorPattern }) => {
    expect(() => campaignRates(metrics)).toThrow(errorPattern);
  });

  it('supports Zod 4 .partial() derivation on SeCampaignMetricsBaseSchema', () => {
    const partialMetrics =
      SeCampaignMetricsBaseSchema.partial().superRefine(refineSeCampaignMetrics);
    expect(partialMetrics.safeParse({ reported: 12 }).success).toBe(true);
    expect(partialMetrics.safeParse({ delivered: 10, clicked: 11 }).success).toBe(false);
    expect(partialMetrics.safeParse({ reported: 12, unknownKey: 1 }).success).toBe(false);
  });
});

describe('Task 1.9: Risk register module — riskEntryLevels, aboveAppetite, buildRiskMatrices (FR-100)', () => {
  const levelCases = [
    {
      entry: {
        inherentLikelihood: 5,
        inherentImpact: 5,
        residualLikelihood: 3,
        residualImpact: 2,
      },
      expected: {
        inherentScore: 25,
        inherentLevel: 'CRITICAL',
        residualScore: 6,
        residualLevel: 'MEDIUM',
      },
    },
    {
      entry: {
        inherentLikelihood: 4,
        inherentImpact: 4,
        residualLikelihood: 2,
        residualImpact: 2,
      },
      expected: {
        inherentScore: 16,
        inherentLevel: 'HIGH',
        residualScore: 4,
        residualLevel: 'LOW',
      },
    },
    {
      entry: {
        inherentLikelihood: 5,
        inherentImpact: 4,
        residualLikelihood: 4,
        residualImpact: 3,
      },
      expected: {
        inherentScore: 20,
        inherentLevel: 'CRITICAL',
        residualScore: 12,
        residualLevel: 'HIGH',
      },
    },
  ] as const;

  it.each(levelCases)('riskEntryLevels($entry) -> $expected', ({ entry, expected }) => {
    const levels = riskEntryLevels(entry);
    expect(levels).toEqual(expected);
    expect(Object.isFrozen(levels)).toBe(true);
  });

  const appetiteCases = [
    { residualLikelihood: 3, residualImpact: 3, appetite: 9, expected: false }, // 9 <= 9
    { residualLikelihood: 2, residualImpact: 5, appetite: 9, expected: true }, // 10 > 9
    { residualLikelihood: 1, residualImpact: 1, appetite: 1, expected: false }, // 1 <= 1
    { residualLikelihood: 5, residualImpact: 5, appetite: 25, expected: false }, // 25 <= 25
    { residualLikelihood: 5, residualImpact: 5, appetite: 24, expected: true }, // 25 > 24
  ] as const;

  it.each(appetiteCases)(
    'aboveAppetite($residualLikelihood x $residualImpact, appetite=$appetite) -> $expected',
    ({ residualLikelihood, residualImpact, appetite, expected }) => {
      expect(aboveAppetite({ residualLikelihood, residualImpact }, appetite)).toBe(expected);
    },
  );

  it('builds paired 5x5 inherent and residual matrices and rejects invalid coordinates or appetite', () => {
    const entries = [
      {
        inherentLikelihood: 5,
        inherentImpact: 5,
        residualLikelihood: 2,
        residualImpact: 2,
      },
      {
        inherentLikelihood: 5,
        inherentImpact: 5,
        residualLikelihood: 3,
        residualImpact: 2,
      },
      {
        inherentLikelihood: 4,
        inherentImpact: 3,
        residualLikelihood: 2,
        residualImpact: 2,
      },
    ];

    const matrices = buildRiskMatrices(entries);
    expect(Object.isFrozen(matrices)).toBe(true);
    expect(sumMatrix(matrices.inherent)).toBe(3);
    expect(sumMatrix(matrices.residual)).toBe(3);

    // Inherent: two at (5,5) -> [4][4], one at (4,3) -> [3][2]
    expect(matrices.inherent[4]?.[4]).toBe(2);
    expect(matrices.inherent[3]?.[2]).toBe(1);

    // Residual: two shifted down to (2,2) -> [1][1], one to (3,2) -> [2][1]
    expect(matrices.residual[1]?.[1]).toBe(2);
    expect(matrices.residual[2]?.[1]).toBe(1);
    expect(matrices.residual[4]?.[4]).toBe(0);

    expect(() => aboveAppetite({ residualLikelihood: 3, residualImpact: 3 }, 0)).toThrow(
      RangeError,
    );
    expect(() => aboveAppetite({ residualLikelihood: 3, residualImpact: 3 }, 26)).toThrow(
      RangeError,
    );
    expect(() => aboveAppetite({ residualLikelihood: 6, residualImpact: 3 }, 9)).toThrow(
      RangeError,
    );
  });
});

describe('Task 1.9: Event-driven module — deadlineStatus (FR-101)', () => {
  const now = new Date('2026-12-10T12:00:00.000Z');

  const deadlineCases = [
    {
      name: '1 ms past deadline -> OVERDUE',
      deadline: new Date(now.getTime() - 1),
      expected: DeadlineStatus.OVERDUE,
    },
    {
      name: 'ISO date before today -> OVERDUE',
      deadline: '2026-12-09', // ends 2026-12-09T23:59:59.999Z < now
      expected: DeadlineStatus.OVERDUE,
    },
    {
      name: 'ISO date equal to today -> DUE_SOON (deadline day still running)',
      deadline: '2026-12-10', // ends 2026-12-10T23:59:59.999Z > now
      expected: DeadlineStatus.DUE_SOON,
    },
    {
      name: 'ISO date 3 days ahead -> ON_TRACK (ends 3.5 days after now)',
      deadline: '2026-12-13',
      expected: DeadlineStatus.ON_TRACK,
    },
    {
      name: 'exact deadline timestamp (0 ms remaining) -> DUE_SOON',
      deadline: new Date(now.getTime()),
      expected: DeadlineStatus.DUE_SOON,
    },
    {
      name: '2 days remaining -> DUE_SOON',
      deadline: new Date(now.getTime() + 2 * MS_PER_DAY),
      expected: DeadlineStatus.DUE_SOON,
    },
    {
      name: 'exact 3-day boundary (<= 3 days) -> DUE_SOON',
      deadline: new Date(now.getTime() + DUE_SOON_THRESHOLD_DAYS * MS_PER_DAY),
      expected: DeadlineStatus.DUE_SOON,
    },
    {
      name: '3 days + 1 ms remaining -> ON_TRACK',
      deadline: new Date(now.getTime() + DUE_SOON_THRESHOLD_DAYS * MS_PER_DAY + 1),
      expected: DeadlineStatus.ON_TRACK,
    },
    {
      name: 'ISO datetime 10 days ahead -> ON_TRACK',
      deadline: '2026-12-20T12:00:00Z',
      expected: DeadlineStatus.ON_TRACK,
    },
  ] as const;

  it.each(deadlineCases)('$name', ({ deadline, expected }) => {
    expect(deadlineStatus(deadline, now)).toBe(expected);
  });

  it('rejects invalid Date instances and loose non-ISO strings', () => {
    expect(() => deadlineStatus(new Date('invalid'), now)).toThrow(RangeError);
    expect(() => deadlineStatus('2026-12-20', new Date('invalid'))).toThrow(RangeError);
    expect(() => deadlineStatus('1', now)).toThrow(RangeError);
    expect(() => deadlineStatus('not-a-date', now)).toThrow(RangeError);
  });
});
