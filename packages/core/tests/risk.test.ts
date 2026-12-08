import { describe, expect, it } from 'vitest';

import {
  buildRiskMatrix,
  dueDateFor,
  isOpenFindingStatus,
  OrgSettings,
  RiskLevel,
  riskLevel,
  riskScore,
  severityToLikelihoodImpact,
  type RiskLevel as RiskLevelType,
} from '../src/index.js';

describe('Task 1.2: riskScore and riskLevel (FR-41)', () => {
  const all25Cells: ReadonlyArray<readonly [number, number, number, RiskLevelType]> = [
    // Likelihood 1
    [1, 1, 1, 'LOW'],
    [1, 2, 2, 'LOW'],
    [1, 3, 3, 'LOW'],
    [1, 4, 4, 'LOW'],
    [1, 5, 5, 'MEDIUM'],
    // Likelihood 2
    [2, 1, 2, 'LOW'],
    [2, 2, 4, 'LOW'],
    [2, 3, 6, 'MEDIUM'],
    [2, 4, 8, 'MEDIUM'],
    [2, 5, 10, 'HIGH'],
    // Likelihood 3
    [3, 1, 3, 'LOW'],
    [3, 2, 6, 'MEDIUM'],
    [3, 3, 9, 'MEDIUM'],
    [3, 4, 12, 'HIGH'],
    [3, 5, 15, 'HIGH'],
    // Likelihood 4
    [4, 1, 4, 'LOW'],
    [4, 2, 8, 'MEDIUM'],
    [4, 3, 12, 'HIGH'],
    [4, 4, 16, 'HIGH'],
    [4, 5, 20, 'CRITICAL'],
    // Likelihood 5
    [5, 1, 5, 'MEDIUM'],
    [5, 2, 10, 'HIGH'],
    [5, 3, 15, 'HIGH'],
    [5, 4, 20, 'CRITICAL'],
    [5, 5, 25, 'CRITICAL'],
  ];

  it('has exactly 25 unique (likelihood, impact) cells in the table', () => {
    expect(all25Cells).toHaveLength(25);
    const uniqueCoords = new Set(all25Cells.map(([l, i]) => `${l}x${i}`));
    expect(uniqueCoords.size).toBe(25);
  });

  it.each(all25Cells)(
    'computes cell (%i, %i) -> score %i -> %s',
    (likelihood, impact, expectedScore, expectedLevel) => {
      const score = riskScore(likelihood, impact);
      expect(score).toBe(expectedScore);
      expect(riskLevel(score)).toBe(expectedLevel);
    },
  );

  it('enforces exact riskLevel boundaries (4->LOW, 5->MEDIUM, 9->MEDIUM, 10->HIGH, 16->HIGH, 20->CRITICAL)', () => {
    expect(riskLevel(1)).toBe(RiskLevel.LOW);
    expect(riskLevel(4)).toBe(RiskLevel.LOW);
    expect(riskLevel(5)).toBe(RiskLevel.MEDIUM);
    expect(riskLevel(9)).toBe(RiskLevel.MEDIUM);
    expect(riskLevel(10)).toBe(RiskLevel.HIGH);
    expect(riskLevel(15)).toBe(RiskLevel.HIGH);
    expect(riskLevel(16)).toBe(RiskLevel.HIGH);
    expect(riskLevel(19)).toBe(RiskLevel.HIGH);
    expect(riskLevel(20)).toBe(RiskLevel.CRITICAL);
    expect(riskLevel(25)).toBe(RiskLevel.CRITICAL);
  });

  it.each([
    0,
    -1,
    6,
    100,
    1.5,
    4.99,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
  ])('throws RangeError when likelihood or impact is outside integer 1..5 (%s)', (invalid) => {
    expect(() => riskScore(invalid, 3)).toThrowError(RangeError);
    expect(() => riskScore(3, invalid)).toThrowError(RangeError);
  });

  it.each([0, -5, 26, 3.5, Number.NaN, Number.POSITIVE_INFINITY])(
    'throws RangeError when score passed to riskLevel is outside integer 1..25 (%s)',
    (invalidScore) => {
      expect(() => riskLevel(invalidScore)).toThrowError(RangeError);
    },
  );
});

describe('Task 1.2: severityToLikelihoodImpact', () => {
  it('maps severities to suggested 5x5 / 4x4 / 3x3 / 2x2 coordinates and round-trips to the same level', () => {
    expect(severityToLikelihoodImpact('CRITICAL')).toEqual({ likelihood: 5, impact: 5 });
    expect(severityToLikelihoodImpact('HIGH')).toEqual({ likelihood: 4, impact: 4 });
    expect(severityToLikelihoodImpact('MEDIUM')).toEqual({ likelihood: 3, impact: 3 });
    expect(severityToLikelihoodImpact('LOW')).toEqual({ likelihood: 2, impact: 2 });

    for (const severity of ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const) {
      const { likelihood, impact } = severityToLikelihoodImpact(severity);
      expect(riskLevel(riskScore(likelihood, impact))).toBe(severity);
    }
  });

  it('throws RangeError for unknown runtime severity values', () => {
    expect(() => severityToLikelihoodImpact('EXTREME' as RiskLevelType)).toThrowError(RangeError);
  });
});

describe('Task 1.2: buildRiskMatrix (FR-42)', () => {
  it('returns an immutable 5x5 zero matrix for empty findings', () => {
    const matrix = buildRiskMatrix([]);
    expect(matrix).toHaveLength(5);
    for (const row of matrix) {
      expect(row).toEqual([0, 0, 0, 0, 0]);
      expect(Object.isFrozen(row)).toBe(true);
    }
    expect(Object.isFrozen(matrix)).toBe(true);
  });

  it('counts open findings (OPEN, IN_REMEDIATION, or omitted status) at [likelihood - 1][impact - 1] and excludes closed findings', () => {
    expect(isOpenFindingStatus('OPEN')).toBe(true);
    expect(isOpenFindingStatus('IN_REMEDIATION')).toBe(true);
    expect(isOpenFindingStatus('FIXED')).toBe(false);
    expect(isOpenFindingStatus('VERIFIED')).toBe(false);
    expect(isOpenFindingStatus('ACCEPTED_RISK')).toBe(false);
    expect(isOpenFindingStatus('FALSE_POSITIVE')).toBe(false);

    const matrix = buildRiskMatrix([
      { likelihood: 4, impact: 4, status: 'OPEN' },
      { likelihood: 4, impact: 4, status: 'IN_REMEDIATION' },
      { likelihood: 5, impact: 5 }, // omitted status counted (e.g. risk register / raw pairs)
      { likelihood: 1, impact: 3, status: 'OPEN' },
      { likelihood: 4, impact: 4, status: 'FIXED' },
      { likelihood: 4, impact: 4, status: 'VERIFIED' },
      { likelihood: 5, impact: 5, status: 'ACCEPTED_RISK' },
      { likelihood: 2, impact: 2, status: 'FALSE_POSITIVE' },
    ]);

    expect(matrix[3][3]).toBe(2); // cell (4, 4)
    expect(matrix[4][4]).toBe(1); // cell (5, 5)
    expect(matrix[0][2]).toBe(1); // cell (1, 3)
    expect(matrix[1][1]).toBe(0); // FALSE_POSITIVE excluded

    const totalCount = matrix.reduce(
      (sum, row) => sum + row.reduce((rowSum, count) => rowSum + count, 0),
      0,
    );
    expect(totalCount).toBe(4);
  });

  it('validates coordinates even on closed findings and throws RangeError outside 1..5', () => {
    expect(() => buildRiskMatrix([{ likelihood: 0, impact: 3, status: 'FIXED' }])).toThrowError(
      RangeError,
    );
    expect(() => buildRiskMatrix([{ likelihood: 3, impact: 6, status: 'OPEN' }])).toThrowError(
      RangeError,
    );
  });
});

describe('Task 1.2: dueDateFor (FR-44)', () => {
  it('adds default SLA days (7 / 30 / 90 / 180) in UTC without mutating the source Date', () => {
    const baseIso = '2026-03-28T10:30:00.000Z'; // crosses March DST transition in Europe/US
    const from = new Date(baseIso);
    const defaultSettings = OrgSettings.parse({});

    expect(dueDateFor('CRITICAL', from, defaultSettings).toISOString()).toBe(
      '2026-04-04T10:30:00.000Z',
    );
    expect(dueDateFor('HIGH', from, defaultSettings).toISOString()).toBe(
      '2026-04-27T10:30:00.000Z',
    );
    expect(dueDateFor('MEDIUM', from, defaultSettings).toISOString()).toBe(
      '2026-06-26T10:30:00.000Z',
    );
    expect(dueDateFor('LOW', from, defaultSettings).toISOString()).toBe('2026-09-24T10:30:00.000Z');

    // Also works when settings argument uses default parameter
    expect(dueDateFor('CRITICAL', from).toISOString()).toBe('2026-04-04T10:30:00.000Z');
    // Original Date must remain untouched
    expect(from.toISOString()).toBe(baseIso);
  });

  it('respects custom org SLA overrides and rejects invalid dates or non-positive SLA values', () => {
    const from = new Date('2026-12-08T00:00:00.000Z');
    const customSettings = OrgSettings.parse({
      slaDays: { CRITICAL: 2, HIGH: 14, MEDIUM: 45, LOW: 90 },
    });

    expect(dueDateFor('CRITICAL', from, customSettings).toISOString()).toBe(
      '2026-12-10T00:00:00.000Z',
    );
    expect(dueDateFor('HIGH', from, customSettings).toISOString()).toBe('2026-12-22T00:00:00.000Z');

    expect(() => dueDateFor('CRITICAL', new Date('invalid-date'), customSettings)).toThrowError(
      RangeError,
    );
    expect(() =>
      dueDateFor('CRITICAL', from, {
        slaDays: { CRITICAL: 0, HIGH: 30, MEDIUM: 90, LOW: 180 },
      }),
    ).toThrowError(RangeError);
  });
});
