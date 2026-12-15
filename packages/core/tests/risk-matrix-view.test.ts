import { describe, expect, it } from 'vitest';

import {
  AuditFindingListQuerySchema,
  filterFindingsByMatrixCell,
  FindingStatus,
  RiskLevel,
  summarizeFindingsRiskMatrix,
} from '../src/index.js';

describe('Task 5.3: Risk matrix summary, cell drill-down filter & list query schema (FR-42)', () => {
  const fixture = [
    { id: 'f1', likelihood: 5, impact: 5, status: FindingStatus.OPEN }, // CRITICAL (25)
    { id: 'f2', likelihood: 5, impact: 5, status: FindingStatus.IN_REMEDIATION }, // CRITICAL (25)
    { id: 'f3', likelihood: 4, impact: 5, status: FindingStatus.OPEN }, // CRITICAL (20)
    { id: 'f4', likelihood: 4, impact: 4, status: FindingStatus.OPEN }, // HIGH (16)
    { id: 'f5', likelihood: 5, impact: 3, status: FindingStatus.IN_REMEDIATION }, // HIGH (15)
    { id: 'f6', likelihood: 3, impact: 3, status: FindingStatus.OPEN }, // MEDIUM (9)
    { id: 'f7', likelihood: 2, impact: 2, status: FindingStatus.OPEN }, // LOW (4)
    // Closed / non-open findings excluded from open matrix cell counts
    { id: 'f8', likelihood: 5, impact: 5, status: FindingStatus.FIXED },
    { id: 'f9', likelihood: 4, impact: 4, status: FindingStatus.VERIFIED },
    { id: 'f10', likelihood: 3, impact: 3, status: FindingStatus.ACCEPTED_RISK },
    { id: 'f11', likelihood: 2, impact: 2, status: FindingStatus.FALSE_POSITIVE },
  ] as const;

  it('summarizes 5×5 rows top-to-bottom (likelihood 5..1), column totals, and open counts by risk level', () => {
    const summary = summarizeFindingsRiskMatrix(fixture);

    expect(summary.totalOpenFindings).toBe(7);
    expect(summary.totalAllFindings).toBe(11);
    expect(summary.openByLevel).toEqual({
      CRITICAL: 3,
      HIGH: 2,
      MEDIUM: 1,
      LOW: 1,
    });

    // Top row is likelihood = 5, bottom row is likelihood = 1
    expect(summary.rowsDescending.map((r) => r.likelihood)).toEqual([5, 4, 3, 2, 1]);
    expect(summary.rowsDescending[0]!.rowTotal).toBe(3); // (5,3)=1 + (5,5)=2
    expect(summary.rowsDescending[1]!.rowTotal).toBe(2); // (4,4)=1 + (4,5)=1
    expect(summary.rowsDescending[2]!.rowTotal).toBe(1); // (3,3)=1
    expect(summary.rowsDescending[3]!.rowTotal).toBe(1); // (2,2)=1
    expect(summary.rowsDescending[4]!.rowTotal).toBe(0);

    // Column totals for impact 1..5
    expect(summary.columnTotals).toEqual([0, 1, 2, 1, 3]);

    // Check specific boundary cells (15 -> HIGH, 16 -> HIGH, 20 -> CRITICAL, 25 -> CRITICAL)
    const cell53 = summary.rowsDescending[0]!.cells[2]!;
    expect(cell53).toEqual({
      likelihood: 5,
      impact: 3,
      score: 15,
      level: RiskLevel.HIGH,
      count: 1,
    });

    const cell55 = summary.rowsDescending[0]!.cells[4]!;
    expect(cell55).toEqual({
      likelihood: 5,
      impact: 5,
      score: 25,
      level: RiskLevel.CRITICAL,
      count: 2,
    });
  });

  it('filters findings to the selected (likelihood, impact) cell (openOnly by default)', () => {
    const openIn55 = filterFindingsByMatrixCell(fixture, { likelihood: 5, impact: 5 });
    expect(openIn55.map((f) => f.id)).toEqual(['f1', 'f2']);

    const allIn55 = filterFindingsByMatrixCell(
      fixture,
      { likelihood: 5, impact: 5 },
      { openOnly: false },
    );
    expect(allIn55.map((f) => f.id)).toEqual(['f1', 'f2', 'f8']);
  });

  it('parses likelihood, impact, and openOnly in AuditFindingListQuerySchema', () => {
    expect(
      AuditFindingListQuerySchema.parse({
        likelihood: '4',
        impact: '4',
        openOnly: 'true',
      }),
    ).toEqual({
      likelihood: 4,
      impact: 4,
      openOnly: true,
    });

    expect(AuditFindingListQuerySchema.safeParse({ likelihood: '6' }).success).toBe(false);
    expect(AuditFindingListQuerySchema.safeParse({ impact: '0' }).success).toBe(false);
  });
});
