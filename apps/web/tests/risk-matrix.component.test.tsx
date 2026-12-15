import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { FindingStatus } from '@auditdeck/core';

import {
  RiskMatrixWorkspacePanel,
  type RiskMatrixFindingItem,
} from '../src/components/audits/workspace/RiskMatrixWorkspacePanel';

function extractTestIdInnerText(html: string, testId: string): string {
  const escaped = testId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const regex = new RegExp(
    `<([a-z0-9]+)\\b[^>]*\\bdata-testid="${escaped}"[^>]*>([\\s\\S]*?)<\\/\\1>`,
    'i',
  );
  const match = regex.exec(html);
  if (!match?.[2]) {
    throw new Error(`Could not find element with data-testid="${testId}"`);
  }
  return match[2].replace(/<[^>]+>/g, '').trim();
}

describe('Task 5.3: RiskMatrixWorkspacePanel component test (FR-42 / PLAN 5.3 Verify)', () => {
  const KNOWN_FINDINGS_FIXTURE: readonly RiskMatrixFindingItem[] = [
    // Open Critical findings (scores 25 & 20)
    { id: 'f1', code: 'F-001', likelihood: 5, impact: 5, status: FindingStatus.OPEN },
    { id: 'f2', code: 'F-002', likelihood: 5, impact: 5, status: FindingStatus.IN_REMEDIATION },
    { id: 'f3', code: 'F-003', likelihood: 4, impact: 5, status: FindingStatus.OPEN },
    // Open High findings (scores 16 & 15)
    { id: 'f4', code: 'F-004', likelihood: 4, impact: 4, status: FindingStatus.OPEN },
    { id: 'f5', code: 'F-005', likelihood: 5, impact: 3, status: FindingStatus.IN_REMEDIATION },
    // Open Medium findings (scores 9 & 5)
    { id: 'f6', code: 'F-006', likelihood: 3, impact: 3, status: FindingStatus.OPEN },
    { id: 'f7', code: 'F-007', likelihood: 3, impact: 3, status: FindingStatus.OPEN },
    { id: 'f8', code: 'F-008', likelihood: 1, impact: 5, status: FindingStatus.IN_REMEDIATION },
    // Open Low findings (score 4)
    { id: 'f9', code: 'F-009', likelihood: 2, impact: 2, status: FindingStatus.OPEN },
    // Non-open findings (must NOT be counted in open cell counts per FR-42)
    { id: 'f10', code: 'F-010', likelihood: 5, impact: 5, status: FindingStatus.FIXED },
    { id: 'f11', code: 'F-011', likelihood: 4, impact: 4, status: FindingStatus.VERIFIED },
    { id: 'f12', code: 'F-012', likelihood: 3, impact: 3, status: FindingStatus.ACCEPTED_RISK },
    { id: 'f13', code: 'F-013', likelihood: 5, impact: 5, status: FindingStatus.FALSE_POSITIVE },
  ];

  const EXPECTED_OPEN_CELL_COUNTS: Readonly<Record<string, number>> = {
    '5-5': 2,
    '4-5': 1,
    '4-4': 1,
    '5-3': 1,
    '3-3': 2,
    '1-5': 1,
    '2-2': 1,
  };

  it('renders exact cell counts across all 25 5×5 grid cells, legend bands, and the accessible table fallback', () => {
    const html = renderToStaticMarkup(
      <RiskMatrixWorkspacePanel
        findings={KNOWN_FINDINGS_FIXTURE}
        onSelectCell={() => undefined}
        onOpenAllFindings={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );

    // 1. Verify all 25 cells (Likelihood 1..5 × Impact 1..5) in the visual 5×5 grid
    for (let likelihood = 1; likelihood <= 5; likelihood += 1) {
      for (let impact = 1; impact <= 5; impact += 1) {
        const expected = EXPECTED_OPEN_CELL_COUNTS[`${likelihood}-${impact}`] ?? 0;
        expect(extractTestIdInnerText(html, `risk-matrix-count-${likelihood}-${impact}`)).toBe(
          String(expected),
        );
      }
    }

    // 2. Verify Y-axis rows are rendered in descending order (Likelihood 5 at top down to 1 at bottom)
    const row5Pos = html.indexOf('data-testid="risk-matrix-row-5"');
    const row4Pos = html.indexOf('data-testid="risk-matrix-row-4"');
    const row3Pos = html.indexOf('data-testid="risk-matrix-row-3"');
    const row2Pos = html.indexOf('data-testid="risk-matrix-row-2"');
    const row1Pos = html.indexOf('data-testid="risk-matrix-row-1"');
    expect(row5Pos).toBeGreaterThan(0);
    expect(row5Pos).toBeLessThan(row4Pos);
    expect(row4Pos).toBeLessThan(row3Pos);
    expect(row3Pos).toBeLessThan(row2Pos);
    expect(row2Pos).toBeLessThan(row1Pos);

    // 3. Verify legend counts per risk level and overall totals
    expect(html).toContain('Critical (20–25) · 3 open');
    expect(html).toContain('High (10–16) · 2 open');
    expect(html).toContain('Medium (5–9) · 3 open');
    expect(html).toContain('Low (1–4) · 1 open');
    expect(extractTestIdInnerText(html, 'risk-matrix-totals-summary')).toBe(
      '9 open of 13 total recorded findings',
    );

    // 4. Verify accessible table fallback cells, row totals (Likelihood 5..1), column totals (Impact 1..5), and grand total
    expect(html).toContain('data-testid="risk-matrix-table-fallback"');
    for (let likelihood = 1; likelihood <= 5; likelihood += 1) {
      for (let impact = 1; impact <= 5; impact += 1) {
        const expected = EXPECTED_OPEN_CELL_COUNTS[`${likelihood}-${impact}`] ?? 0;
        expect(html).toMatch(
          new RegExp(
            `data-testid="risk-matrix-table-btn-${likelihood}-${impact}"[^>]*>[\\s\\S]*?${expected} open`,
          ),
        );
      }
    }

    expect(extractTestIdInnerText(html, 'risk-matrix-row-total-5')).toBe('3');
    expect(extractTestIdInnerText(html, 'risk-matrix-row-total-4')).toBe('2');
    expect(extractTestIdInnerText(html, 'risk-matrix-row-total-3')).toBe('2');
    expect(extractTestIdInnerText(html, 'risk-matrix-row-total-2')).toBe('1');
    expect(extractTestIdInnerText(html, 'risk-matrix-row-total-1')).toBe('1');

    expect(extractTestIdInnerText(html, 'risk-matrix-col-total-1')).toBe('0');
    expect(extractTestIdInnerText(html, 'risk-matrix-col-total-2')).toBe('1');
    expect(extractTestIdInnerText(html, 'risk-matrix-col-total-3')).toBe('3');
    expect(extractTestIdInnerText(html, 'risk-matrix-col-total-4')).toBe('1');
    expect(extractTestIdInnerText(html, 'risk-matrix-col-total-5')).toBe('4');
    expect(extractTestIdInnerText(html, 'risk-matrix-grand-total')).toBe('9');
  });
});
