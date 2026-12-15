'use client';

import { useMemo } from 'react';

import {
  RiskLevelValues,
  summarizeFindingsRiskMatrix,
  type FindingStatus,
  type RiskLevel,
  type RiskMatrixCellSelection,
} from '@auditdeck/core';

import { SEVERITY_BADGE_META } from '../../templates/template-labels';
import { IMPACT_SCALE_OPTIONS, LIKELIHOOD_SCALE_OPTIONS } from './workspace-labels';

export interface RiskMatrixFindingItem {
  readonly id?: string;
  readonly code?: string;
  readonly title?: string;
  readonly likelihood: number;
  readonly impact: number;
  readonly status: FindingStatus;
}

export interface RiskMatrixWorkspacePanelProps {
  readonly findings: readonly RiskMatrixFindingItem[];
  readonly onSelectCell: (cell: RiskMatrixCellSelection) => void;
  readonly onOpenAllFindings?: () => void;
  readonly onReturnToChecklist: () => void;
}

const RISK_LEVEL_SCORE_RANGES: Readonly<Record<RiskLevel, string>> = Object.freeze({
  CRITICAL: '20–25',
  HIGH: '10–16',
  MEDIUM: '5–9',
  LOW: '1–4',
});

const CELL_SURFACE_CLASSES: Readonly<
  Record<
    RiskLevel,
    {
      readonly populated: string;
      readonly empty: string;
    }
  >
> = Object.freeze({
  CRITICAL: {
    populated:
      'border-rose-500 bg-rose-100 text-rose-950 ring-1 ring-rose-500 hover:bg-rose-200/80',
    empty: 'border-rose-300 bg-rose-50 text-rose-950 hover:bg-rose-100/70',
  },
  HIGH: {
    populated:
      'border-amber-500 bg-amber-100 text-amber-950 ring-1 ring-amber-500 hover:bg-amber-200/80',
    empty: 'border-amber-300 bg-amber-50 text-amber-950 hover:bg-amber-100/70',
  },
  MEDIUM: {
    populated:
      'border-indigo-500 bg-indigo-100 text-indigo-950 ring-1 ring-indigo-500 hover:bg-indigo-200/80',
    empty: 'border-indigo-300 bg-indigo-50 text-indigo-950 hover:bg-indigo-100/70',
  },
  LOW: {
    populated:
      'border-slate-500 bg-slate-200 text-slate-950 ring-1 ring-slate-500 hover:bg-slate-300/70',
    empty: 'border-slate-300 bg-slate-100 text-slate-900 hover:bg-slate-200/70',
  },
});

function getLikelihoodLabel(value: number): string {
  return LIKELIHOOD_SCALE_OPTIONS.find((opt) => opt.value === value)?.label ?? String(value);
}

function getImpactLabel(value: number): string {
  return IMPACT_SCALE_OPTIONS.find((opt) => opt.value === value)?.label ?? String(value);
}

export function RiskMatrixWorkspacePanel({
  findings,
  onSelectCell,
  onOpenAllFindings,
  onReturnToChecklist,
}: RiskMatrixWorkspacePanelProps) {
  const summary = useMemo(() => summarizeFindingsRiskMatrix(findings), [findings]);

  return (
    <section
      aria-label="5 by 5 risk assessment matrix"
      data-testid="workspace-top-view-risk-matrix"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">5×5 Risk assessment matrix</h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Likelihood (1–5) on the Y-axis by Impact (1–5) on the X-axis. Each cell shows the count
            of open findings (<code>OPEN</code> and <code>IN_REMEDIATION</code>); activate any cell
            to filter the findings list (FR-41, FR-42).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onOpenAllFindings ? (
            <button
              type="button"
              data-testid="risk-matrix-open-findings-btn"
              onClick={onOpenAllFindings}
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              View findings list ({findings.length})
            </button>
          ) : null}

          <button
            type="button"
            data-testid="risk-matrix-return-checklist-btn"
            onClick={onReturnToChecklist}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            ← Return to checklist
          </button>
        </div>
      </div>

      {/* Legend (PLAN 5.3 & NFR-4: icon + text + score band + open count) */}
      <div
        data-testid="risk-matrix-legend"
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3"
      >
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold tracking-wide text-slate-800 uppercase">
            Legend:
          </span>
          {RiskLevelValues.map((lvl) => {
            const meta = SEVERITY_BADGE_META[lvl];
            const openCount = summary.openByLevel[lvl];
            return (
              <span
                key={lvl}
                data-testid={`risk-matrix-legend-${lvl}`}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${meta.className}`}
              >
                <span aria-hidden="true">{meta.icon}</span>
                <span>
                  {meta.label} ({RISK_LEVEL_SCORE_RANGES[lvl]}) · {openCount} open
                </span>
              </span>
            );
          })}
        </div>

        <p data-testid="risk-matrix-totals-summary" className="text-xs font-medium text-slate-800">
          <strong>{summary.totalOpenFindings}</strong> open of{' '}
          <strong>{summary.totalAllFindings}</strong> total recorded findings
        </p>
      </div>

      {/* Interactive 5×5 Grid (Likelihood 5..1 on Y, Impact 1..5 on X) */}
      <div className="overflow-x-auto">
        <div data-testid="risk-matrix-grid" className="min-w-[44rem] space-y-2">
          <div className="grid grid-cols-[11rem_repeat(5,minmax(0,1fr))] items-end gap-2">
            <div className="px-2 py-1 text-xs font-semibold tracking-wide text-slate-700 uppercase">
              Likelihood (Y) ↑
            </div>
            {IMPACT_SCALE_OPTIONS.map((impactOpt) => (
              <div
                key={impactOpt.value}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-center text-xs font-semibold text-slate-900"
              >
                {impactOpt.label}
              </div>
            ))}
          </div>

          {summary.rowsDescending.map((row) => {
            const likelihoodLabel = getLikelihoodLabel(row.likelihood);
            return (
              <div
                key={row.likelihood}
                data-testid={`risk-matrix-row-${row.likelihood}`}
                className="grid grid-cols-[11rem_repeat(5,minmax(0,1fr))] items-stretch gap-2"
              >
                <div className="flex items-center rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-semibold text-slate-900">
                  {likelihoodLabel}
                </div>

                {row.cells.map((cell) => {
                  const meta = SEVERITY_BADGE_META[cell.level];
                  const surface =
                    cell.count > 0
                      ? CELL_SURFACE_CLASSES[cell.level].populated
                      : CELL_SURFACE_CLASSES[cell.level].empty;
                  const impactLabel = getImpactLabel(cell.impact);

                  return (
                    <button
                      key={`${cell.likelihood}-${cell.impact}`}
                      type="button"
                      data-testid={`risk-matrix-cell-${cell.likelihood}-${cell.impact}`}
                      onClick={() =>
                        onSelectCell({
                          likelihood: cell.likelihood,
                          impact: cell.impact,
                        })
                      }
                      className={`flex min-h-24 flex-col justify-between rounded-xl border p-3 text-left transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${surface}`}
                    >
                      <span className="sr-only">
                        Likelihood {likelihoodLabel}, Impact {impactLabel}:{' '}
                      </span>
                      <div className="flex items-center justify-between gap-1 text-xs font-semibold">
                        <span className="inline-flex items-center gap-1">
                          <span aria-hidden="true">{meta.icon}</span>
                          <span>{meta.label}</span>
                        </span>
                        <span className="font-mono">Score {cell.score}</span>
                      </div>

                      <div className="my-1 flex items-baseline justify-between gap-2">
                        <span
                          data-testid={`risk-matrix-count-${cell.likelihood}-${cell.impact}`}
                          className="text-2xl font-bold tracking-tight"
                        >
                          {cell.count}
                        </span>
                        <span className="font-mono text-xs font-medium">
                          ({cell.likelihood},{cell.impact})
                        </span>
                      </div>

                      <span className="text-xs font-medium">
                        {cell.count === 1 ? '1 open finding' : `${cell.count} open`}
                      </span>
                      <span className="sr-only"> — filter findings to this cell</span>
                    </button>
                  );
                })}
              </div>
            );
          })}

          <div className="grid grid-cols-[11rem_repeat(5,minmax(0,1fr))] gap-2 pt-1">
            <div />
            <div className="col-span-5 text-center text-xs font-semibold tracking-wide text-slate-700 uppercase">
              Impact (X) →
            </div>
          </div>
        </div>
      </div>

      {/* Accessible Table Fallback (PLAN 5.3 & NFR-4 WCAG 2.2 AA) */}
      <div className="space-y-2 border-t border-slate-200 pt-5">
        <h3 className="text-sm font-semibold text-slate-900">
          Accessible risk matrix table breakdown
        </h3>
        <div className="overflow-x-auto rounded-xl border border-slate-200">
          <table
            data-testid="risk-matrix-table-fallback"
            className="min-w-full divide-y divide-slate-200 text-left text-xs text-slate-900"
          >
            <caption className="sr-only">
              5 by 5 open findings risk matrix with Likelihood rows (5 down to 1), Impact columns (1
              to 5), and row and column totals
            </caption>
            <thead className="bg-slate-100">
              <tr>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Likelihood (Y) / Impact (X)
                </th>
                {IMPACT_SCALE_OPTIONS.map((impactOpt) => (
                  <th
                    key={impactOpt.value}
                    scope="col"
                    className="px-3 py-2.5 font-semibold text-slate-900"
                  >
                    {impactOpt.label}
                  </th>
                ))}
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Row total
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white">
              {summary.rowsDescending.map((row) => {
                const likelihoodLabel = getLikelihoodLabel(row.likelihood);
                return (
                  <tr key={row.likelihood}>
                    <th
                      scope="row"
                      className="bg-slate-50 px-3 py-2.5 font-semibold text-slate-900"
                    >
                      {likelihoodLabel}
                    </th>
                    {row.cells.map((cell) => {
                      const meta = SEVERITY_BADGE_META[cell.level];
                      return (
                        <td
                          key={`${cell.likelihood}-${cell.impact}`}
                          data-testid={`risk-matrix-table-cell-${cell.likelihood}-${cell.impact}`}
                          className="px-3 py-2"
                        >
                          <button
                            type="button"
                            data-testid={`risk-matrix-table-btn-${cell.likelihood}-${cell.impact}`}
                            onClick={() =>
                              onSelectCell({
                                likelihood: cell.likelihood,
                                impact: cell.impact,
                              })
                            }
                            className="inline-flex w-full flex-col items-start gap-0.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-left hover:border-slate-400 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            <span className="font-semibold text-slate-950">{cell.count} open</span>
                            <span className="text-slate-700">
                              <span aria-hidden="true">{meta.icon} </span>
                              {meta.label} · Score {cell.score}
                            </span>
                          </button>
                        </td>
                      );
                    })}
                    <td
                      data-testid={`risk-matrix-row-total-${row.likelihood}`}
                      className="bg-slate-50 px-3 py-2.5 font-semibold text-slate-900"
                    >
                      {row.rowTotal}
                    </td>
                  </tr>
                );
              })}
            </tbody>
            <tfoot className="border-t border-slate-300 bg-slate-100 font-semibold">
              <tr>
                <th scope="row" className="px-3 py-2.5 text-slate-900">
                  Column total
                </th>
                {summary.columnTotals.map((colTotal, idx) => (
                  <td
                    key={idx + 1}
                    data-testid={`risk-matrix-col-total-${idx + 1}`}
                    className="px-3 py-2.5 text-slate-900"
                  >
                    {colTotal}
                  </td>
                ))}
                <td data-testid="risk-matrix-grand-total" className="px-3 py-2.5 text-slate-950">
                  {summary.totalOpenFindings}
                </td>
              </tr>
            </tfoot>
          </table>
        </div>
      </div>
    </section>
  );
}
