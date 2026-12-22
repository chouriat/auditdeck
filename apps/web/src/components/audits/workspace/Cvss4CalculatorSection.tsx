'use client';

import { useEffect, useMemo, useState } from 'react';

import {
  buildCvss4Vector,
  CVSS4_BASE_METRIC_DEFS,
  CVSS4_BASE_METRIC_KEYS,
  cvss4Severity,
  parseCvss4Vector,
  scoreCvss4,
  type Cvss4BaseMetricKey,
  type Cvss4BaseMetrics,
  type Cvss4Metrics,
  type Cvss4Severity,
  type RiskLevel,
} from '@auditdeck/core';

import { SEVERITY_BADGE_META } from '../../templates/template-labels';

export const CVSS4_SEVERITY_META: Readonly<
  Record<
    Cvss4Severity,
    {
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  CRITICAL: {
    label: 'Critical',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  HIGH: {
    label: 'High',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  MEDIUM: {
    label: 'Medium',
    className: 'border-yellow-300 bg-yellow-50 text-yellow-950',
  },
  LOW: {
    label: 'Low',
    className: 'border-slate-300 bg-slate-100 text-slate-800',
  },
  NONE: {
    label: 'None',
    className: 'border-slate-300 bg-white text-slate-700',
  },
});

const CVSS4_GROUP_HEADINGS: ReadonlyArray<{
  readonly group: 'exploitability' | 'vulnerable_impact' | 'subsequent_impact';
  readonly title: string;
}> = Object.freeze([
  { group: 'exploitability', title: 'Exploitability metrics' },
  { group: 'vulnerable_impact', title: 'Vulnerable system impact' },
  { group: 'subsequent_impact', title: 'Subsequent system impact' },
]);

export interface Cvss4CalculatorSectionProps {
  readonly resetKey: string;
  readonly cvssVector: string;
  readonly onCvssVectorChange: (nextVector: string) => void;
  readonly onPartialSelectionCountChange?: (selectedCount: number) => void;
  readonly liveRiskLevel: RiskLevel;
  readonly requiredForProfile: boolean;
  readonly disabled: boolean;
}

export function Cvss4CalculatorSection({
  resetKey,
  cvssVector,
  onCvssVectorChange,
  onPartialSelectionCountChange,
  liveRiskLevel,
  requiredForProfile,
  disabled,
}: Cvss4CalculatorSectionProps) {
  const [partialBase, setPartialBase] = useState<Partial<Cvss4BaseMetrics>>({});

  useEffect(() => {
    setPartialBase({});
  }, [resetKey]);

  const cleanVector = cvssVector.trim();

  const parsedResult = useMemo(
    () => (cleanVector.length > 0 ? parseCvss4Vector(cleanVector) : null),
    [cleanVector],
  );

  const computedCvss = useMemo(() => {
    if (!parsedResult || !parsedResult.ok) {
      return null;
    }
    const score = scoreCvss4(cleanVector);
    const severity = cvss4Severity(score);
    return {
      score,
      severity,
      metrics: parsedResult.metrics,
    };
  }, [cleanVector, parsedResult]);

  const partialCount = useMemo(() => {
    if (computedCvss !== null) {
      return 0;
    }
    return Object.keys(partialBase).length;
  }, [computedCvss, partialBase]);

  useEffect(() => {
    onPartialSelectionCountChange?.(partialCount);
  }, [onPartialSelectionCountChange, partialCount]);

  function handleSelectMetricOption(metricKey: Cvss4BaseMetricKey, optionValue: string) {
    if (disabled) {
      return;
    }

    if (computedCvss !== null) {
      const merged = {
        ...computedCvss.metrics,
        [metricKey]: optionValue,
      } as Cvss4Metrics;
      setPartialBase({});
      onCvssVectorChange(buildCvss4Vector(merged));
      return;
    }

    const nextPartial = {
      ...partialBase,
      [metricKey]: optionValue,
    } as Partial<Cvss4BaseMetrics>;

    const hasAllBaseMetrics = CVSS4_BASE_METRIC_KEYS.every(
      (key) => typeof nextPartial[key] === 'string',
    );
    if (hasAllBaseMetrics) {
      setPartialBase({});
      onCvssVectorChange(buildCvss4Vector(nextPartial as Cvss4BaseMetrics));
    } else {
      setPartialBase(nextPartial);
    }
  }

  function handleVectorInputChange(raw: string) {
    if (raw.trim().length === 0) {
      setPartialBase({});
    }
    onCvssVectorChange(raw);
  }

  function handleClearCvss() {
    if (disabled) {
      return;
    }
    setPartialBase({});
    onCvssVectorChange('');
  }

  const cvssBandDiffersFromRisk = computedCvss !== null && computedCvss.severity !== liveRiskLevel;
  const cvssMeta = computedCvss ? CVSS4_SEVERITY_META[computedCvss.severity] : null;
  const liveRiskMeta = SEVERITY_BADGE_META[liveRiskLevel];

  return (
    <section
      aria-label="CVSS 4.0 technical severity calculator"
      data-testid="finding-cvss-calculator"
      className="space-y-4 rounded-xl border border-slate-200 bg-slate-50/70 p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-0.5">
          <h4 className="text-xs font-semibold text-slate-900">
            {requiredForProfile ? (
              <>
                CVSS 4.0 technical severity (required for High and Critical findings){' '}
                <span className="text-rose-700">*</span>
              </>
            ) : (
              'CVSS 4.0 technical severity (optional)'
            )}
          </h4>
          <p className="text-xs text-slate-700">
            Select all 11 base metrics below or paste a vector string. The server computes the score
            automatically from the vector.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {computedCvss && cvssMeta ? (
            <span
              data-testid="finding-cvss-live-score"
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${cvssMeta.className}`}
            >
              <span>
                CVSS {computedCvss.score.toFixed(1)} · {cvssMeta.label}
              </span>
            </span>
          ) : (
            <span
              data-testid="finding-cvss-live-score"
              className="inline-flex items-center rounded-full border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700"
            >
              {partialCount > 0
                ? `${partialCount} of 11 base metrics selected`
                : 'No CVSS vector set'}
            </span>
          )}

          {cleanVector.length > 0 || partialCount > 0 ? (
            <button
              type="button"
              disabled={disabled}
              data-testid="finding-cvss-clear-btn"
              onClick={handleClearCvss}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Clear vector
            </button>
          ) : null}
        </div>
      </div>

      <div className="space-y-3">
        {CVSS4_GROUP_HEADINGS.map(({ group, title }) => {
          const defs = CVSS4_BASE_METRIC_DEFS.filter((def) => def.group === group);
          return (
            <div key={group} className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
              <p className="text-xs font-semibold text-slate-800">{title}</p>
              <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {defs.map((def) => {
                  const selectedValue =
                    computedCvss !== null ? computedCvss.metrics[def.key] : partialBase[def.key];

                  return (
                    <fieldset
                      key={def.key}
                      data-testid={`cvss-group-${def.key}`}
                      className="space-y-1.5"
                    >
                      <legend className="text-xs font-medium text-slate-800">{def.label}</legend>
                      <div className="flex flex-wrap gap-1">
                        {def.options.map((opt) => {
                          const isSelected = selectedValue === opt.value;
                          return (
                            <button
                              key={opt.value}
                              type="button"
                              disabled={disabled}
                              aria-pressed={isSelected}
                              data-testid={`cvss-metric-${def.key}-${opt.value}`}
                              onClick={() => handleSelectMetricOption(def.key, opt.value)}
                              className={`rounded-md border px-2.5 py-1 text-xs font-semibold disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                                isSelected
                                  ? 'border-brand bg-brand text-white'
                                  : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-100'
                              }`}
                            >
                              {opt.label}
                            </button>
                          );
                        })}
                      </div>
                    </fieldset>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      <div>
        <label
          htmlFor="finding-cvss-vector-input"
          className="block text-xs font-semibold text-slate-800"
        >
          {requiredForProfile
            ? 'CVSS 4.0 vector (required for High/Critical findings)'
            : 'CVSS 4.0 vector (optional)'}
        </label>
        <input
          id="finding-cvss-vector-input"
          type="text"
          disabled={disabled}
          value={cvssVector}
          data-testid="finding-cvss-vector-input"
          onChange={(event) => handleVectorInputChange(event.target.value)}
          placeholder="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        />
        {parsedResult && !parsedResult.ok ? (
          <p
            data-testid="finding-cvss-vector-hint"
            className="mt-1 text-xs font-medium text-amber-950"
          >
            {parsedResult.message}
          </p>
        ) : null}
      </div>

      {cvssBandDiffersFromRisk && computedCvss && cvssMeta ? (
        <div
          role="note"
          data-testid="finding-cvss-risk-mismatch-note"
          className="rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-xs text-slate-800"
        >
          Technical severity from CVSS 4.0 (
          <strong className="font-semibold text-slate-950">
            {cvssMeta.label}, {computedCvss.score.toFixed(1)}
          </strong>
          ) differs from the 5×5 audit risk rating (
          <strong className="font-semibold text-slate-950">{liveRiskMeta.label}</strong>). Both
          values remain as entered; the 5×5 rating determines audit risk level, remediation SLA
          dates, and the risk matrix.
        </div>
      ) : null}
    </section>
  );
}
