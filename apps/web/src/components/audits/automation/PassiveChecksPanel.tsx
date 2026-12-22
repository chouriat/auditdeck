'use client';

import { useMemo, useState } from 'react';

import { ApiClientError, apiClient, type PassiveCheckRunResponse } from '@auditdeck/api-client';

import { AutomationCard, OutcomeBadge, buttonPrimary } from './automation-ui';

import type { PassiveCheckOutcome, PassiveCheckResult, PassiveHostRefusal } from '@auditdeck/core';

export interface PassiveChecksPanelProps {
  readonly auditId: string;
  readonly readiness: {
    readonly canRun: boolean;
    readonly ready: boolean;
    readonly message: string | null;
    readonly hosts: readonly string[];
    readonly refusedHosts: readonly PassiveHostRefusal[];
  };
  /** Checklist item titles by item key, for grouping results. */
  readonly itemTitles: Readonly<Record<string, string>>;
  readonly initialRun?: PassiveCheckRunResponse | null;
}

const CHECKS_SENT = [
  'Certificate trust and expiry',
  'TLS version',
  'HTTP to HTTPS redirect',
  'Security headers',
  'Cookie flags',
  'security.txt',
  '/.git/HEAD and /.env',
];

function countLabel(counts: Readonly<Record<PassiveCheckOutcome, number>>): string {
  const parts: string[] = [];
  if (counts.issue > 0) {
    parts.push(`${counts.issue} to look at`);
  }
  if (counts.ok > 0) {
    parts.push(`${counts.ok} fine`);
  }
  if (counts.error > 0) {
    parts.push(`${counts.error} not checked`);
  }
  return parts.join(', ');
}

export function PassiveChecksPanel({
  auditId,
  readiness,
  itemTitles,
  initialRun = null,
}: PassiveChecksPanelProps) {
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [run, setRun] = useState<PassiveCheckRunResponse | null>(initialRun);

  const grouped = useMemo(() => {
    if (!run) {
      return [];
    }
    const byItem = new Map<string, PassiveCheckResult[]>();
    for (const r of run.results) {
      byItem.set(r.itemKey, [...(byItem.get(r.itemKey) ?? []), r]);
    }
    return [...byItem.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [run]);

  const disabled = running || !readiness.ready || !readiness.canRun;

  async function onRun() {
    setRunning(true);
    setError(null);
    try {
      const response = await apiClient.automation.runPassiveChecks(auditId);
      setRun(response.run);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'Passive checks could not run.');
    } finally {
      setRunning(false);
    }
  }

  const refused = run?.refusedHosts ?? readiness.refusedHosts;
  const hosts = run?.hosts ?? readiness.hosts;

  return (
    <AutomationCard
      testId="passive-checks-panel"
      title="Passive checks"
      description="One request per check to each in-scope host, with a 10 second limit and private addresses refused. Matching checks move to Needs review with a JSON evidence file. Nothing is marked as passed."
      action={
        <button type="button" className={buttonPrimary} disabled={disabled} onClick={onRun}>
          {running ? 'Running checks…' : run ? 'Run again' : 'Run passive checks'}
        </button>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-slate-900">Hosts</h3>
          {hosts.length === 0 && refused.length === 0 ? (
            <p className="text-sm text-slate-700">
              {readiness.ready
                ? 'No website or web API host on this audit.'
                : 'In-scope hosts appear here once the step below is done.'}
            </p>
          ) : (
            <ul className="space-y-1.5 text-sm" data-testid="passive-check-hosts">
              {hosts.map((host) => (
                <li key={host} className="flex items-center gap-2 text-slate-900">
                  <span aria-hidden="true" className="h-2 w-2 rounded-full bg-emerald-600" />
                  <span className="font-mono text-[13px]">{host}</span>
                  <span className="text-slate-700">in scope</span>
                </li>
              ))}
              {refused.map((entry) => (
                <li key={entry.host} className="flex items-center gap-2 text-slate-700">
                  <span aria-hidden="true" className="h-2 w-2 rounded-full bg-slate-400" />
                  <span className="font-mono text-[13px]">{entry.host}</span>
                  <span>skipped: {entry.reason}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-slate-900">What is checked</h3>
          <ul className="flex flex-wrap gap-1.5">
            {CHECKS_SENT.map((label) => (
              <li
                key={label}
                className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs text-slate-800"
              >
                {label}
              </li>
            ))}
          </ul>
        </div>
      </div>

      {!readiness.ready && readiness.message ? (
        <p
          role="status"
          className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-950"
        >
          {readiness.message}
        </p>
      ) : null}
      {readiness.ready && !readiness.canRun ? (
        <p className="rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-800">
          Only the lead or an auditor assigned to this audit can run passive checks.
        </p>
      ) : null}
      {error ? (
        <p
          role="alert"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-950"
        >
          {error}
        </p>
      ) : null}

      {run ? (
        <div className="space-y-4" data-testid="passive-check-results">
          <p role="status" className="text-sm text-slate-800">
            {run.items.length === 0
              ? 'Checks ran, and no checklist items were pre-filled because none of their matching items is in this audit.'
              : `${run.items.length} checklist ${run.items.length === 1 ? 'item' : 'items'} updated with evidence. Items an auditor had already marked kept their result.`}
          </p>
          {grouped.map(([itemKey, results]) => {
            const update = run.items.find((u) => u.itemKey === itemKey);
            return (
              <section
                key={itemKey}
                aria-label={`${itemKey} results`}
                className="overflow-hidden rounded-lg border border-slate-200"
              >
                <header className="flex flex-wrap items-baseline justify-between gap-2 bg-slate-50 px-4 py-2.5">
                  <h3 className="text-sm font-semibold text-slate-900">
                    <span className="font-mono text-[13px] text-slate-700">{itemKey}</span>{' '}
                    {itemTitles[itemKey] ?? 'Not in this checklist'}
                  </h3>
                  {update ? (
                    <p className="text-xs text-slate-700">{countLabel(update.counts)}</p>
                  ) : null}
                </header>
                <ul className="divide-y divide-slate-200">
                  {results.map((r) => (
                    <li
                      key={`${r.host}-${r.checkId}`}
                      className="grid gap-1 px-4 py-3 sm:grid-cols-[7.5rem_1fr] sm:gap-4"
                    >
                      <div>
                        <OutcomeBadge outcome={r.outcome} />
                      </div>
                      <div className="min-w-0 space-y-0.5">
                        <p className="text-sm font-medium text-slate-900">{r.title}</p>
                        <p className="text-sm text-slate-700">{r.summary}</p>
                        {hosts.length > 1 ? (
                          <p className="font-mono text-xs text-slate-700">{r.host}</p>
                        ) : null}
                      </div>
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}
        </div>
      ) : null}
    </AutomationCard>
  );
}
