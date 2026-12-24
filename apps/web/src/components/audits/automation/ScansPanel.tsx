'use client';

import Link from 'next/link';
import { useCallback, useEffect, useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditScansResponse,
  type ScanRunResponse,
} from '@auditdeck/api-client';
import {
  isScanRunActive,
  NOTABLE_PORTS,
  portLabel,
  SCAN_KIND_META,
  SCAN_KIND_RESULT_NOTES,
  type ScanBlockerCode,
} from '@auditdeck/core';

import { AutomationCard } from './automation-ui';
import {
  describeRun,
  durationLabel,
  Elapsed,
  Fact,
  LocalTime,
  Notice,
  RunBadge,
  scanTitle,
} from './scan-ui';
import { ScanStartForm } from './ScanStartForm';

const REFRESH_MS = 5000;

const linkClass =
  'rounded-sm text-sm font-semibold text-brand underline underline-offset-2 hover:text-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60';

/** Where a person fixes what stands in the way. */
const FIX: Partial<Readonly<Record<ScanBlockerCode, { label: string; query: string }>>> = {
  terms_not_signed: { label: 'Open the rules of engagement', query: '?view=rules' },
  kind_not_permitted: { label: 'Open the rules of engagement', query: '?view=rules' },
  source_address_not_signed: { label: 'Open the rules of engagement', query: '?view=rules' },
  outside_hours: { label: 'See the agreed hours', query: '?view=rules' },
  window_missing: { label: 'Edit scope and dates', query: '?view=scope' },
  window_not_started: { label: 'Edit scope and dates', query: '?view=scope' },
  window_ended: { label: 'Edit scope and dates', query: '?view=scope' },
  target_not_in_scope: { label: 'Edit scope and dates', query: '?view=scope' },
  audit_not_in_progress: { label: 'Open the audit', query: '' },
};

function announcement(run: ScanRunResponse): string {
  const name = `${scanTitle(run.kind)} of ${run.target.name}`;
  return isScanRunActive(run.status)
    ? `${name}: ${describeRun(run).label.toLowerCase()}.`
    : [`${name}:`, run.endMessage, run.countsMessage].filter(Boolean).join(' ');
}

export interface ScansPanelProps {
  readonly initialScans: AuditScansResponse;
}

/** Built-in scans of one audit (SCANNING-SPEC 11.4): start, watch, stop and look back. */
export function ScansPanel({ initialScans }: ScansPanelProps) {
  const [scans, setScans] = useState(initialScans);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [spoken, setSpoken] = useState('');
  const lastSpoken = useRef(new Map(initialScans.runs.map((run) => [run.id, announcement(run)])));

  const auditHref = `/audits/${encodeURIComponent(scans.auditId)}`;
  const active = scans.runs.filter((run) => isScanRunActive(run.status));
  const ended = scans.runs.filter((run) => !isScanRunActive(run.status));
  const hasActive = active.length > 0;

  const refresh = useCallback(async () => {
    try {
      setScans(await apiClient.scans.list(initialScans.auditId));
      setRefreshFailed(false);
    } catch {
      setRefreshFailed(true);
    }
  }, [initialScans.auditId]);

  useEffect(() => {
    if (!hasActive) {
      return;
    }
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const next = () => {
      timer = setTimeout(() => {
        void refresh().finally(() => {
          if (!cancelled) {
            next();
          }
        });
      }, REFRESH_MS);
    };
    next();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [hasActive, refresh]);

  // Say only what changed: the clock and the request count would never stop talking.
  useEffect(() => {
    const news = scans.runs.map((run) => [run.id, announcement(run)] as const);
    const changed = news.filter(([id, text]) => lastSpoken.current.get(id) !== text);
    lastSpoken.current = new Map(news);
    if (changed.length > 0) {
      setSpoken(changed.map(([, text]) => text).join(' '));
    }
  }, [scans.runs]);

  function replaceRun(run: ScanRunResponse) {
    setScans((current) => ({
      ...current,
      runs: [run, ...current.runs.filter((other) => other.id !== run.id)].sort((a, b) =>
        b.queuedAt.localeCompare(a.queuedAt),
      ),
    }));
  }

  async function openEvidence(evidenceId: string) {
    setError(null);
    try {
      const { downloadUrl, fileName } = await apiClient.evidence.getDownloadUrl(evidenceId);
      const anchor = document.createElement('a');
      anchor.href = downloadUrl;
      anchor.download = fileName;
      anchor.rel = 'noopener noreferrer';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'The file could not be downloaded.');
    }
  }

  const latest = hasActive ? undefined : ended[0];
  const fix = scans.blocker ? FIX[scans.blocker.code] : undefined;

  return (
    <AutomationCard
      title="Built-in scans"
      description="Scan the sites your client signed for. New issues become internal draft findings that you check before anyone else sees them."
      testId="scans-panel"
    >
      <p role="status" aria-live="polite" className="sr-only" data-testid="scan-announcement">
        {spoken}
      </p>

      {active.map((run) => (
        <ActiveRun key={run.id} run={run} canStop={scans.canStop} onChanged={replaceRun} />
      ))}
      {refreshFailed && hasActive ? (
        <Notice tone="warning">
          This page cannot reach AuditDeck right now and keeps trying. The scan stops by itself if
          the scan server loses contact too.
        </Notice>
      ) : null}

      {latest ? (
        <EndedRun
          run={latest}
          auditHref={auditHref}
          onDownload={(evidenceId) => openEvidence(evidenceId)}
        />
      ) : null}
      {error ? (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      ) : null}

      {scans.blocker ? (
        <Notice tone="warning">
          <div
            data-testid="scan-blocker"
            className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5"
          >
            <p>{scans.blocker.message}</p>
            {fix ? (
              <Link
                href={`${auditHref}${fix.query}`}
                className="rounded-sm font-semibold underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {fix.label}
              </Link>
            ) : null}
          </div>
        </Notice>
      ) : scans.canStart ? (
        <ScanStartForm
          scans={scans}
          onOpenEvidence={openEvidence}
          onStarted={(run) => {
            setError(null);
            replaceRun(run);
          }}
        />
      ) : (
        <p className="text-sm text-slate-700">
          Only an owner or a lead auditor can start a scan. Auditors on this audit can follow it and
          stop it.
        </p>
      )}

      {ended.length > 0 ? (
        <History
          runs={ended}
          auditHref={auditHref}
          onDownload={(evidenceId) => openEvidence(evidenceId)}
        />
      ) : null}
    </AutomationCard>
  );
}

function requestsLabel(run: ScanRunResponse): string {
  if (run.requestCount !== null) {
    return `About ${run.requestCount.toLocaleString('en-US')}`;
  }
  if (!run.startedAt) {
    return 'None yet';
  }
  // Only nuclei says how far it is.
  return run.kind === 'KNOWN_VULNERABILITIES' ? 'Counting' : 'Not counted';
}

function ActiveRun({
  run,
  canStop,
  onChanged,
}: {
  readonly run: ScanRunResponse;
  readonly canStop: boolean;
  readonly onChanged: (run: ScanRunResponse) => void;
}) {
  const [stopping, setStopping] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const stopRequested = run.stopRequestedBy !== null;

  async function onStop() {
    setStopping(true);
    setError(null);
    try {
      onChanged((await apiClient.scans.stop(run.id)).scan);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : 'The scan could not be stopped. Try again, or ask the operator to switch off the scan server.',
      );
    } finally {
      setStopping(false);
    }
  }

  return (
    <section
      aria-label={`Scan of ${run.target.name}`}
      data-testid="active-scan"
      className="space-y-4 rounded-lg border border-brand-soft bg-highlight-soft p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-base font-semibold text-slate-900">
              {SCAN_KIND_META[run.kind].label}
            </h3>
            <RunBadge run={run} />
          </div>
          <p className="text-sm text-slate-700">
            {run.target.name} ({run.target.environment}), started by{' '}
            {run.startedBy?.name ?? 'a former member'}
          </p>
        </div>
        {canStop ? (
          <button
            type="button"
            disabled={stopping || stopRequested}
            onClick={() => void onStop()}
            className="inline-flex min-h-11 w-full items-center justify-center rounded-lg bg-rose-700 px-5 py-2 text-sm font-semibold text-white hover:bg-rose-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:cursor-not-allowed disabled:opacity-60 sm:w-auto"
          >
            {stopping || stopRequested ? 'Stopping' : 'Stop scan'}
          </button>
        ) : null}
      </div>

      <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
        <Fact label={run.startedAt ? 'Running for' : 'Waiting for'}>
          <Elapsed since={run.startedAt ?? run.queuedAt} />
        </Fact>
        <Fact label="Ends at the latest">
          <LocalTime iso={run.deadline} />
        </Fact>
        <Fact label="Requests sent">{requestsLabel(run)}</Fact>
        <Fact label="Speed limit">{run.requestsPerSecond} per second</Fact>
      </dl>

      {stopRequested ? (
        <p className="text-sm text-slate-800">
          The last request goes out within 15 seconds. The results are discarded.
        </p>
      ) : null}
      {error ? (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      ) : null}
    </section>
  );
}

interface EndedRunProps {
  readonly run: ScanRunResponse;
  readonly auditHref: string;
  readonly onDownload: (evidenceId: string) => Promise<void>;
}

function EndedRun({ run, auditHref, onDownload }: EndedRunProps) {
  return (
    <section
      aria-label="Latest scan"
      data-testid="latest-scan"
      className="space-y-3 rounded-lg border border-slate-300 bg-slate-50 p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-base font-semibold text-slate-900">
          {scanTitle(run.kind)} of {run.target.name}
        </h3>
        <RunBadge run={run} />
      </div>
      <p className="text-sm text-slate-800">{run.endMessage}</p>
      {run.counts ? (
        <>
          <p className="text-sm font-semibold text-slate-900">{run.countsMessage}</p>
          <OpenPorts run={run} />
          {SCAN_KIND_RESULT_NOTES[run.kind] ? (
            <p className="text-sm text-slate-700">{SCAN_KIND_RESULT_NOTES[run.kind]}</p>
          ) : null}
        </>
      ) : null}
      <RunLinks run={run} auditHref={auditHref} onDownload={onDownload} />
    </section>
  );
}

const PORTS_SHOWN = 60;

/** Every open port of a port scan, also the ones that are no finding. */
function OpenPorts({ run }: { readonly run: ScanRunResponse }) {
  const servers = run.counts?.openPorts ?? [];
  if (servers.length === 0) {
    return null;
  }
  return (
    <dl className="space-y-2" data-testid="open-ports">
      {servers.map((server) => (
        <div key={server.hosts.join(' ')} className="space-y-1.5">
          <dt className="break-words text-sm text-slate-700">
            Open on <span className="font-medium text-slate-900">{server.hosts.join(', ')}</span>
          </dt>
          <dd>
            <ul className="flex flex-wrap gap-1.5">
              {server.ports.slice(0, PORTS_SHOWN).map((port) => (
                <li
                  key={port}
                  className={`rounded-md border px-2 py-0.5 text-xs font-medium tabular-nums ${
                    NOTABLE_PORTS.has(port)
                      ? 'border-amber-300 bg-amber-50 text-amber-950'
                      : 'border-slate-300 bg-white text-slate-800'
                  }`}
                >
                  {portLabel(port)}
                </li>
              ))}
              {server.ports.length > PORTS_SHOWN ? (
                <li className="px-1 py-0.5 text-xs text-slate-700">
                  and {server.ports.length - PORTS_SHOWN} more in the raw file
                </li>
              ) : null}
            </ul>
          </dd>
        </div>
      ))}
    </dl>
  );
}

function RunLinks({ run, auditHref, onDownload }: EndedRunProps) {
  const { evidenceId } = run;
  if (!evidenceId) {
    return null;
  }
  const hasFindings = (run.counts?.created ?? 0) > 0;
  return (
    <div className="flex flex-wrap gap-x-5 gap-y-1.5">
      {hasFindings ? (
        <Link href={`${auditHref}?view=findings&scanner=${run.scanner}`} className={linkClass}>
          Check the findings
        </Link>
      ) : null}
      <button type="button" className={linkClass} onClick={() => void onDownload(evidenceId)}>
        Download the raw file
      </button>
    </div>
  );
}

function History({
  runs,
  auditHref,
  onDownload,
}: Omit<EndedRunProps, 'run'> & { readonly runs: readonly ScanRunResponse[] }) {
  return (
    <section aria-label="Earlier scans" data-testid="scan-history" className="space-y-2">
      <h3 className="text-sm font-semibold text-slate-900">History</h3>
      <ul className="divide-y divide-slate-200 overflow-hidden rounded-lg border border-slate-200">
        {runs.map((run) => {
          const duration = durationLabel(run);
          return (
            <li key={run.id} className="grid gap-1.5 px-4 py-3 sm:grid-cols-[13rem_1fr] sm:gap-6">
              <div className="space-y-0.5 text-sm text-slate-700">
                <p className="font-medium text-slate-900">
                  <LocalTime iso={run.startedAt ?? run.queuedAt} />
                </p>
                <p>
                  {run.startedBy?.name ?? 'A former member'}
                  {duration ? `, ${duration}` : ''}
                </p>
              </div>
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="text-sm font-medium text-slate-900">
                    {SCAN_KIND_META[run.kind].label}, {run.target.name}
                  </p>
                  <RunBadge run={run} />
                </div>
                <p className="text-sm text-slate-700">
                  {[run.endMessage, run.countsMessage].filter(Boolean).join(' ')}
                </p>
                <RunLinks run={run} auditHref={auditHref} onDownload={onDownload} />
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
