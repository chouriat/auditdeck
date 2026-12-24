'use client';

import { useEffect, useState, useSyncExternalStore } from 'react';

import { SCAN_KIND_META, type ScanRunKind } from '@auditdeck/core';

import type { ScanRunResponse } from '@auditdeck/api-client';
import type { ReactNode } from 'react';

/** The kind of a run, and whether it was signed in. */
export function runKindLabel(run: Pick<ScanRunResponse, 'kind' | 'signedIn'>): string {
  const { label } = SCAN_KIND_META[run.kind];
  return run.signedIn ? `${label}, signed in` : label;
}

/** "Known vulnerabilities scan", and no second "scan" when the label already ends with it. */
export function scanTitle(kind: ScanRunKind): string {
  const { label } = SCAN_KIND_META[kind];
  return label.endsWith('scan') ? label : `${label} scan`;
}

const noSubscription = () => () => undefined;

/** The server does not know the reader's time zone, so it renders UTC and the browser replaces it. */
export function LocalTime({ iso }: { readonly iso: string }) {
  const inBrowser = useSyncExternalStore(
    noSubscription,
    () => true,
    () => false,
  );
  const text = new Date(iso).toLocaleString(inBrowser ? undefined : 'en-GB', {
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    ...(inBrowser ? {} : { timeZone: 'UTC', timeZoneName: 'short' }),
  });
  return <time dateTime={iso}>{text}</time>;
}

function elapsedLabel(milliseconds: number): string {
  const seconds = Math.max(0, Math.floor(milliseconds / 1000));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (hours > 0) {
    return `${hours} h ${minutes} min`;
  }
  return minutes > 0 ? `${minutes} min ${seconds % 60} s` : `${seconds} s`;
}

export function Elapsed({ since }: { readonly since: string }) {
  const [now, setNow] = useState<number | null>(null);
  useEffect(() => {
    const update = () => setNow(Date.now());
    update();
    const timer = setInterval(update, 1000);
    return () => clearInterval(timer);
  }, []);
  return <>{now === null ? '…' : elapsedLabel(now - Date.parse(since))}</>;
}

export function durationLabel(run: ScanRunResponse): string | null {
  return run.startedAt && run.endedAt
    ? elapsedLabel(Date.parse(run.endedAt) - Date.parse(run.startedAt))
    : null;
}

type RunTone = 'waiting' | 'running' | 'good' | 'partial' | 'stopped' | 'failed';

const TONE_CLASS: Readonly<Record<RunTone, string>> = {
  waiting: 'border-slate-300 bg-slate-50 text-slate-900',
  running: 'border-brand-soft bg-highlight-soft text-brand-hover',
  good: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  partial: 'border-amber-300 bg-amber-50 text-amber-950',
  stopped: 'border-slate-300 bg-slate-100 text-slate-900',
  failed: 'border-rose-300 bg-rose-50 text-rose-950',
};

export function describeRun(run: ScanRunResponse): {
  readonly label: string;
  readonly tone: RunTone;
} {
  switch (run.status) {
    case 'QUEUED':
      return { label: 'Waiting to start', tone: 'waiting' };
    case 'RUNNING':
      return run.stopRequestedBy
        ? { label: 'Stopping', tone: 'waiting' }
        : { label: 'Running', tone: 'running' };
    case 'COMPLETED':
      return run.endReason === 'finished'
        ? { label: 'Finished', tone: 'good' }
        : { label: 'Ended early', tone: 'partial' };
    case 'STOPPED':
      return { label: 'Stopped', tone: run.partial ? 'partial' : 'stopped' };
    case 'FAILED':
      return { label: 'Failed', tone: 'failed' };
  }
}

export function RunBadge({ run }: { readonly run: ScanRunResponse }) {
  const { label, tone } = describeRun(run);
  return (
    <span
      className={`inline-flex shrink-0 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${TONE_CLASS[tone]}`}
    >
      {label}
    </span>
  );
}

export function Fact({
  label,
  children,
}: {
  readonly label: string;
  readonly children: ReactNode;
}) {
  return (
    <div className="min-w-0 space-y-0.5">
      <dt className="text-xs font-medium text-slate-700">{label}</dt>
      <dd className="break-words text-sm font-semibold text-slate-900 tabular-nums">{children}</dd>
    </div>
  );
}

export function Notice({
  tone,
  role,
  children,
}: {
  readonly tone: 'info' | 'warning' | 'error';
  readonly role?: 'alert' | 'status';
  readonly children: ReactNode;
}) {
  const className = {
    info: 'border-slate-300 bg-slate-50 text-slate-800',
    warning: 'border-amber-300 bg-amber-50 text-amber-950',
    error: 'border-rose-300 bg-rose-50 text-rose-950',
  }[tone];
  return (
    <div role={role} className={`rounded-lg border px-3.5 py-2.5 text-sm ${className}`}>
      {children}
    </div>
  );
}

/** "app.example.com, ports 80 and 443" */
export function hostLabel(host: {
  readonly host: string;
  readonly ports: readonly number[];
}): string {
  const ports = host.ports.map(String);
  const list =
    ports.length > 1 ? `ports ${ports.slice(0, -1).join(', ')} and ${ports.at(-1)}` : ports[0];
  return `${host.host}, ${ports.length > 1 ? list : `port ${list}`}`;
}
