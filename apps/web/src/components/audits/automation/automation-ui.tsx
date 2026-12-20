import type { PassiveCheckOutcome } from '@auditdeck/core';
import type { ReactNode } from 'react';

export const buttonPrimary =
  'inline-flex items-center justify-center rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:cursor-not-allowed disabled:opacity-60';

export const buttonSecondary =
  'inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:cursor-not-allowed disabled:opacity-60';

export function AutomationCard({
  title,
  description,
  action,
  testId,
  children,
}: {
  readonly title: string;
  readonly description: string;
  readonly action?: ReactNode;
  readonly testId: string;
  readonly children: ReactNode;
}) {
  return (
    <section
      aria-label={title}
      data-testid={testId}
      className="space-y-5 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div className="max-w-2xl space-y-1">
          <h2 className="text-lg font-semibold text-slate-900">{title}</h2>
          <p className="text-sm text-slate-700">{description}</p>
        </div>
        {action ? <div className="shrink-0">{action}</div> : null}
      </div>
      {children}
    </section>
  );
}

const OUTCOME_META: Readonly<Record<PassiveCheckOutcome, { label: string; className: string }>> = {
  issue: { label: 'To look at', className: 'border-amber-300 bg-amber-50 text-amber-950' },
  ok: { label: 'Looks fine', className: 'border-emerald-300 bg-emerald-50 text-emerald-950' },
  error: { label: 'Not checked', className: 'border-slate-300 bg-slate-50 text-slate-900' },
};

export function OutcomeBadge({ outcome }: { readonly outcome: PassiveCheckOutcome }) {
  const meta = OUTCOME_META[outcome];
  return (
    <span
      className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-semibold ${meta.className}`}
    >
      {meta.label}
    </span>
  );
}
