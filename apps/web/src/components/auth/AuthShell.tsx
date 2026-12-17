import Link from 'next/link';

import { BrandMark } from '../brand/BrandMark';

import type { ReactNode } from 'react';

export interface AuthShellProps {
  readonly appName: string;
  readonly title: string;
  readonly description: string;
  readonly children: ReactNode;
  readonly headerAction?: ReactNode;
  readonly footer?: ReactNode;
}

type SpecimenResult = 'pass' | 'fail' | 'partial' | 'open';

const SPECIMEN_ITEMS: readonly {
  readonly id: string;
  readonly title: string;
  readonly result: SpecimenResult;
}[] = [
  { id: 'SC-01', title: 'TLS 1.2+ enforced on every endpoint', result: 'pass' },
  { id: 'SM-03', title: 'Session cookie set with Secure & HttpOnly', result: 'fail' },
  { id: 'AC-04', title: 'MFA required for administrator accounts', result: 'pass' },
  { id: 'IV-02', title: 'Server-side validation on all form input', result: 'partial' },
  { id: 'TP-01', title: 'Third-party libraries inventoried', result: 'open' },
];

const RESULT_STYLES: Record<SpecimenResult, { label: string; className: string }> = {
  pass: { label: 'Pass', className: 'bg-emerald-400/15 text-emerald-200' },
  fail: { label: 'Fail', className: 'bg-rose-400/20 text-rose-200' },
  partial: { label: 'Partial', className: 'bg-amber-300/15 text-amber-200' },
  open: { label: 'Open', className: 'bg-white/10 text-slate-300' },
};

function ChecklistSpecimen() {
  return (
    <div
      aria-hidden="true"
      className="relative w-full max-w-md rounded-2xl border border-white/10 bg-white/[0.04] p-5 shadow-md backdrop-blur-sm"
    >
      <div className="flex items-baseline justify-between">
        <p className="font-display text-lg font-semibold text-white">Customer portal</p>
        <p className="font-mono text-xs text-slate-400">38 / 53 checked</p>
      </div>
      <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-white/10">
        <div className="h-full w-[72%] rounded-full bg-highlight" />
      </div>
      <ul className="mt-5 space-y-2">
        {SPECIMEN_ITEMS.map((item) => {
          const style = RESULT_STYLES[item.result];
          return (
            <li
              key={item.id}
              className={`flex items-center gap-3 rounded-lg px-3 py-2.5 ${
                item.result === 'fail'
                  ? 'bg-highlight/10 ring-1 ring-highlight/40'
                  : 'bg-white/[0.03]'
              }`}
            >
              <span className="font-mono text-[11px] text-slate-400">{item.id}</span>
              <span className="min-w-0 flex-1 truncate text-sm text-slate-100">{item.title}</span>
              <span
                className={`shrink-0 rounded-full px-2 py-0.5 text-[11px] font-semibold ${style.className}`}
              >
                {style.label}
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function AuthShell({
  appName,
  title,
  description,
  children,
  headerAction,
  footer,
}: AuthShellProps) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)]">
      <aside className="relative hidden overflow-hidden bg-ink px-12 py-12 text-white lg:flex lg:flex-col xl:px-16">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-[linear-gradient(to_right,rgb(255_255_255/0.04)_1px,transparent_1px),linear-gradient(to_bottom,rgb(255_255_255/0.04)_1px,transparent_1px)] bg-[size:48px_48px] [mask-image:radial-gradient(ellipse_at_30%_40%,black,transparent_75%)]"
        />
        <Link
          href="/"
          className="relative inline-flex w-fit items-center gap-2.5 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-highlight"
        >
          <BrandMark className="h-9 w-9" />
          <span className="font-display text-xl font-bold">{appName}</span>
        </Link>

        <div className="relative my-auto py-12">
          <p className="font-display max-w-md text-4xl leading-[1.05] font-bold text-white xl:text-5xl">
            Every control checked. Every finding on the record.
          </p>
          <p className="mt-5 max-w-sm text-base leading-relaxed text-slate-300">
            Run checklist-based audits of websites, APIs and mobile apps, then hand clients a report
            they can trust.
          </p>
          <div className="mt-10">
            <ChecklistSpecimen />
          </div>
        </div>

        <p className="relative text-xs text-slate-400">
          Evidence stays in your organization’s workspace. MFA required for owners.
        </p>
      </aside>

      <main className="flex min-h-screen flex-col px-5 py-8 sm:px-10 lg:px-14 xl:px-20">
        <div className="flex items-center justify-between">
          <Link
            href="/"
            className="inline-flex items-center gap-2 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-signal lg:invisible"
          >
            <BrandMark className="h-8 w-8" />
            <span className="font-display text-lg font-bold text-slate-900">{appName}</span>
          </Link>
          {headerAction}
        </div>

        <div className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center py-10">
          <section>
            <h1 className="text-3xl font-bold text-slate-900 sm:text-4xl">{title}</h1>
            <p className="mt-2 text-[15px] leading-relaxed text-slate-600">{description}</p>
            <div className="mt-8">{children}</div>
          </section>

          {footer ? <div className="mt-8 text-sm text-slate-600">{footer}</div> : null}
        </div>
      </main>
    </div>
  );
}
