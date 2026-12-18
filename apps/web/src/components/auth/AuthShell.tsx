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

const METHOD_STEPS: readonly { readonly name: string; readonly detail: string }[] = [
  { name: 'Scope', detail: 'Auditee, targets and checklist template' },
  { name: 'Assess', detail: 'Test each control and attach evidence' },
  { name: 'Report', detail: 'Findings rated by risk, ready for the client' },
  { name: 'Follow up', detail: 'Corrective actions tracked to closure' },
];

const FRAMEWORKS: readonly string[] = [
  'OWASP ASVS',
  'OWASP Top 10',
  'NIST CSF',
  'ISO/IEC 27001',
  'PCI DSS',
];

export function AuthShell({
  appName,
  title,
  description,
  children,
  headerAction,
  footer,
}: AuthShellProps) {
  return (
    <div className="flex min-h-screen flex-col bg-white">
      <div className="flex flex-1 flex-col bg-ink text-white">
        <div className="border-b border-ink-line">
          <div className="mx-auto flex max-w-6xl items-center justify-between gap-6 px-5 py-5 sm:px-10">
            <Link
              href="/"
              className="inline-flex items-center gap-2.5 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-brand-soft"
            >
              <BrandMark tone="onDark" className="h-9 w-9" />
              <span className="font-display text-[22px] font-bold tracking-tight">{appName}</span>
            </Link>
            {headerAction}
          </div>
        </div>

        <div className="mx-auto my-auto grid w-full max-w-6xl items-center gap-12 px-5 py-12 sm:px-10 lg:grid-cols-[minmax(0,1fr)_420px] lg:gap-16 lg:py-16">
          <div className="order-last lg:order-none">
            <p className="font-display max-w-xl text-4xl leading-[1.08] font-bold tracking-tight text-white sm:text-5xl">
              Plan, run and report website security audits.
            </p>
            <p className="mt-5 max-w-lg text-lg leading-relaxed text-slate-300">
              Checklist-based audits of websites, APIs and mobile apps. Evidence, findings and
              corrective actions stay in your organization’s workspace until the client report is
              signed off.
            </p>
            <ol className="mt-10 grid gap-x-6 gap-y-6 border-t border-ink-line pt-7 sm:grid-cols-2 xl:grid-cols-4">
              {METHOD_STEPS.map((step, index) => (
                <li key={step.name}>
                  <p className="text-sm font-semibold text-brand-sky">Step {index + 1}</p>
                  <p className="mt-1 text-[17px] font-semibold text-white">{step.name}</p>
                  <p className="mt-1 text-sm leading-snug text-slate-300">{step.detail}</p>
                </li>
              ))}
            </ol>
          </div>

          <main className="w-full rounded-xl bg-white p-7 text-slate-800 shadow-md sm:p-9">
            <h1 className="text-[28px] leading-tight font-bold text-slate-900">{title}</h1>
            <p className="mt-2 text-[15px] leading-relaxed text-slate-600">{description}</p>
            <div className="mt-7">{children}</div>
            {footer ? (
              <div className="mt-7 border-t border-slate-200 pt-5 text-sm text-slate-600">
                {footer}
              </div>
            ) : null}
          </main>
        </div>
      </div>

      <div className="mx-auto flex w-full max-w-6xl flex-wrap items-center gap-x-10 gap-y-3 px-5 py-6 text-[15px] text-slate-600 sm:px-10">
        <span className="font-semibold text-slate-900">Checklists mapped to</span>
        {FRAMEWORKS.map((framework) => (
          <span key={framework}>{framework}</span>
        ))}
      </div>
    </div>
  );
}
