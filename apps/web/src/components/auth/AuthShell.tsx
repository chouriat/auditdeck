import Link from 'next/link';

import type { ReactNode } from 'react';

export interface AuthShellProps {
  readonly appName: string;
  readonly title: string;
  readonly description: string;
  readonly children: ReactNode;
  readonly headerAction?: ReactNode;
  readonly footer?: ReactNode;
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
    <main className="mx-auto flex min-h-screen w-full max-w-lg flex-col justify-center px-4 py-12 sm:px-6">
      <div className="mb-6 flex items-center justify-between">
        <Link
          href="/"
          className="inline-flex items-center gap-2 rounded text-sm font-semibold tracking-tight text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          <span
            aria-hidden="true"
            className="inline-flex h-7 w-7 items-center justify-center rounded-md bg-slate-900 text-xs font-bold text-white"
          >
            AD
          </span>
          <span>{appName}</span>
        </Link>
        {headerAction}
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{title}</h1>
        <p className="mt-1.5 text-sm text-slate-600">{description}</p>
        <div className="mt-6">{children}</div>
      </section>

      {footer ? <div className="mt-6 text-center text-sm text-slate-600">{footer}</div> : null}
    </main>
  );
}
