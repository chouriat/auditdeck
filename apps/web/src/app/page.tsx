import Link from 'next/link';
import { redirect } from 'next/navigation';

import { can } from '@auditdeck/core';

import { WorkspaceHeader } from '../components/workspace/WorkspaceHeader';
import { env } from '../env';
import { listVisibleDashboardAudits } from '../server/services/org';
import { getPageSession, isMfaSetupRequired } from '../server/session';

export default async function HomePage() {
  const actor = await getPageSession();
  if (actor && isMfaSetupRequired(actor)) {
    redirect('/mfa/setup');
  }

  if (!actor) {
    return (
      <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-6 py-16">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-3xl font-semibold tracking-tight">{env.APP_NAME}</h1>
            <p className="mt-2 text-base text-slate-600">
              Security audit workspace for websites, web APIs, and mobile applications.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <Link
              href="/sign-in"
              className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Sign in
            </Link>
            <Link
              href="/sign-up"
              className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Create account
            </Link>
          </div>
        </div>
      </main>
    );
  }

  const visibleAudits = await listVisibleDashboardAudits(actor);

  return (
    <div className="min-h-screen bg-slate-50">
      <WorkspaceHeader
        appName={env.APP_NAME}
        organizationName={actor.organization.name}
        userName={actor.user.name}
        userEmail={actor.user.email}
        role={actor.membership.role}
        mfaEnabled={actor.user.mfaEnabled}
        activeNav="dashboard"
      />

      <main className="mx-auto max-w-5xl px-6 py-10">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Dashboard</h1>
            <p className="mt-1 text-sm text-slate-600">
              Signed in as <strong>{actor.user.name}</strong> ({actor.membership.role})
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {can(actor.membership.role, 'audit.create') ? (
              <Link
                href="/audits/new"
                className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-3.5 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                New audit
              </Link>
            ) : null}
            {can(actor.membership.role, 'auditee.view') ? (
              <Link
                href="/auditees"
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Target inventory
              </Link>
            ) : null}
            {can(actor.membership.role, 'template.view') ? (
              <Link
                href="/templates"
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Template library
              </Link>
            ) : null}
            {can(actor.membership.role, 'org.settings.view') ? (
              <Link
                href="/settings/organization"
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Manage organization &amp; members
              </Link>
            ) : null}
          </div>
        </div>

        <section aria-label="Audit summary metrics" className="mt-8 grid gap-4 sm:grid-cols-4">
          <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
            <p className="text-xs font-medium tracking-wide text-slate-500 uppercase">Audits</p>
            <p className="mt-2 text-2xl font-semibold text-slate-900">{visibleAudits.length}</p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
            <p className="text-xs font-medium tracking-wide text-slate-500 uppercase">
              Open findings
            </p>
            <p className="mt-2 text-2xl font-semibold text-slate-900">0</p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
            <p className="text-xs font-medium tracking-wide text-slate-500 uppercase">
              Overdue actions
            </p>
            <p className="mt-2 text-2xl font-semibold text-slate-900">0</p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
            <p className="text-xs font-medium tracking-wide text-slate-500 uppercase">
              Upcoming follow-ups
            </p>
            <p className="mt-2 text-2xl font-semibold text-slate-900">0</p>
          </div>
        </section>

        {visibleAudits.length === 0 ? (
          <section
            data-testid="empty-dashboard"
            aria-label="Empty dashboard"
            className="mt-8 rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center"
          >
            <p aria-hidden="true" className="text-2xl">
              ◇
            </p>
            <h2 className="mt-2 text-lg font-semibold text-slate-900">No audits yet</h2>
            <p className="mx-auto mt-1 max-w-md text-sm text-slate-600">
              {actor.membership.role === 'AUDITOR'
                ? 'No audits are currently assigned to you in this workspace.'
                : 'No security audits have been created in this workspace yet.'}
            </p>
          </section>
        ) : (
          <section aria-label="Audits list" className="mt-8 space-y-3">
            {visibleAudits.map((audit) => (
              <Link
                key={audit.id}
                href={`/audits/${audit.id}`}
                className="flex items-center justify-between rounded-xl border border-slate-200 bg-white px-5 py-4 shadow-xs hover:border-slate-300 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                <div>
                  <p className="font-medium text-slate-900">{audit.title}</p>
                  <p className="text-xs text-slate-600">
                    {audit.auditee.name} · {audit.party}
                  </p>
                </div>
                <span className="rounded-full border border-slate-300 bg-slate-100 px-3 py-1 text-xs font-medium text-slate-800">
                  {audit.status}
                </span>
              </Link>
            ))}
          </section>
        )}
      </main>
    </div>
  );
}
