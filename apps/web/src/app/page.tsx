import Link from 'next/link';
import { redirect } from 'next/navigation';

import { can } from '@auditdeck/core';

import { ViewerPortalOverviewClient } from '../components/portal/ViewerPortalOverviewClient';
import { WorkspaceHeader } from '../components/workspace/WorkspaceHeader';
import { env } from '../env';
import { listVisibleDashboardAudits, listVisibleDashboardFollowUps } from '../server/services/org';
import { getViewerPortalOverviewForOrg } from '../server/services/portal';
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

  if (actor.membership.role === 'VIEWER') {
    const overview = await getViewerPortalOverviewForOrg({
      orgId: actor.organization.id,
      actorRole: actor.membership.role,
      actorUserId: actor.user.id,
    });

    return (
      <div className="min-h-screen bg-slate-50">
        <WorkspaceHeader
          appName={env.APP_NAME}
          organizationName={actor.organization.name}
          userName={actor.user.name}
          userEmail={actor.user.email}
          role={actor.membership.role}
          mfaEnabled={actor.user.mfaEnabled}
          activeNav="portal"
        />

        <ViewerPortalOverviewClient
          userName={actor.user.name}
          role={actor.membership.role}
          initialOverview={overview}
        />
      </div>
    );
  }

  const [visibleAudits, upcomingFollowUps] = await Promise.all([
    listVisibleDashboardAudits(actor),
    listVisibleDashboardFollowUps(actor),
  ]);
  const canCreateAudit = can(actor.membership.role, 'audit.create');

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
            <p
              data-testid="dashboard-upcoming-followups-count"
              className="mt-2 text-2xl font-semibold text-slate-900"
            >
              {upcomingFollowUps.length}
            </p>
          </div>
        </section>

        {upcomingFollowUps.length > 0 ? (
          <section
            aria-label="Upcoming follow-up audits"
            data-testid="dashboard-follow-ups-list"
            className="mt-8 space-y-3 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
          >
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Upcoming follow-up audits ({upcomingFollowUps.length})
              </h2>
              <p className="text-xs text-slate-700">
                Scheduled re-test and periodic re-audit dates created from published audit reports
                (FR-52).
              </p>
            </div>

            <ul className="divide-y divide-slate-200">
              {upcomingFollowUps.map((followUp) => (
                <li
                  key={followUp.id}
                  data-testid={`dashboard-follow-up-row-${followUp.kind}`}
                  className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
                >
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${
                          followUp.kind === 'RETEST'
                            ? 'border-amber-300 bg-amber-50 text-amber-950'
                            : 'border-indigo-300 bg-indigo-50 text-indigo-950'
                        }`}
                      >
                        <span aria-hidden="true">{followUp.kind === 'RETEST' ? '↻' : '⟳'}</span>
                        <span>
                          {followUp.kind === 'RETEST'
                            ? 'Re-test follow-up'
                            : 'Periodic full re-audit'}
                        </span>
                      </span>
                      <span className="font-semibold text-slate-900">
                        {followUp.targets.map((t) => t.name).join(', ')}
                      </span>
                    </div>
                    <p className="text-slate-700">
                      Due <strong className="font-mono">{followUp.dueDate.slice(0, 10)}</strong>
                      {followUp.sourceAudit ? ` · Source: ${followUp.sourceAudit.title}` : ''}
                    </p>
                  </div>

                  {canCreateAudit ? (
                    <Link
                      href={`/audits/new?followUpId=${encodeURIComponent(followUp.id)}`}
                      data-testid={`dashboard-start-follow-up-btn-${followUp.kind}`}
                      className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      Start follow-up audit →
                    </Link>
                  ) : null}
                </li>
              ))}
            </ul>
          </section>
        ) : null}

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
