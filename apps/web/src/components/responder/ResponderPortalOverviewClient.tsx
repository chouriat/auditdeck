'use client';

import Link from 'next/link';

import { type ResponderPortalOverviewResponse } from '@auditdeck/api-client';

import { AUDIT_STATUS_META } from '../audits/workspace/workspace-labels';
import { TARGET_TYPE_ICONS, TARGET_TYPE_LABELS } from '../targets/TargetFormFields';
import { AUDIT_OBJECTIVE_LABELS, AUDIT_PARTY_LABELS } from '../templates/template-labels';

export interface ResponderPortalOverviewClientProps {
  readonly initialOverview: ResponderPortalOverviewResponse;
}

export function ResponderPortalOverviewClient({
  initialOverview,
}: ResponderPortalOverviewClientProps) {
  const totalOpenRequests = initialOverview.audits.reduce(
    (sum, audit) =>
      sum +
      audit.evidenceRequestSummary.byStatus.REQUESTED +
      audit.evidenceRequestSummary.byStatus.REJECTED,
    0,
  );
  const totalProvidedRequests = initialOverview.audits.reduce(
    (sum, audit) => sum + audit.evidenceRequestSummary.byStatus.PROVIDED,
    0,
  );
  const totalAcceptedRequests = initialOverview.audits.reduce(
    (sum, audit) => sum + audit.evidenceRequestSummary.byStatus.ACCEPTED,
    0,
  );
  const totalSharedFindings = initialOverview.audits.reduce(
    (sum, audit) => sum + audit.sharedFindingsCount,
    0,
  );

  return (
    <main data-testid="responder-portal-overview" className="mx-auto max-w-5xl space-y-6 px-6 py-8">
      <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="text-xs font-semibold text-slate-700">Auditee responder portal</p>
            <h1 className="mt-1 text-3xl text-slate-900 sm:text-4xl">
              Welcome, {initialOverview.responder.name}
            </h1>
            <p className="mt-1 text-sm text-slate-700">
              Your account is strictly scoped to the audits in{' '}
              <span className="font-semibold text-slate-900">
                {initialOverview.organizationName}
              </span>{' '}
              to which you have been invited. Upload requested evidence artifacts and review shared
              findings below.
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-slate-100 px-3 py-1 text-xs font-semibold text-slate-800">
            <span aria-hidden="true">◆</span>
            <span>{initialOverview.audits.length} assigned audits</span>
          </span>
        </div>

        <div className="grid gap-3 sm:grid-cols-4">
          <div className="rounded-lg border border-amber-200 bg-amber-50/70 px-3.5 py-2.5">
            <p className="text-xs font-medium text-amber-950">Action needed</p>
            <p
              data-testid="responder-overview-open-requests"
              className="mt-1 text-xl font-semibold text-amber-950"
            >
              {totalOpenRequests}
            </p>
          </div>
          <div className="rounded-lg border border-indigo-200 bg-indigo-50/70 px-3.5 py-2.5">
            <p className="text-xs font-medium text-indigo-950">Submitted (in review)</p>
            <p
              data-testid="responder-overview-provided-requests"
              className="mt-1 text-xl font-semibold text-indigo-950"
            >
              {totalProvidedRequests}
            </p>
          </div>
          <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5">
            <p className="text-xs font-medium text-emerald-950">Accepted</p>
            <p
              data-testid="responder-overview-accepted-requests"
              className="mt-1 text-xl font-semibold text-emerald-950"
            >
              {totalAcceptedRequests}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5">
            <p className="text-xs font-medium text-slate-700">Shared findings</p>
            <p
              data-testid="responder-overview-shared-findings"
              className="mt-1 text-xl font-semibold text-slate-900"
            >
              {totalSharedFindings}
            </p>
          </div>
        </div>
      </section>

      <section aria-label="Assigned audits" className="space-y-4">
        <h2 className="text-base font-semibold text-slate-900">Your assigned audits</h2>

        {initialOverview.audits.length === 0 ? (
          <div
            data-testid="responder-portal-empty"
            className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-12 text-center"
          >
            <p className="text-sm font-semibold text-slate-900">
              No active audit assignments found
            </p>
            <p className="mt-1 text-xs text-slate-700">
              When an audit lead invites you to respond to an audit, it will appear here.
            </p>
          </div>
        ) : (
          <ul className="space-y-4">
            {initialOverview.audits.map((audit) => {
              const statusMeta = AUDIT_STATUS_META[audit.status];
              const actionNeeded =
                audit.evidenceRequestSummary.byStatus.REQUESTED +
                audit.evidenceRequestSummary.byStatus.REJECTED;
              return (
                <li
                  key={audit.auditId}
                  data-testid={`responder-audit-card-${audit.auditId}`}
                  className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${statusMeta.className}`}
                        >
                          {statusMeta.icon ? (
                            <span aria-hidden="true">{statusMeta.icon}</span>
                          ) : null}
                          <span>{statusMeta.label}</span>
                        </span>
                        <span className="rounded-full border border-slate-300 bg-slate-100 px-2.5 py-0.5 text-xs font-medium text-slate-800">
                          {AUDIT_PARTY_LABELS[audit.party]}
                        </span>
                        {audit.objectives.map((objective) => (
                          <span
                            key={objective}
                            className="rounded-full border border-indigo-300 bg-indigo-50 px-2.5 py-0.5 text-xs font-medium text-indigo-950"
                          >
                            {AUDIT_OBJECTIVE_LABELS[objective]}
                          </span>
                        ))}
                      </div>

                      <h3 className="text-lg font-semibold text-slate-900">{audit.title}</h3>
                      <p className="text-xs text-slate-700">
                        Auditee:{' '}
                        <span className="font-semibold text-slate-900">{audit.auditee.name}</span> ·
                        Lead auditor:{' '}
                        <span className="font-semibold text-slate-900">{audit.lead.name}</span>
                      </p>

                      {audit.targets.length > 0 ? (
                        <div className="flex flex-wrap items-center gap-1.5 pt-1">
                          {audit.targets.map((target) => (
                            <span
                              key={target.id}
                              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-xs text-slate-800"
                            >
                              <span aria-hidden="true">{TARGET_TYPE_ICONS[target.type]}</span>
                              <span>
                                {target.name} ({TARGET_TYPE_LABELS[target.type]} ·{' '}
                                {target.environment})
                              </span>
                            </span>
                          ))}
                        </div>
                      ) : null}
                    </div>

                    <div className="flex flex-col items-start gap-2 sm:items-end">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="rounded-full border border-amber-300 bg-amber-50 px-2.5 py-0.5 font-semibold text-amber-950">
                          {actionNeeded} awaiting response
                        </span>
                        <span className="rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 font-semibold text-emerald-950">
                          {audit.evidenceRequestSummary.byStatus.ACCEPTED} accepted
                        </span>
                        <span className="rounded-full border border-slate-300 bg-slate-100 px-2.5 py-0.5 font-semibold text-slate-800">
                          {audit.sharedFindingsCount} shared findings
                        </span>
                      </div>

                      <Link
                        href={`/responder/audits/${encodeURIComponent(audit.auditId)}`}
                        data-testid={`open-responder-audit-link-${audit.auditId}`}
                        className="inline-flex items-center justify-center rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        Open evidence requests
                      </Link>
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </main>
  );
}
