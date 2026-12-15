'use client';

import Link from 'next/link';
import { useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type ViewerPortalActionResponse,
  type ViewerPortalOverviewResponse,
} from '@auditdeck/api-client';
import { ActionStatusValues, type ActionStatus } from '@auditdeck/core';

export interface ViewerPortalOverviewClientProps {
  readonly userName: string;
  readonly role: string;
  readonly initialOverview: ViewerPortalOverviewResponse;
}

const ACTION_STATUS_LABELS: Readonly<Record<ActionStatus, string>> = {
  TODO: 'To do',
  IN_PROGRESS: 'In progress',
  DONE: 'Done',
  BLOCKED: 'Blocked',
};

const ACTION_STATUS_BADGE_STYLES: Readonly<Record<ActionStatus, string>> = {
  TODO: 'border-slate-300 bg-slate-100 text-slate-900',
  IN_PROGRESS: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  DONE: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  BLOCKED: 'border-rose-300 bg-rose-50 text-rose-950',
};

interface ViewerActionRowProps {
  readonly action: ViewerPortalActionResponse;
  readonly onActionUpdated: (actionId: string, nextStatus: ActionStatus) => void;
}

function ViewerActionRow({ action, onActionUpdated }: ViewerActionRowProps) {
  const [draftStatus, setDraftStatus] = useState<ActionStatus>(action.status);
  const [saving, setSaving] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<boolean>(false);

  async function handleSaveStatus() {
    setError(null);
    setSavedNotice(false);
    setSaving(true);
    try {
      const res = await apiClient.actions.update(action.id, { status: draftStatus });
      onActionUpdated(action.id, res.action.status);
      setDraftStatus(res.action.status);
      setSavedNotice(true);
    } catch (err) {
      setError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to update action status.',
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <li
      data-testid={`viewer-action-row-${action.id}`}
      className="space-y-2 py-3.5 text-xs first:pt-0 last:pb-0"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
              data-testid={`viewer-action-status-badge-${action.id}`}
              className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${ACTION_STATUS_BADGE_STYLES[action.status]}`}
            >
              {ACTION_STATUS_LABELS[action.status]}
            </span>
            {action.assignedToMe ? (
              <span className="inline-flex items-center rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-950">
                Assigned to you
              </span>
            ) : null}
            <p className="text-sm font-semibold text-slate-900">{action.title}</p>
          </div>

          <p className="text-slate-700">
            Report:{' '}
            <Link
              href={`/portal/audits/${encodeURIComponent(action.auditId)}`}
              className="font-semibold text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {action.auditTitle}
            </Link>{' '}
            · Due <strong className="font-mono">{action.dueDate.slice(0, 10)}</strong>
            {action.ownerName ? ` · Owner: ${action.ownerName}` : ''}
            {action.linkedFindingCodes.length > 0
              ? ` · Findings: ${action.linkedFindingCodes.join(', ')}`
              : ''}
          </p>

          {action.description ? <p className="text-slate-700">{action.description}</p> : null}
        </div>

        {action.canUpdateStatus ? (
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor={`viewer-action-status-${action.id}`} className="sr-only">
              Status for action {action.title}
            </label>
            <select
              id={`viewer-action-status-${action.id}`}
              value={draftStatus}
              disabled={saving}
              data-testid={`viewer-action-status-select-${action.id}`}
              onChange={(event) => {
                setDraftStatus(event.target.value as ActionStatus);
                setSavedNotice(false);
                setError(null);
              }}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {ActionStatusValues.map((statusVal) => (
                <option key={statusVal} value={statusVal}>
                  {ACTION_STATUS_LABELS[statusVal]}
                </option>
              ))}
            </select>

            <button
              type="button"
              disabled={saving || draftStatus === action.status}
              data-testid={`viewer-action-save-btn-${action.id}`}
              onClick={() => void handleSaveStatus()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {saving ? 'Saving…' : 'Update status'}
            </button>

            {savedNotice ? (
              <span
                role="status"
                data-testid={`viewer-action-saved-${action.id}`}
                className="text-xs font-semibold text-emerald-950"
              >
                ✓ Saved
              </span>
            ) : null}
          </div>
        ) : null}
      </div>

      {error ? (
        <p
          role="alert"
          data-testid={`viewer-action-error-${action.id}`}
          className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
        >
          {error}
        </p>
      ) : null}
    </li>
  );
}

export function ViewerPortalOverviewClient({
  userName,
  role,
  initialOverview,
}: ViewerPortalOverviewClientProps) {
  const [actions, setActions] = useState<readonly ViewerPortalActionResponse[]>(
    initialOverview.actions,
  );

  function handleActionUpdated(actionId: string, nextStatus: ActionStatus) {
    setActions((prev) =>
      prev.map((item) => (item.id === actionId ? { ...item, status: nextStatus } : item)),
    );
  }

  const assignedToMeCount = actions.filter((a) => a.assignedToMe).length;
  const openActionCount = actions.filter((a) => a.status !== 'DONE').length;

  return (
    <main className="mx-auto max-w-5xl space-y-8 px-6 py-10">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Client (Viewer) Portal
        </h1>
        <p className="mt-1 text-sm text-slate-700">
          Signed in as <strong>{userName}</strong> ({role}) · Read-only access to shared published
          reports and the Next Steps remediation tracker (FR-62).
        </p>
      </div>

      <section aria-label="Viewer portal summary metrics" className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium tracking-wide text-slate-700 uppercase">
            Shared published reports
          </p>
          <p
            data-testid="viewer-shared-reports-count"
            className="mt-2 text-2xl font-semibold text-slate-900"
          >
            {initialOverview.sharedAudits.length}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium tracking-wide text-slate-700 uppercase">
            Actions assigned to you
          </p>
          <p
            data-testid="viewer-assigned-actions-count"
            className="mt-2 text-2xl font-semibold text-slate-900"
          >
            {assignedToMeCount}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium tracking-wide text-slate-700 uppercase">
            Open remediation actions
          </p>
          <p
            data-testid="viewer-open-actions-count"
            className="mt-2 text-2xl font-semibold text-slate-900"
          >
            {openActionCount}
          </p>
        </div>
      </section>

      {initialOverview.sharedAudits.length === 0 ? (
        <section
          data-testid="viewer-portal-empty"
          aria-label="No shared reports"
          className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center"
        >
          <p aria-hidden="true" className="text-2xl">
            ◇
          </p>
          <h2 className="mt-2 text-lg font-semibold text-slate-900">
            No published reports shared yet
          </h2>
          <p className="mx-auto mt-1 max-w-md text-sm text-slate-700">
            Published security audit reports shared with your account will appear here along with
            their remediation action tracker.
          </p>
        </section>
      ) : (
        <>
          <section
            aria-label="Shared published reports"
            data-testid="viewer-shared-reports-list"
            className="space-y-3"
          >
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Shared published reports ({initialOverview.sharedAudits.length})
              </h2>
              <p className="text-xs text-slate-700">
                Open the formatted report or download frozen Markdown and PDF snapshots.
              </p>
            </div>

            <div className="space-y-3">
              {initialOverview.sharedAudits.map((audit) => (
                <article
                  key={audit.auditId}
                  data-testid={`viewer-shared-report-card-${audit.auditId}`}
                  className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-base font-semibold text-slate-900">{audit.title}</h3>
                      <span className="rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-950">
                        {audit.status}
                      </span>
                      {audit.latestSnapshot ? (
                        <span className="rounded-full border border-slate-300 bg-slate-100 px-2.5 py-0.5 text-xs font-medium text-slate-900">
                          v{audit.latestSnapshot.version}
                        </span>
                      ) : null}
                    </div>

                    <p className="text-xs text-slate-700">
                      {audit.auditee.name} · {audit.party}
                      {audit.publishedAt ? ` · Published ${audit.publishedAt.slice(0, 10)}` : ''}
                      {` · ${audit.actionCount} ${audit.actionCount === 1 ? 'action' : 'actions'}`}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/portal/audits/${encodeURIComponent(audit.auditId)}`}
                      data-testid={`viewer-open-report-link-${audit.auditId}`}
                      className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      Open report &amp; actions →
                    </Link>

                    {audit.latestSnapshot ? (
                      <>
                        <a
                          href={audit.latestSnapshot.markdownDownloadUrl}
                          download
                          data-testid={`viewer-download-md-${audit.auditId}`}
                          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Markdown (.md)
                        </a>
                        <a
                          href={audit.latestSnapshot.pdfDownloadUrl}
                          download
                          data-testid={`viewer-download-pdf-${audit.auditId}`}
                          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          PDF (.pdf)
                        </a>
                      </>
                    ) : null}
                  </div>
                </article>
              ))}
            </div>
          </section>

          <section
            aria-label="Next steps remediation action tracker"
            data-testid="viewer-actions-tracker"
            className="space-y-3 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
          >
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Next Steps remediation tracker ({actions.length})
              </h2>
              <p className="text-xs text-slate-700">
                Track remediation progress across shared reports. You can update the status of
                actions assigned to your account.
              </p>
            </div>

            {actions.length === 0 ? (
              <p className="text-xs text-slate-700">
                No remediation actions are recorded on shared reports yet.
              </p>
            ) : (
              <ul className="divide-y divide-slate-200">
                {actions.map((action) => (
                  <ViewerActionRow
                    key={action.id}
                    action={action}
                    onActionUpdated={handleActionUpdated}
                  />
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </main>
  );
}
