'use client';

import Link from 'next/link';
import { useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type ViewerPortalActionResponse,
  type ViewerPortalAuditDetailResponse,
} from '@auditdeck/api-client';
import { ActionStatusValues, formatEvidenceByteSize, type ActionStatus } from '@auditdeck/core';
import { formatDisplayReportTitle, formatHumanDateOrDateTime } from '@auditdeck/report';

import { ReportModelDocumentView } from '../audits/workspace/ReportModelDocumentView';

export interface ViewerPortalAuditDetailClientProps {
  readonly initialDetail: ViewerPortalAuditDetailResponse;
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

function DetailActionRow({
  action,
  onStatusSaved,
}: {
  readonly action: ViewerPortalActionResponse;
  readonly onStatusSaved: (actionId: string, nextStatus: ActionStatus) => void;
}) {
  const [draftStatus, setDraftStatus] = useState<ActionStatus>(action.status);
  const [saving, setSaving] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<boolean>(false);

  async function handleSave() {
    setError(null);
    setSaved(false);
    setSaving(true);
    try {
      const res = await apiClient.actions.update(action.id, { status: draftStatus });
      onStatusSaved(action.id, res.action.status);
      setDraftStatus(res.action.status);
      setSaved(true);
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
      data-testid={`portal-detail-action-row-${action.id}`}
      className="space-y-2 py-3 text-xs first:pt-0 last:pb-0"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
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
            Due <strong className="font-mono">{action.dueDate.slice(0, 10)}</strong>
            {action.ownerName ? ` · Owner: ${action.ownerName}` : ''}
            {action.linkedFindingCodes.length > 0
              ? ` · Findings: ${action.linkedFindingCodes.join(', ')}`
              : ''}
          </p>
          {action.description ? <p className="text-slate-700">{action.description}</p> : null}
        </div>

        {action.canUpdateStatus ? (
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor={`portal-detail-action-select-${action.id}`} className="sr-only">
              Status for action {action.title}
            </label>
            <select
              id={`portal-detail-action-select-${action.id}`}
              value={draftStatus}
              disabled={saving}
              data-testid={`portal-detail-action-select-${action.id}`}
              onChange={(event) => {
                setDraftStatus(event.target.value as ActionStatus);
                setSaved(false);
                setError(null);
              }}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {ActionStatusValues.map((val) => (
                <option key={val} value={val}>
                  {ACTION_STATUS_LABELS[val]}
                </option>
              ))}
            </select>

            <button
              type="button"
              disabled={saving || draftStatus === action.status}
              data-testid={`portal-detail-action-save-${action.id}`}
              onClick={() => void handleSave()}
              className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {saving ? 'Saving…' : 'Update status'}
            </button>

            {saved ? (
              <span
                role="status"
                data-testid={`portal-detail-action-saved-${action.id}`}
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
          className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
        >
          {error}
        </p>
      ) : null}
    </li>
  );
}

export function ViewerPortalAuditDetailClient({
  initialDetail,
}: ViewerPortalAuditDetailClientProps) {
  const [actions, setActions] = useState<readonly ViewerPortalActionResponse[]>(
    initialDetail.actions,
  );
  const [viewMode, setViewMode] = useState<'formatted' | 'markdown'>('formatted');
  const [downloadingEvidenceId, setDownloadingEvidenceId] = useState<string | null>(null);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);

  function handleStatusSaved(actionId: string, nextStatus: ActionStatus) {
    setActions((prev) =>
      prev.map((item) => (item.id === actionId ? { ...item, status: nextStatus } : item)),
    );
  }

  async function handleDownloadEvidence(evidenceId: string) {
    setEvidenceError(null);
    setDownloadingEvidenceId(evidenceId);
    try {
      const presigned = await apiClient.evidence.getDownloadUrl(evidenceId);
      window.location.assign(presigned.downloadUrl);
    } catch (err) {
      setEvidenceError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to download evidence file.',
      );
    } finally {
      setDownloadingEvidenceId(null);
    }
  }

  return (
    <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <Link
            href="/"
            data-testid="back-to-viewer-portal-link"
            className="text-xs font-semibold text-slate-700 underline underline-offset-2 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            ← Back to Client Portal
          </Link>
          <h1 className="text-3xl text-slate-900 sm:text-4xl">
            {formatDisplayReportTitle(initialDetail.model.title)}
          </h1>
          <p className="text-xs text-slate-700">
            {initialDetail.audit.auditee.name} · Snapshot v{initialDetail.latestSnapshot.version} ·
            Published {formatHumanDateOrDateTime(initialDetail.latestSnapshot.publishedAt)}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <a
            href={initialDetail.latestSnapshot.markdownDownloadUrl}
            download
            data-testid="portal-download-report-md"
            className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Download Markdown (.md)
          </a>
          <a
            href={initialDetail.latestSnapshot.pdfDownloadUrl}
            download
            data-testid="portal-download-report-pdf"
            className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Download PDF (.pdf)
          </a>
        </div>
      </div>

      {/* Next Steps Remediation Tracker */}
      <section
        aria-label="Next steps remediation actions"
        data-testid="portal-detail-actions-section"
        className="space-y-3 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
      >
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Next Steps remediation tracker ({actions.length})
          </h2>
          <p className="text-xs text-slate-700">
            Update remediation status on actions assigned to you.
          </p>
        </div>

        {actions.length === 0 ? (
          <p className="text-xs text-slate-700">No remediation actions recorded for this report.</p>
        ) : (
          <ul className="divide-y divide-slate-200">
            {actions.map((action) => (
              <DetailActionRow key={action.id} action={action} onStatusSaved={handleStatusSaved} />
            ))}
          </ul>
        )}
      </section>

      {/* External-only Evidence Attachments */}
      {initialDetail.publicEvidence.length > 0 ? (
        <section
          aria-label="Shared evidence attachments"
          data-testid="portal-detail-evidence-section"
          className="space-y-3 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Shared evidence attachments ({initialDetail.publicEvidence.length})
            </h2>
            <p className="text-xs text-slate-700">
              External evidence files attached to this published report. Internal-only auditor notes
              and attachments are never shared.
            </p>
          </div>

          {evidenceError ? (
            <p
              role="alert"
              className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-950"
            >
              {evidenceError}
            </p>
          ) : null}

          <ul className="divide-y divide-slate-200">
            {initialDetail.publicEvidence.map((ev) => (
              <li
                key={ev.id}
                data-testid={`portal-public-evidence-row-${ev.id}`}
                className="flex flex-wrap items-center justify-between gap-3 py-2.5 text-xs"
              >
                <div>
                  <p className="font-semibold text-slate-900">{ev.fileName}</p>
                  <p className="text-slate-700">
                    {formatEvidenceByteSize(ev.size)} · {ev.contentType}
                    {ev.findingCode ? ` · Finding ${ev.findingCode}` : ''}
                    {ev.itemKey ? ` · Item ${ev.itemKey}` : ''}
                  </p>
                </div>

                <button
                  type="button"
                  disabled={downloadingEvidenceId === ev.id}
                  data-testid={`portal-evidence-download-btn-${ev.id}`}
                  onClick={() => void handleDownloadEvidence(ev.id)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {downloadingEvidenceId === ev.id ? 'Preparing…' : 'Download'}
                </button>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      {/* Published Report Document */}
      <section
        aria-label="Published audit report"
        data-testid="portal-published-report-document"
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
      >
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            aria-pressed={viewMode === 'formatted'}
            data-testid="portal-report-formatted-btn"
            onClick={() => setViewMode('formatted')}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
              viewMode === 'formatted'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-300 bg-white text-slate-900 hover:bg-slate-100'
            }`}
          >
            Formatted report
          </button>
          <button
            type="button"
            aria-pressed={viewMode === 'markdown'}
            data-testid="portal-report-markdown-btn"
            onClick={() => setViewMode('markdown')}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
              viewMode === 'markdown'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-300 bg-white text-slate-900 hover:bg-slate-100'
            }`}
          >
            Markdown source (.md)
          </button>
        </div>

        {viewMode === 'formatted' ? (
          <ReportModelDocumentView model={initialDetail.model} />
        ) : (
          <pre
            data-testid="portal-report-markdown-source"
            className="max-h-[720px] overflow-auto rounded-xl border border-slate-300 bg-slate-50 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-slate-900"
          >
            {initialDetail.markdown}
          </pre>
        )}
      </section>
    </main>
  );
}
