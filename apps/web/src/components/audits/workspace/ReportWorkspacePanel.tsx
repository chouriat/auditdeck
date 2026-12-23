'use client';

import Link from 'next/link';
import { useCallback, useEffect, useId, useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AiDraftStateResponse,
  type AuditReportPreviewResponse,
  type PublishAuditReportResponse,
  type ScheduledAuditResponse,
} from '@auditdeck/api-client';
import {
  AI_ASSIST_LIMITS,
  isAuditChecklistEditable,
  type AiDraftReviewInput,
  type AuditStatus,
} from '@auditdeck/core';

import { FollowUpScheduleSection } from './FollowUpScheduleSection';
import { ReportModelDocumentView } from './ReportModelDocumentView';
import { ReportSharingSection } from './ReportSharingSection';
import { AUDIT_STATUS_META } from './workspace-labels';

export interface ReportWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly canPublishRole: boolean;
  readonly canManageSharing?: boolean | undefined;
  readonly canManageFollowUps?: boolean | undefined;
  readonly canCreateAudit?: boolean | undefined;
  readonly initialPreview?: AuditReportPreviewResponse | undefined;
  readonly standalonePage?: boolean | undefined;
  readonly executiveSummaryDraft?: string | null | undefined;
  readonly onExecutiveSummaryDraftChange?: ((draft: string | null) => void) | undefined;
  readonly savedExecutiveSummaryOverview?: string | null | undefined;
  readonly onSavedExecutiveSummaryOverviewChange?: ((saved: string | null) => void) | undefined;
  readonly onAuditPublished?: ((published: PublishAuditReportResponse) => void) | undefined;
  readonly onFollowUpUpdated?: ((updated: ScheduledAuditResponse) => void) | undefined;
  readonly onSharingChanged?: (() => void) | undefined;
  readonly onSummaryUpdated?:
    | ((state: {
        readonly hasReviewedSummaryOverview: boolean;
        readonly summaryOverviewIsAiDraft: boolean;
      }) => void)
    | undefined;
  readonly onReturnToChecklist?: (() => void) | undefined;
}

export function ReportWorkspacePanel({
  auditId,
  auditStatus,
  canPublishRole,
  canManageSharing = canPublishRole,
  canManageFollowUps = canPublishRole,
  canCreateAudit = canPublishRole,
  initialPreview,
  standalonePage = false,
  executiveSummaryDraft,
  onExecutiveSummaryDraftChange,
  savedExecutiveSummaryOverview,
  onSavedExecutiveSummaryOverviewChange,
  onAuditPublished,
  onFollowUpUpdated,
  onSharingChanged,
  onSummaryUpdated,
  onReturnToChecklist,
}: ReportWorkspacePanelProps) {
  const executiveSummaryInputId = useId();
  const [preview, setPreview] = useState<AuditReportPreviewResponse | null>(initialPreview ?? null);
  const [loading, setLoading] = useState<boolean>(initialPreview === undefined);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [publishing, setPublishing] = useState<boolean>(false);
  const [publishError, setPublishError] = useState<string | null>(null);
  const [publishNotice, setPublishNotice] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'formatted' | 'markdown'>('formatted');

  const [localSavedSummaryOverview, setLocalSavedSummaryOverview] = useState<string | null>(() =>
    savedExecutiveSummaryOverview !== undefined
      ? savedExecutiveSummaryOverview
      : (initialPreview?.model.summary.overview ?? null),
  );
  const [localSummaryDraft, setLocalSummaryDraft] = useState<string | null>(null);
  const [summaryIsAiDraft, setSummaryIsAiDraft] = useState<boolean>(false);
  const [summaryBusyAction, setSummaryBusyAction] = useState<'save' | 'approve' | 'clear' | null>(
    null,
  );
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [summaryNotice, setSummaryNotice] = useState<string | null>(null);

  const savedSummaryOverview =
    savedExecutiveSummaryOverview !== undefined
      ? savedExecutiveSummaryOverview
      : localSavedSummaryOverview;
  const savedExecutiveSummaryPropRef = useRef(savedExecutiveSummaryOverview);
  savedExecutiveSummaryPropRef.current = savedExecutiveSummaryOverview;
  const activeSummaryDraft =
    onExecutiveSummaryDraftChange !== undefined
      ? (executiveSummaryDraft ?? null)
      : localSummaryDraft;
  const setActiveSummaryDraft = onExecutiveSummaryDraftChange ?? setLocalSummaryDraft;

  const updateSavedSummaryOverview = useCallback(
    (nextSaved: string | null) => {
      setLocalSavedSummaryOverview(nextSaved);
      onSavedExecutiveSummaryOverviewChange?.(nextSaved);
    },
    [onSavedExecutiveSummaryOverviewChange],
  );

  const applyAiDraftSummaryState = useCallback(
    (state: AiDraftStateResponse, clearDraft = false) => {
      updateSavedSummaryOverview(state.summaryOverview);
      setSummaryIsAiDraft(state.summaryOverviewIsAiDraft);
      if (clearDraft) {
        setActiveSummaryDraft(null);
      }
    },
    [setActiveSummaryDraft, updateSavedSummaryOverview],
  );

  const refreshPreview = useCallback(async () => {
    setLoadError(null);
    setLoading(true);
    try {
      const next = await apiClient.audits.previewReport(auditId);
      setPreview(next);
      if (
        savedExecutiveSummaryPropRef.current === undefined &&
        next.model.summary.overview !== null
      ) {
        setLocalSavedSummaryOverview((prev) => prev ?? next.model.summary.overview);
        onSavedExecutiveSummaryOverviewChange?.(next.model.summary.overview);
      }
    } catch (err) {
      setLoadError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to load report preview right now.',
      );
    } finally {
      setLoading(false);
    }
  }, [auditId, onSavedExecutiveSummaryOverviewChange]);

  useEffect(() => {
    if (initialPreview !== undefined) {
      return;
    }
    void refreshPreview();
  }, [initialPreview, refreshPreview]);

  const effectiveStatus = preview?.auditStatus ?? auditStatus;
  const isEditableSummary = canPublishRole && isAuditChecklistEditable(effectiveStatus);

  useEffect(() => {
    if (!isEditableSummary) {
      return;
    }
    let cancelled = false;
    void apiClient.automation
      .getAiDrafts(auditId)
      .then((res) => {
        if (!cancelled) {
          applyAiDraftSummaryState(res.aiDrafts, false);
        }
      })
      .catch(() => {
        // Ignore background summary state preload error; explicit save surfaces any error
      });
    return () => {
      cancelled = true;
    };
  }, [applyAiDraftSummaryState, auditId, isEditableSummary]);

  async function handleSummaryReview(
    actionKey: 'save' | 'approve' | 'clear',
    input: AiDraftReviewInput,
    doneNotice: string,
  ) {
    if (!isEditableSummary || summaryBusyAction !== null) {
      return;
    }
    setSummaryBusyAction(actionKey);
    setSummaryError(null);
    setSummaryNotice(null);
    try {
      const res = await apiClient.automation.reviewAiDraft(auditId, input);
      applyAiDraftSummaryState(res.aiDrafts, true);
      setSummaryNotice(doneNotice);
      onSummaryUpdated?.({
        hasReviewedSummaryOverview: Boolean(
          res.aiDrafts.summaryOverview &&
          res.aiDrafts.summaryOverview.trim().length > 0 &&
          !res.aiDrafts.summaryOverviewIsAiDraft,
        ),
        summaryOverviewIsAiDraft: res.aiDrafts.summaryOverviewIsAiDraft,
      });
      await refreshPreview();
    } catch (err) {
      setSummaryError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to save executive summary right now.',
      );
    } finally {
      setSummaryBusyAction(null);
    }
  }

  const summaryText =
    activeSummaryDraft !== null ? activeSummaryDraft : (savedSummaryOverview ?? '');
  const hasUnsavedSummaryChanges =
    isEditableSummary &&
    activeSummaryDraft !== null &&
    activeSummaryDraft !== (savedSummaryOverview ?? '');

  function handleSummaryTextChange(nextValue: string) {
    setSummaryError(null);
    setSummaryNotice(null);
    if (nextValue === (savedSummaryOverview ?? '')) {
      setActiveSummaryDraft(null);
    } else {
      setActiveSummaryDraft(nextValue);
    }
  }

  function handleDiscardSummaryChanges() {
    setActiveSummaryDraft(null);
    setSummaryError(null);
    setSummaryNotice(null);
  }

  async function handlePublishReport() {
    if (hasUnsavedSummaryChanges) {
      return;
    }
    setPublishError(null);
    setPublishNotice(null);
    setPublishing(true);
    try {
      const result = await apiClient.audits.publishReport(auditId);
      setPreview((prev) => ({
        auditId,
        auditStatus: result.auditStatus,
        publishedAt: result.publishedAt,
        model: result.model,
        markdown: result.markdown,
        publishBlockers: [],
        publishWarnings: prev?.publishWarnings ?? [],
        canPublish: true,
        snapshots: result.snapshots,
        ...(result.followUps !== undefined
          ? { followUps: result.followUps }
          : prev?.followUps !== undefined
            ? { followUps: prev.followUps }
            : {}),
      }));
      setPublishNotice(
        `Published immutable ReportSnapshot v${result.snapshot.version}. Markdown and PDF downloads are ready below.`,
      );
      onAuditPublished?.(result);
    } catch (err) {
      setPublishError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to publish report right now.',
      );
    } finally {
      setPublishing(false);
    }
  }

  const isClosedOrArchived = effectiveStatus === 'CLOSED' || effectiveStatus === 'ARCHIVED';
  const isPublishableStatus = effectiveStatus === 'IN_REVIEW' || effectiveStatus === 'PUBLISHED';
  const blockers = preview?.publishBlockers ?? [];
  const warnings = preview?.publishWarnings ?? [];
  const snapshots = preview?.snapshots ?? [];
  const latestSnapshot = snapshots[0] ?? null;
  const followUps = preview?.followUps ?? [];
  const summaryChanged = hasUnsavedSummaryChanges;

  return (
    <section
      aria-label="Audit report preview and publication"
      data-testid="workspace-top-view-report"
      className="space-y-5 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      {/* Top Action Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Report preview &amp; publish</h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Preview the live report across all profile sections, verify publish readiness, freeze an
            immutable <code className="rounded bg-slate-100 px-1 py-0.5">ReportSnapshot</code>, and
            download Markdown (<code className="rounded bg-slate-100 px-1 py-0.5">.md</code>) or PDF
            (<code className="rounded bg-slate-100 px-1 py-0.5">.pdf</code>) exports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!standalonePage ? (
            <Link
              href={`/audits/${encodeURIComponent(auditId)}/report`}
              data-testid="open-standalone-report-link"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Standalone preview page
            </Link>
          ) : (
            <Link
              href={`/audits/${encodeURIComponent(auditId)}`}
              data-testid="back-to-audit-workspace-link"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Back to audit workspace
            </Link>
          )}

          <button
            type="button"
            disabled={loading || publishing}
            data-testid="refresh-report-preview-btn"
            onClick={() => void refreshPreview()}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            {loading ? 'Refreshing…' : 'Refresh preview'}
          </button>

          {canPublishRole && !isClosedOrArchived ? (
            <button
              type="button"
              disabled={
                loading ||
                publishing ||
                !isPublishableStatus ||
                blockers.length > 0 ||
                preview === null ||
                hasUnsavedSummaryChanges
              }
              data-testid="publish-report-btn"
              onClick={() => void handlePublishReport()}
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {publishing
                ? 'Publishing…'
                : latestSnapshot
                  ? `Publish report (v${latestSnapshot.version + 1})`
                  : 'Publish report'}
            </button>
          ) : null}

          {onReturnToChecklist ? (
            <button
              type="button"
              onClick={onReturnToChecklist}
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Back to checklist
            </button>
          ) : null}
        </div>
      </div>

      {/* Notices & Errors */}
      {loadError ? (
        <p
          role="alert"
          data-testid="report-preview-load-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-950"
        >
          {loadError}
        </p>
      ) : null}

      {publishError ? (
        <p
          role="alert"
          data-testid="report-publish-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-950"
        >
          {publishError}
        </p>
      ) : null}

      {publishNotice ? (
        <p
          role="status"
          data-testid="report-publish-success"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2 text-xs font-semibold text-emerald-950"
        >
          {publishNotice}
        </p>
      ) : null}

      {/* Publish Readiness Gate Summary */}
      {preview && !isPublishableStatus && !isClosedOrArchived ? (
        <div
          data-testid="report-publish-status-gate"
          className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs font-semibold text-amber-950"
        >
          Move the audit to in review before publishing (current status:{' '}
          {AUDIT_STATUS_META[effectiveStatus].label.toLowerCase()}).
        </div>
      ) : null}

      {preview ? (
        blockers.length > 0 ? (
          <div
            data-testid="report-publish-blockers"
            className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950"
          >
            <p className="font-semibold">
              Publishing blocked — resolve {blockers.length}{' '}
              {blockers.length === 1 ? 'requirement' : 'requirements'} before publishing:
            </p>
            <ul className="mt-1.5 list-disc space-y-0.5 pl-5">
              {blockers.map((b, idx) => (
                <li key={`${b.code}-${idx}`}>{b.message}</li>
              ))}
            </ul>
          </div>
        ) : hasUnsavedSummaryChanges ? null : isPublishableStatus ? (
          <div
            data-testid="report-publish-ready"
            className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-xs font-semibold text-emerald-950"
          >
            All publish gates satisfied. Ready to freeze a published report snapshot.
          </div>
        ) : null
      ) : null}

      {hasUnsavedSummaryChanges ? (
        <div
          role="status"
          data-testid="report-unsaved-summary-warning"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs font-semibold text-amber-950"
        >
          <span>Save or discard your executive summary changes before publishing</span>
          <button
            type="button"
            data-testid="report-unsaved-summary-discard-btn"
            disabled={summaryBusyAction !== null}
            onClick={handleDiscardSummaryChanges}
            className="rounded-lg border border-amber-400 bg-white px-2.5 py-1 text-xs font-semibold text-slate-900 hover:bg-amber-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Discard changes
          </button>
        </div>
      ) : null}

      {warnings.length > 0 ? (
        <div
          data-testid="report-publish-warnings"
          className="rounded-lg border border-slate-300 bg-slate-50 px-4 py-2.5 text-xs text-slate-800"
        >
          <p className="font-semibold text-slate-900">
            Non-blocking publish warnings ({warnings.length})
          </p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            {warnings.map((w, idx) => (
              <li key={`${w.code}-${idx}`} data-testid={`report-publish-warning-${w.code}`}>
                {w.message}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {/* Executive summary editor (`PENTEST-SPEC 10.5`, works with AI assist turned off) */}
      {isEditableSummary ? (
        <div
          data-testid="report-executive-summary-editor"
          className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <label
                htmlFor={executiveSummaryInputId}
                className="text-sm font-semibold text-slate-900"
              >
                Executive summary
              </label>
              {summaryIsAiDraft ? (
                <span
                  data-testid="report-summary-ai-draft-badge"
                  className="inline-flex rounded-full border border-slate-300 bg-white px-2 py-0.5 text-xs font-semibold text-slate-800"
                >
                  AI draft
                </span>
              ) : null}
            </div>
            <span className="text-xs text-slate-700">
              {summaryText.length} / {AI_ASSIST_LIMITS.maxOutputChars}
            </span>
          </div>

          <p className="text-xs text-slate-700">
            Summarize what was tested, the overall security posture, and the top priorities for
            leadership. Appears at the beginning of penetration test reports and in the audit
            summary on other reports.
          </p>

          {summaryError ? (
            <p
              role="alert"
              data-testid="report-executive-summary-error"
              className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-950"
            >
              {summaryError}
            </p>
          ) : null}

          {summaryNotice ? (
            <p
              role="status"
              data-testid="report-executive-summary-notice"
              className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-950"
            >
              {summaryNotice}
            </p>
          ) : null}

          <textarea
            id={executiveSummaryInputId}
            data-testid="report-executive-summary-input"
            rows={4}
            maxLength={AI_ASSIST_LIMITS.maxOutputChars}
            disabled={summaryBusyAction !== null}
            value={summaryText}
            onChange={(event) => handleSummaryTextChange(event.target.value)}
            placeholder="Write the executive summary for this report…"
            className="block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs leading-relaxed text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          />

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="report-executive-summary-save-btn"
              disabled={
                summaryBusyAction !== null ||
                summaryText.trim().length === 0 ||
                (!summaryChanged && !summaryIsAiDraft)
              }
              onClick={() =>
                void handleSummaryReview(
                  'save',
                  { action: 'edit', target: 'summary_overview', text: summaryText },
                  'Executive summary saved.',
                )
              }
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {summaryBusyAction === 'save' ? 'Saving…' : 'Save executive summary'}
            </button>

            {hasUnsavedSummaryChanges ? (
              <button
                type="button"
                data-testid="report-executive-summary-discard-btn"
                disabled={summaryBusyAction !== null}
                onClick={handleDiscardSummaryChanges}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Discard changes
              </button>
            ) : null}

            {summaryIsAiDraft && !summaryChanged ? (
              <button
                type="button"
                data-testid="report-executive-summary-approve-btn"
                disabled={summaryBusyAction !== null}
                onClick={() =>
                  void handleSummaryReview(
                    'approve',
                    { action: 'approve', target: 'summary_overview' },
                    'Executive summary approved.',
                  )
                }
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {summaryBusyAction === 'approve' ? 'Approving…' : 'Approve as written'}
              </button>
            ) : null}

            {savedSummaryOverview !== null ? (
              <button
                type="button"
                data-testid="report-executive-summary-clear-btn"
                disabled={summaryBusyAction !== null}
                onClick={() =>
                  void handleSummaryReview(
                    'clear',
                    { action: 'discard', target: 'summary_overview' },
                    'Executive summary cleared.',
                  )
                }
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {summaryBusyAction === 'clear' ? 'Clearing…' : 'Clear'}
              </button>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* Published Snapshots & Downloads */}
      {snapshots.length > 0 ? (
        <div
          data-testid="published-snapshots-panel"
          className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                Published report snapshots ({snapshots.length})
              </h3>
              <p className="text-xs text-slate-700">
                Download frozen Markdown or Playwright-rendered A4 PDF snapshots.
              </p>
            </div>
          </div>

          <ul className="space-y-2">
            {snapshots.map((snap, idx) => (
              <li
                key={snap.id}
                data-testid={`report-snapshot-row-v${snap.version}`}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-xs"
              >
                <div className="space-y-0.5">
                  <p className="font-semibold text-slate-900">
                    Snapshot v{snap.version}
                    {idx === 0 ? (
                      <span className="ml-2 rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-950">
                        Latest
                      </span>
                    ) : null}
                  </p>
                  <p className="text-slate-700">
                    Published {snap.publishedAt} by {snap.publishedBy.name}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href={snap.markdownDownloadUrl}
                    download
                    data-testid={
                      idx === 0
                        ? 'download-latest-report-md'
                        : `download-report-md-v${snap.version}`
                    }
                    className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    Download Markdown (.md)
                  </a>
                  <a
                    href={snap.pdfDownloadUrl}
                    download
                    data-testid={
                      idx === 0
                        ? 'download-latest-report-pdf'
                        : `download-report-pdf-v${snap.version}`
                    }
                    className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    Download PDF (.pdf)
                  </a>
                </div>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {/* Viewer Member Sharing & Expiring Share Links (FR-62, PLAN 6.4) */}
      {snapshots.length > 0 && (effectiveStatus === 'PUBLISHED' || effectiveStatus === 'CLOSED') ? (
        <ReportSharingSection
          auditId={auditId}
          snapshots={snapshots}
          canManageSharing={canManageSharing}
          onSharingChanged={onSharingChanged}
        />
      ) : null}

      {/* Persisted Follow-Up Schedule on Published Audits (FR-52, PLAN 6.3) */}
      {followUps.length > 0 ? (
        <FollowUpScheduleSection
          auditId={auditId}
          auditStatus={effectiveStatus}
          followUps={followUps}
          canManageFollowUps={canManageFollowUps}
          canCreateAudit={canCreateAudit}
          onFollowUpUpdated={(updated) => {
            setPreview((prev) =>
              prev
                ? {
                    ...prev,
                    followUps: (prev.followUps ?? []).map((item) =>
                      item.id === updated.id ? updated : item,
                    ),
                  }
                : prev,
            );
            onFollowUpUpdated?.(updated);
          }}
        />
      ) : null}

      {/* View Mode Tabs + Content */}
      {loading && !preview ? (
        <p className="py-8 text-center text-sm text-slate-700">Loading report preview…</p>
      ) : preview ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="report-view-formatted-btn"
              aria-pressed={viewMode === 'formatted'}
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
              data-testid="report-view-markdown-btn"
              aria-pressed={viewMode === 'markdown'}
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
            <ReportModelDocumentView model={preview.model} />
          ) : (
            <pre
              data-testid="report-markdown-preview"
              className="max-h-[720px] overflow-auto rounded-xl border border-slate-300 bg-slate-50 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-slate-900"
            >
              {preview.markdown}
            </pre>
          )}
        </div>
      ) : null}
    </section>
  );
}
