'use client';

import { useEffect, useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditDetailEnvelopeResponse,
  type AuditDetailResponse,
} from '@auditdeck/api-client';
import {
  extractEventDrivenDetails,
  isAuditChecklistEditable,
  type ResolvedProfile,
} from '@auditdeck/core';

import { EVENT_TRIGGER_LABELS } from '../../templates/template-labels';
import { DEADLINE_STATUS_META } from './workspace-labels';

export interface EventTriggerWorkspacePanelProps {
  readonly audit: AuditDetailResponse;
  readonly profile: Pick<ResolvedProfile, 'publishGates'>;
  readonly canUpdateAudit: boolean;
  readonly onAuditEnvelopeUpdated: (envelope: AuditDetailEnvelopeResponse) => void;
  readonly onOpenTimeline?: (() => void) | undefined;
  readonly onReturnToChecklist: () => void;
}

function formatTriggerApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiClientError) {
    const fieldMessages = err.fields ? Object.values(err.fields).filter((m) => m.length > 0) : [];
    if (fieldMessages.length > 0) {
      return `${err.message}: ${fieldMessages.join('; ')}`;
    }
    return err.message;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return fallback;
}

export function EventTriggerWorkspacePanel({
  audit,
  canUpdateAudit,
  onAuditEnvelopeUpdated,
  onOpenTimeline,
  onReturnToChecklist,
}: EventTriggerWorkspacePanelProps) {
  const details = useMemo(
    () => extractEventDrivenDetails(audit.objectiveDetails),
    [audit.objectiveDetails],
  );
  const isEditable = isAuditChecklistEditable(audit.status);
  const canEditNarrative = canUpdateAudit && isEditable;

  const [rootCauseDraft, setRootCauseDraft] = useState(() => details.rootCause ?? '');
  const [lessonsLearnedDraft, setLessonsLearnedDraft] = useState(
    () => details.lessonsLearned ?? '',
  );
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);

  useEffect(() => {
    setRootCauseDraft(details.rootCause ?? '');
    setLessonsLearnedDraft(details.lessonsLearned ?? '');
  }, [details.rootCause, details.lessonsLearned]);

  const deadlineMeta = details.deadlineStatus ? DEADLINE_STATUS_META[details.deadlineStatus] : null;
  const triggerLabel = details.trigger ? EVENT_TRIGGER_LABELS[details.trigger] : 'Not specified';

  async function handleSaveRootCauseAndLessons(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditNarrative) {
      return;
    }

    const cleanRootCause = rootCauseDraft.trim();
    const cleanLessons = lessonsLearnedDraft.trim();

    setErrorMessage(null);
    setNoticeMessage(null);
    setSaving(true);
    try {
      const updated = await apiClient.audits.update(audit.id, {
        objectiveDetails: {
          EVENT_DRIVEN: {
            rootCause: cleanRootCause.length > 0 ? cleanRootCause : null,
            lessonsLearned: cleanLessons.length > 0 ? cleanLessons : null,
          },
        },
      });
      onAuditEnvelopeUpdated(updated);
      setNoticeMessage('Saved event root cause and lessons learned.');
    } catch (err) {
      setErrorMessage(
        formatTriggerApiError(err, 'Unable to save root cause and lessons learned right now.'),
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <section
      aria-label="Event trigger, deadline, and root cause"
      data-testid="workspace-trigger-event-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Event trigger, deadline &amp; root cause
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Triggering incident or change context, completion deadline tracking, and root cause /
            lessons learned analysis (FR-101).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onOpenTimeline ? (
            <button
              type="button"
              data-testid="trigger-open-timeline-btn"
              onClick={onOpenTimeline}
              className="min-h-7 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Open timeline →
            </button>
          ) : null}
          <button
            type="button"
            data-testid="trigger-return-checklist-btn"
            onClick={onReturnToChecklist}
            className="min-h-7 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            ← Return to checklist
          </button>
        </div>
      </div>

      {/* Overdue warning callout (PLAN 5.11 Verify: overdue deadline shows a warning badge) */}
      {details.deadlineStatus === 'OVERDUE' ? (
        <div
          role="status"
          data-testid="trigger-overdue-warning"
          className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-950"
        >
          <p className="font-semibold">
            <span aria-hidden="true">⚠ </span>
            Completion deadline overdue ({details.deadline})
          </p>
          <p className="mt-0.5">
            This event-driven review has passed its target completion date. Complete remaining
            checks, record root cause findings, and publish or escalate promptly.
          </p>
        </div>
      ) : null}

      {/* Trigger & Deadline summary cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
          <p className="text-xs font-semibold tracking-wide text-slate-700 uppercase">Trigger</p>
          <p data-testid="trigger-type-value" className="mt-1 text-sm font-semibold text-slate-900">
            {triggerLabel}
          </p>
          {details.trigger ? (
            <code className="mt-1 inline-block rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-xs text-slate-800">
              {details.trigger}
            </code>
          ) : null}
        </div>

        <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
          <p className="text-xs font-semibold tracking-wide text-slate-700 uppercase">Event date</p>
          <p data-testid="trigger-date-value" className="mt-1 text-sm font-semibold text-slate-900">
            {details.triggerDate ?? 'Not specified'}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
          <p className="text-xs font-semibold tracking-wide text-slate-700 uppercase">
            Completion deadline
          </p>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <span
              data-testid="trigger-deadline-value"
              className="text-sm font-semibold text-slate-900"
            >
              {details.deadline ?? 'Not specified'}
            </span>
            {deadlineMeta && details.deadlineStatus ? (
              <span
                data-testid="trigger-deadline-status-badge"
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${deadlineMeta.className}`}
              >
                <span aria-hidden="true">{deadlineMeta.icon}</span>
                <span>{deadlineMeta.label}</span>
              </span>
            ) : null}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
          <p className="text-xs font-semibold tracking-wide text-slate-700 uppercase">
            Incident / change reference
          </p>
          <p
            data-testid="trigger-reference-value"
            className="mt-1 text-sm font-semibold text-slate-900"
          >
            {details.triggerReference ?? 'None'}
          </p>
        </div>
      </div>

      {/* Incident root-cause gate notice */}
      {details.requiresRootCause ? (
        <div
          data-testid="trigger-root-cause-gate-banner"
          className={`rounded-xl border px-4 py-3 text-xs ${
            details.rootCause
              ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
              : 'border-amber-300 bg-amber-50 text-amber-950'
          }`}
        >
          {details.rootCause ? (
            <p className="font-semibold">
              <span aria-hidden="true">✓ </span>
              Incident root cause recorded — publish gate satisfied.
            </p>
          ) : (
            <p className="font-semibold">
              <span aria-hidden="true">⚠ </span>
              Root cause required before publishing ({details.trigger} audits cannot publish without
              a documented root cause).
            </p>
          )}
        </div>
      ) : null}

      {errorMessage ? (
        <div
          role="alert"
          data-testid="trigger-event-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {noticeMessage ? (
        <div
          role="status"
          data-testid="trigger-event-notice"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-950"
        >
          {noticeMessage}
        </div>
      ) : null}

      {/* Root Cause & Lessons Learned Form / Read-only view */}
      {canEditNarrative ? (
        <form
          data-testid="event-root-cause-form"
          onSubmit={(event) => void handleSaveRootCauseAndLessons(event)}
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div>
            <label
              htmlFor="event-root-cause-input"
              className="block text-xs font-semibold text-slate-800"
            >
              Root cause {details.requiresRootCause ? '* (required to publish)' : '(optional)'}
            </label>
            <textarea
              id="event-root-cause-input"
              data-testid="event-root-cause-input"
              rows={3}
              value={rootCauseDraft}
              onChange={(event) => setRootCauseDraft(event.target.value)}
              placeholder="Document the technical and organizational root cause of the incident or triggering event."
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="event-lessons-learned-input"
              className="block text-xs font-semibold text-slate-800"
            >
              Lessons learned (optional)
            </label>
            <textarea
              id="event-lessons-learned-input"
              data-testid="event-lessons-learned-input"
              rows={3}
              value={lessonsLearnedDraft}
              onChange={(event) => setLessonsLearnedDraft(event.target.value)}
              placeholder="Capture systemic improvements, detection gaps closed, and preventive controls for future events."
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={saving}
              data-testid="event-save-root-cause-btn"
              className="min-h-7 rounded-lg bg-slate-900 px-4 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {saving ? 'Saving…' : 'Save root cause & lessons'}
            </button>
          </div>
        </form>
      ) : (
        <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs">
          <div>
            <h3 className="font-semibold text-slate-900">Root cause</h3>
            <p data-testid="event-root-cause-readonly" className="mt-1 text-slate-800">
              {details.rootCause ?? 'Not recorded yet.'}
            </p>
          </div>
          <div>
            <h3 className="font-semibold text-slate-900">Lessons learned</h3>
            <p data-testid="event-lessons-learned-readonly" className="mt-1 text-slate-800">
              {details.lessonsLearned ?? 'Not recorded yet.'}
            </p>
          </div>
        </div>
      )}
    </section>
  );
}
