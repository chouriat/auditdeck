'use client';

import { useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditEvidenceResponse,
  type TimelineEntryResponse,
} from '@auditdeck/api-client';
import {
  EVIDENCE_FILE_INPUT_ACCEPT,
  formatEvidenceByteSize,
  isAuditChecklistEditable,
  MAX_EVIDENCE_SIZE_BYTES,
  type AuditStatus,
} from '@auditdeck/core';

export interface TimelineWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly entries: readonly TimelineEntryResponse[];
  readonly evidenceList: readonly AuditEvidenceResponse[];
  readonly canManageTimeline: boolean;
  readonly canUploadEvidence: boolean;
  readonly onEntriesChange: (nextEntries: readonly TimelineEntryResponse[]) => void;
  readonly onEvidenceCreated: (evidence: AuditEvidenceResponse) => void;
  readonly onOpenTriggerPanel?: (() => void) | undefined;
  readonly onReturnToChecklist: () => void;
}

async function computeBrowserSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}

function formatTimelineApiError(err: unknown, fallback: string): string {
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

function toLocalDateTimeInputValue(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return '';
  }
  return parsed.toISOString().slice(0, 16);
}

function toIsoFromDateTimeInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  // Treat YYYY-MM-DDTHH:mm without offset as UTC so timeline entries are deterministic across browsers
  const normalized = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(trimmed)
    ? `${trimmed}:00.000Z`
    : trimmed;
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  return parsed.toISOString();
}

export function TimelineWorkspacePanel({
  auditId,
  auditStatus,
  entries,
  evidenceList,
  canManageTimeline,
  canUploadEvidence,
  onEntriesChange,
  onEvidenceCreated,
  onOpenTriggerPanel,
  onReturnToChecklist,
}: TimelineWorkspacePanelProps) {
  const isEditable = isAuditChecklistEditable(auditStatus);
  const canEdit = canManageTimeline && isEditable;
  const canUpload = canUploadEvidence && isEditable;

  const [editingEntryId, setEditingEntryId] = useState<string | null>(null);
  const [atInput, setAtInput] = useState(() => new Date().toISOString().slice(0, 16));
  const [description, setDescription] = useState('');
  const [source, setSource] = useState('');
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState<readonly string[]>([]);

  const [uploadingEvidence, setUploadingEvidence] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  function resetForm() {
    setEditingEntryId(null);
    setAtInput(new Date().toISOString().slice(0, 16));
    setDescription('');
    setSource('');
    setSelectedEvidenceIds([]);
  }

  function startEditEntry(entry: TimelineEntryResponse) {
    setEditingEntryId(entry.id);
    setAtInput(toLocalDateTimeInputValue(entry.at));
    setDescription(entry.description);
    setSource(entry.source ?? '');
    setSelectedEvidenceIds(entry.evidenceIds);
    setErrorMessage(null);
    setNoticeMessage(null);
  }

  function toggleEvidenceSelection(evidenceId: string, checked: boolean) {
    setSelectedEvidenceIds((prev) =>
      checked ? [...new Set([...prev, evidenceId])] : prev.filter((id) => id !== evidenceId),
    );
  }

  async function handleUploadTimelineEvidence(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canUpload) {
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    if (file.size === 0 || file.size > MAX_EVIDENCE_SIZE_BYTES) {
      setErrorMessage(
        `Evidence file must be between 1 byte and ${formatEvidenceByteSize(MAX_EVIDENCE_SIZE_BYTES)}.`,
      );
      event.target.value = '';
      return;
    }

    setUploadingEvidence(true);
    try {
      const buffer = await file.arrayBuffer();
      const sha256 = await computeBrowserSha256Hex(buffer);
      const presigned = await apiClient.evidence.presign({
        auditId,
        fileName: file.name,
        ...(file.type.trim().length > 0 ? { contentType: file.type.trim() } : {}),
        size: file.size,
        sha256,
        internalOnly: false,
      });

      const putRes = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: buffer,
      });
      if (!putRes.ok) {
        throw new Error(`Storage upload failed (status ${putRes.status}).`);
      }

      const confirmed = await apiClient.evidence.confirm({
        uploadToken: presigned.uploadToken,
        internalOnly: false,
      });
      onEvidenceCreated(confirmed.evidence);
      setSelectedEvidenceIds((prev) => [...new Set([...prev, confirmed.evidence.id])]);
      setNoticeMessage(
        `Uploaded evidence "${confirmed.evidence.fileName}" and attached it to the timeline draft.`,
      );
    } catch (err) {
      setErrorMessage(formatTimelineApiError(err, 'Unable to upload timeline evidence right now.'));
    } finally {
      setUploadingEvidence(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEdit) {
      return;
    }

    const isoAt = toIsoFromDateTimeInput(atInput);
    if (!isoAt) {
      setErrorMessage('Provide a valid UTC date and time for the timeline event.');
      return;
    }

    const cleanDescription = description.trim();
    if (cleanDescription.length === 0) {
      setErrorMessage('Timeline event description is required.');
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    setSubmitting(true);
    try {
      if (editingEntryId === null) {
        const created = await apiClient.audits.createTimelineEntry(auditId, {
          at: isoAt,
          description: cleanDescription,
          source: source.trim().length > 0 ? source.trim() : null,
          evidenceIds: [...selectedEvidenceIds],
        });
        onEntriesChange(created.entries);
        resetForm();
        setNoticeMessage('Added timeline entry in chronological order.');
      } else {
        const updated = await apiClient.timeline.update(editingEntryId, {
          at: isoAt,
          description: cleanDescription,
          source: source.trim().length > 0 ? source.trim() : null,
          evidenceIds: [...selectedEvidenceIds],
        });
        onEntriesChange(updated.entries);
        resetForm();
        setNoticeMessage('Updated timeline entry.');
      }
    } catch (err) {
      setErrorMessage(formatTimelineApiError(err, 'Unable to save timeline entry right now.'));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDelete(entry: TimelineEntryResponse) {
    if (!canEdit || deletingId !== null) {
      return;
    }
    setErrorMessage(null);
    setNoticeMessage(null);
    setDeletingId(entry.id);
    try {
      const removed = await apiClient.timeline.delete(entry.id);
      onEntriesChange(removed.entries);
      if (editingEntryId === entry.id) {
        resetForm();
      }
      setNoticeMessage('Deleted timeline entry.');
    } catch (err) {
      setErrorMessage(formatTimelineApiError(err, 'Unable to delete timeline entry right now.'));
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <section
      aria-label="Event and incident timeline"
      data-testid="workspace-timeline-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Event &amp; incident timeline ({entries.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Chronological sequence of detections, actions, and observations linked to supporting
            audit evidence (FR-101).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onOpenTriggerPanel ? (
            <button
              type="button"
              data-testid="timeline-open-trigger-btn"
              onClick={onOpenTriggerPanel}
              className="min-h-7 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              ← Trigger &amp; root cause
            </button>
          ) : null}
          <button
            type="button"
            data-testid="timeline-return-checklist-btn"
            onClick={onReturnToChecklist}
            className="min-h-7 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            ← Return to checklist
          </button>
        </div>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          data-testid="timeline-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {noticeMessage ? (
        <div
          role="status"
          data-testid="timeline-notice"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-950"
        >
          {noticeMessage}
        </div>
      ) : null}

      {canEdit ? (
        <form
          data-testid="timeline-entry-form"
          onSubmit={(event) => void handleSubmit(event)}
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              {editingEntryId === null ? 'Add chronological timeline entry' : 'Edit timeline entry'}
            </h3>
            {editingEntryId !== null ? (
              <button
                type="button"
                data-testid="timeline-cancel-edit-btn"
                onClick={resetForm}
                className="min-h-7 rounded-lg border border-slate-300 bg-white px-3 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel edit
              </button>
            ) : null}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="timeline-at-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Timestamp (UTC) *
              </label>
              <input
                id="timeline-at-input"
                data-testid="timeline-at-input"
                type="datetime-local"
                required
                value={atInput}
                onChange={(event) => setAtInput(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="timeline-source-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Source / telemetry system
              </label>
              <input
                id="timeline-source-input"
                data-testid="timeline-source-input"
                type="text"
                value={source}
                onChange={(event) => setSource(event.target.value)}
                placeholder="e.g. CloudTrail, SIEM Alert, PagerDuty"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="timeline-description-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Event description *
              </label>
              <textarea
                id="timeline-description-input"
                data-testid="timeline-description-input"
                rows={2}
                required
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                placeholder="Describe what occurred at this timestamp and how it was observed."
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>

          {/* Evidence linking & inline upload */}
          <div className="space-y-2 rounded-xl border border-slate-200 bg-white p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800">
                Supporting evidence ({selectedEvidenceIds.length} attached)
              </span>
              {canUpload ? (
                <div>
                  <label
                    htmlFor="timeline-upload-evidence-input"
                    className="inline-flex min-h-7 cursor-pointer items-center rounded-lg border border-slate-300 bg-slate-50 px-3 py-1 text-xs font-semibold text-slate-900 hover:bg-slate-100"
                  >
                    {uploadingEvidence ? 'Uploading…' : '+ Upload evidence file'}
                  </label>
                  <input
                    ref={fileInputRef}
                    id="timeline-upload-evidence-input"
                    data-testid="timeline-upload-evidence-input"
                    type="file"
                    accept={EVIDENCE_FILE_INPUT_ACCEPT}
                    disabled={uploadingEvidence}
                    onChange={(event) => void handleUploadTimelineEvidence(event)}
                    className="sr-only"
                  />
                </div>
              ) : null}
            </div>

            {evidenceList.length === 0 ? (
              <p className="text-xs text-slate-700">
                No evidence uploaded to this audit yet. Upload log extracts or screenshots above to
                link them to timeline entries.
              </p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {evidenceList.map((ev) => {
                  const checked = selectedEvidenceIds.includes(ev.id);
                  return (
                    <label
                      key={ev.id}
                      htmlFor={`timeline-ev-cb-${ev.id}`}
                      className="inline-flex min-h-7 cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1 text-xs text-slate-900 hover:bg-slate-100"
                    >
                      <input
                        id={`timeline-ev-cb-${ev.id}`}
                        data-testid={`timeline-evidence-checkbox-${ev.id}`}
                        type="checkbox"
                        checked={checked}
                        onChange={(event) => toggleEvidenceSelection(ev.id, event.target.checked)}
                      />
                      <span>{ev.fileName}</span>
                    </label>
                  );
                })}
              </div>
            )}
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={submitting || uploadingEvidence}
              data-testid="timeline-submit-btn"
              className="min-h-7 rounded-lg bg-slate-900 px-4 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {submitting
                ? 'Saving…'
                : editingEntryId === null
                  ? 'Add timeline entry'
                  : 'Save timeline entry'}
            </button>
          </div>
        </form>
      ) : null}

      {entries.length === 0 ? (
        <div
          data-testid="timeline-empty-state"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center text-sm text-slate-700"
        >
          No timeline entries recorded yet. Add chronological timestamps, descriptions, and evidence
          above.
        </div>
      ) : (
        <ol data-testid="timeline-entries-list" className="space-y-3">
          {entries.map((entry, idx) => (
            <li
              key={entry.id}
              data-testid={`timeline-entry-row-${idx}`}
              className="rounded-xl border border-slate-200 bg-slate-50 p-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <code className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono font-semibold text-slate-900">
                      {entry.at}
                    </code>
                    {entry.source ? (
                      <span className="rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 font-semibold text-indigo-950">
                        {entry.source}
                      </span>
                    ) : null}
                  </div>
                  <p className="text-sm text-slate-900">{entry.description}</p>

                  {entry.evidence.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1.5 pt-1 text-xs">
                      <span className="font-semibold text-slate-700">Evidence:</span>
                      {entry.evidence.map((ev) => (
                        <span
                          key={ev.id}
                          className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-medium text-emerald-950"
                        >
                          {ev.fileName}
                        </span>
                      ))}
                    </div>
                  ) : null}
                </div>

                {canEdit ? (
                  <div className="inline-flex items-center gap-1.5">
                    <button
                      type="button"
                      data-testid={`timeline-edit-btn-${entry.id}`}
                      onClick={() => startEditEntry(entry)}
                      className="min-h-7 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      disabled={deletingId === entry.id}
                      data-testid={`timeline-delete-btn-${entry.id}`}
                      onClick={() => void handleDelete(entry)}
                      className="min-h-7 rounded-md border border-rose-300 bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      {deletingId === entry.id ? 'Removing…' : 'Delete'}
                    </button>
                  </div>
                ) : null}
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
