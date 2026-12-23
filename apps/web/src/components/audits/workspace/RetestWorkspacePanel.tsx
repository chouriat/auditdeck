'use client';

import { useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditEvidenceResponse,
  type RetestItemResponse,
} from '@auditdeck/api-client';
import {
  EVIDENCE_FILE_INPUT_ACCEPT,
  formatEvidenceByteSize,
  isAuditEditableForRetest,
  MAX_EVIDENCE_SIZE_BYTES,
  RETEST_OUTCOME_LABELS,
  type AuditStatus,
  type Cvss4Severity,
  type RetestOutcome,
  type RiskLevel,
} from '@auditdeck/core';

export interface RetestItemDraft {
  readonly outcome: RetestOutcome;
  readonly notes: string;
  readonly evidenceIds: readonly string[];
}

export type RetestItemDraftChange = null | ((current: RetestItemDraft) => RetestItemDraft);

export function toSavedRetestItemDraft(
  item: Pick<RetestItemResponse, 'outcome' | 'notes' | 'evidenceIds'>,
): RetestItemDraft {
  return {
    outcome: item.outcome,
    notes: item.notes ?? '',
    evidenceIds: [...item.evidenceIds],
  };
}

export function isRetestItemDraftDirty(
  item: Pick<RetestItemResponse, 'outcome' | 'notes' | 'evidenceIds'>,
  draft: RetestItemDraft | undefined,
): boolean {
  if (!draft) {
    return false;
  }
  if (draft.outcome !== item.outcome) {
    return true;
  }
  if (draft.notes !== (item.notes ?? '')) {
    return true;
  }
  if (draft.evidenceIds.length !== item.evidenceIds.length) {
    return true;
  }
  const savedSet = new Set(item.evidenceIds);
  return draft.evidenceIds.some((id) => !savedSet.has(id));
}

export interface RetestWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly items: readonly RetestItemResponse[];
  readonly evidenceList: readonly AuditEvidenceResponse[];
  readonly canManageRetest: boolean;
  readonly canUploadEvidence: boolean;
  readonly draftsByItemId?: Readonly<Record<string, RetestItemDraft>> | undefined;
  readonly onDraftChange?: ((itemId: string, change: RetestItemDraftChange) => void) | undefined;
  readonly uploadingByItemId?: Readonly<Record<string, boolean>> | undefined;
  readonly onUploadingChange?: ((itemId: string, uploading: boolean) => void) | undefined;
  readonly onItemUpdated: (updated: RetestItemResponse) => void;
  readonly onEvidenceCreated: (evidence: AuditEvidenceResponse) => void;
  readonly onOpenChecklist: () => void;
}

const RETEST_OUTCOME_BUTTON_ORDER: readonly RetestOutcome[] = [
  'FIXED',
  'PARTIALLY_FIXED',
  'NOT_FIXED',
  'NOT_TESTED',
  'PENDING',
];

const RETEST_OUTCOME_BADGE_CLASS: Readonly<Record<RetestOutcome, string>> = {
  PENDING: 'border-amber-300 bg-amber-50 text-amber-950',
  FIXED: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  PARTIALLY_FIXED: 'border-amber-300 bg-amber-50 text-amber-950',
  NOT_FIXED: 'border-rose-300 bg-rose-50 text-rose-950',
  NOT_TESTED: 'border-slate-300 bg-slate-100 text-slate-800',
};

const RISK_LEVEL_META: Readonly<
  Record<RiskLevel, { readonly label: string; readonly className: string }>
> = {
  CRITICAL: {
    label: 'Critical',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  HIGH: {
    label: 'High',
    className: 'border-orange-300 bg-orange-50 text-orange-950',
  },
  MEDIUM: {
    label: 'Medium',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  LOW: {
    label: 'Low',
    className: 'border-slate-300 bg-slate-100 text-slate-800',
  },
};

const CVSS_SEVERITY_META: Readonly<
  Record<Cvss4Severity, { readonly label: string; readonly className: string }>
> = {
  CRITICAL: {
    label: 'Critical',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  HIGH: {
    label: 'High',
    className: 'border-orange-300 bg-orange-50 text-orange-950',
  },
  MEDIUM: {
    label: 'Medium',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  LOW: {
    label: 'Low',
    className: 'border-slate-300 bg-slate-100 text-slate-800',
  },
  NONE: {
    label: 'None',
    className: 'border-slate-300 bg-slate-100 text-slate-700',
  },
};

async function computeBrowserSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}

function formatUtcTimestamp(iso: string | null): string | null {
  if (!iso) {
    return null;
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  return `${parsed.toISOString().replace('T', ' ').slice(0, 16)} UTC`;
}

interface RetestItemCardProps {
  readonly auditId: string;
  readonly item: RetestItemResponse;
  readonly draft: RetestItemDraft | undefined;
  readonly isUploading: boolean;
  readonly evidenceList: readonly AuditEvidenceResponse[];
  readonly canEdit: boolean;
  readonly canUpload: boolean;
  readonly onDraftChange: (itemId: string, change: RetestItemDraftChange) => void;
  readonly onUploadingChange: (itemId: string, uploading: boolean) => void;
  readonly onItemUpdated: (updated: RetestItemResponse) => void;
  readonly onEvidenceCreated: (evidence: AuditEvidenceResponse) => void;
}

function RetestItemCard({
  auditId,
  item,
  draft,
  isUploading,
  evidenceList,
  canEdit,
  canUpload,
  onDraftChange,
  onUploadingChange,
  onItemUpdated,
  onEvidenceCreated,
}: RetestItemCardProps) {
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const effectiveDraft: RetestItemDraft = draft ?? toSavedRetestItemDraft(item);
  const draftOutcome = effectiveDraft.outcome;
  const draftNotes = effectiveDraft.notes;
  const draftEvidenceIds = effectiveDraft.evidenceIds;
  const hasUnsavedChanges = isRetestItemDraftDirty(item, draft);

  const snapshot = item.sourceSnapshot;
  const code = snapshot.code;
  const riskScore = snapshot.likelihood * snapshot.impact;
  const riskMeta = RISK_LEVEL_META[snapshot.riskLevel];
  const cvssMeta = snapshot.cvssSeverity ? CVSS_SEVERITY_META[snapshot.cvssSeverity] : null;
  const testedAtFormatted = formatUtcTimestamp(item.testedAt);

  function handleToggleEvidence(evidenceId: string, checked: boolean) {
    setSavedNotice(null);
    setErrorMessage(null);
    onDraftChange(item.id, (current) => ({
      ...current,
      evidenceIds: checked
        ? current.evidenceIds.includes(evidenceId)
          ? current.evidenceIds
          : [...current.evidenceIds, evidenceId]
        : current.evidenceIds.filter((id) => id !== evidenceId),
    }));
  }

  async function handleUploadEvidence(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canUpload) {
      return;
    }

    setErrorMessage(null);
    setSavedNotice(null);

    if (file.size === 0) {
      setErrorMessage('Evidence file must not be empty.');
      event.target.value = '';
      return;
    }
    if (file.size > MAX_EVIDENCE_SIZE_BYTES) {
      setErrorMessage('Evidence file exceeds the 25 MB limit.');
      event.target.value = '';
      return;
    }

    const targetItemId = item.id;
    onUploadingChange(targetItemId, true);
    try {
      const arrayBuffer = await file.arrayBuffer();
      const sha256 = await computeBrowserSha256Hex(arrayBuffer);

      const presigned = await apiClient.evidence.presign({
        auditId,
        fileName: file.name,
        ...(file.type.trim().length > 0 ? { contentType: file.type.trim() } : {}),
        size: file.size,
        sha256,
        internalOnly: false,
      });

      const putResponse = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: arrayBuffer,
      });
      if (!putResponse.ok) {
        throw new Error(`Upload failed with status ${putResponse.status}.`);
      }

      const { evidence: confirmed } = await apiClient.evidence.confirm({
        uploadToken: presigned.uploadToken,
        internalOnly: false,
      });

      onEvidenceCreated(confirmed);
      onDraftChange(targetItemId, (current) => ({
        ...current,
        evidenceIds: current.evidenceIds.includes(confirmed.id)
          ? current.evidenceIds
          : [...current.evidenceIds, confirmed.id],
      }));
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Unable to upload evidence right now.',
      );
    } finally {
      onUploadingChange(targetItemId, false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  }

  async function handleSaveResult(event: React.FormEvent) {
    event.preventDefault();
    if (!canEdit || saving) {
      return;
    }

    setErrorMessage(null);
    setSavedNotice(null);
    setSaving(true);

    try {
      const cleanNotes = draftNotes.trim();
      const { item: updated } = await apiClient.retestItems.update(item.id, {
        outcome: draftOutcome,
        notes: cleanNotes.length > 0 ? cleanNotes : null,
        evidenceIds: [...draftEvidenceIds],
      });
      onDraftChange(item.id, null);
      onItemUpdated(updated);
      setSavedNotice(
        `Saved ${RETEST_OUTCOME_LABELS[updated.outcome].toLowerCase()} result for ${code}.`,
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to save re-test result right now.',
      );
    } finally {
      setSaving(false);
    }
  }

  const notesInputId = `retest-notes-${item.id}`;
  const uploadInputId = `retest-upload-${item.id}`;

  return (
    <article
      data-testid={`retest-card-${code}`}
      className="min-w-0 space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-3.5">
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <code className="rounded border border-slate-300 bg-slate-100 px-2 py-0.5 font-mono text-xs font-semibold text-slate-900">
              {code}
            </code>
            <h3 className="break-words text-base font-semibold text-slate-900">{snapshot.title}</h3>
          </div>
          <p className="text-xs text-slate-700">
            {snapshot.sourceAuditTitle ? (
              <span>
                Source audit:{' '}
                <strong className="font-semibold text-slate-900">
                  {snapshot.sourceAuditTitle}
                </strong>
              </span>
            ) : null}
            {snapshot.affectedAsset ? (
              <span>
                {snapshot.sourceAuditTitle ? ' · ' : ''}
                Affected asset:{' '}
                <code className="break-all rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-xs text-slate-900">
                  {snapshot.affectedAsset}
                </code>
              </span>
            ) : null}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            data-testid={`retest-original-risk-${code}`}
            className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${riskMeta.className}`}
          >
            Original risk: {riskMeta.label} · {riskScore} ({snapshot.likelihood}×{snapshot.impact})
          </span>

          {snapshot.cvssScore !== null ? (
            <span
              data-testid={`retest-original-cvss-${code}`}
              className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                cvssMeta ? cvssMeta.className : 'border-slate-300 bg-slate-100 text-slate-800'
              }`}
            >
              CVSS {snapshot.cvssScore.toFixed(1)}
              {cvssMeta ? ` · ${cvssMeta.label}` : ''}
            </span>
          ) : null}

          <span
            data-testid={`retest-outcome-badge-${code}`}
            className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${RETEST_OUTCOME_BADGE_CLASS[item.outcome]}`}
          >
            {RETEST_OUTCOME_LABELS[item.outcome]}
          </span>

          {hasUnsavedChanges ? (
            <span
              data-testid={`retest-unsaved-badge-${code}`}
              className="inline-flex items-center rounded-full border border-amber-300 bg-amber-50 px-2.5 py-0.5 text-xs font-semibold text-amber-950"
            >
              Unsaved changes
            </span>
          ) : null}
        </div>
      </div>

      {snapshot.cvssVector ? (
        <p className="text-xs text-slate-700">
          Original CVSS vector:{' '}
          <code className="break-all rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-xs text-slate-900">
            {snapshot.cvssVector}
          </code>
        </p>
      ) : null}

      <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5">
        <p className="text-xs font-semibold text-slate-800">Original remediation advice</p>
        <p
          data-testid={`retest-remediation-${code}`}
          className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-slate-800"
        >
          {snapshot.remediation && snapshot.remediation.trim().length > 0
            ? snapshot.remediation
            : 'No remediation guidance was recorded on the original finding.'}
        </p>
      </div>

      <form onSubmit={(event) => void handleSaveResult(event)} className="space-y-3.5">
        <div>
          <span className="block text-xs font-semibold text-slate-800">Re-test outcome</span>
          <div
            role="group"
            aria-label={`Re-test outcome for ${code}`}
            className="mt-1.5 flex flex-wrap gap-2"
          >
            {RETEST_OUTCOME_BUTTON_ORDER.map((outcomeOption) => {
              const isSelected = draftOutcome === outcomeOption;
              return (
                <button
                  key={outcomeOption}
                  type="button"
                  disabled={!canEdit || saving}
                  aria-pressed={isSelected}
                  data-testid={`retest-outcome-btn-${code}-${outcomeOption}`}
                  onClick={() => {
                    onDraftChange(item.id, (current) => ({ ...current, outcome: outcomeOption }));
                    setSavedNotice(null);
                    setErrorMessage(null);
                  }}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60 ${
                    isSelected
                      ? 'border-ink bg-ink text-white'
                      : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
                  }`}
                >
                  {RETEST_OUTCOME_LABELS[outcomeOption]}
                </button>
              );
            })}
          </div>
        </div>

        <div>
          <label htmlFor={notesInputId} className="block text-xs font-semibold text-slate-800">
            Verification notes
          </label>
          <p className="mt-0.5 text-xs text-slate-700">
            Required for Partially fixed, Not fixed, and Not tested. Fixed items require notes or at
            least one linked evidence file.
          </p>
          <textarea
            id={notesInputId}
            data-testid={`retest-notes-input-${code}`}
            rows={3}
            disabled={!canEdit || saving}
            value={draftNotes}
            onChange={(event) => {
              const nextNotes = event.target.value;
              onDraftChange(item.id, (current) => ({ ...current, notes: nextNotes }));
              setSavedNotice(null);
              setErrorMessage(null);
            }}
            placeholder="Describe how the fix was verified or what remains vulnerable."
            className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
          />
        </div>

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-800">
              Linked re-test evidence ({draftEvidenceIds.length})
            </span>

            {canUpload ? (
              <div>
                <input
                  ref={fileInputRef}
                  id={uploadInputId}
                  type="file"
                  accept={EVIDENCE_FILE_INPUT_ACCEPT}
                  disabled={isUploading || saving}
                  data-testid={`retest-upload-input-${code}`}
                  onChange={(event) => void handleUploadEvidence(event)}
                  className="sr-only"
                />
                <label
                  htmlFor={uploadInputId}
                  className="inline-flex cursor-pointer items-center rounded-lg border border-slate-300 bg-slate-50 px-3 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100"
                >
                  {isUploading ? 'Uploading…' : 'Upload evidence file'}
                </label>
              </div>
            ) : null}
          </div>

          {evidenceList.length === 0 ? (
            <p className="text-xs text-slate-700">
              No evidence files uploaded on this re-test audit yet.
            </p>
          ) : (
            <div className="grid gap-1.5 sm:grid-cols-2">
              {evidenceList.map((ev) => {
                const checked = draftEvidenceIds.includes(ev.id);
                const checkboxId = `retest-ev-${item.id}-${ev.id}`;
                return (
                  <label
                    key={ev.id}
                    htmlFor={checkboxId}
                    className="flex min-w-0 cursor-pointer items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 hover:bg-slate-100"
                  >
                    <input
                      id={checkboxId}
                      type="checkbox"
                      checked={checked}
                      disabled={!canEdit || saving}
                      data-testid={`retest-evidence-checkbox-${code}-${ev.id}`}
                      onChange={(event) => handleToggleEvidence(ev.id, event.target.checked)}
                    />
                    <span className="min-w-0 flex-1 truncate font-medium">{ev.fileName}</span>
                    <span className="text-slate-600">{formatEvidenceByteSize(ev.size)}</span>
                  </label>
                );
              })}
            </div>
          )}
        </div>

        {errorMessage ? (
          <p
            role="alert"
            data-testid={`retest-error-${code}`}
            className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-950"
          >
            {errorMessage}
          </p>
        ) : null}

        {savedNotice ? (
          <p
            role="status"
            data-testid={`retest-saved-${code}`}
            className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-xs font-medium text-emerald-950"
          >
            {savedNotice}
          </p>
        ) : null}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3">
          <div className="text-xs text-slate-700">
            {item.testedBy && testedAtFormatted ? (
              <span data-testid={`retest-tested-meta-${code}`}>
                Tested by{' '}
                <strong className="font-semibold text-slate-900">{item.testedBy.name}</strong> ·{' '}
                {testedAtFormatted}
              </span>
            ) : (
              <span>No outcome recorded yet</span>
            )}
            {item.appliedAt ? (
              <span className="ml-2 rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-semibold text-emerald-950">
                Applied to original finding
              </span>
            ) : null}
          </div>

          {canEdit ? (
            <button
              type="submit"
              disabled={saving || isUploading}
              data-testid={`retest-save-btn-${code}`}
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {saving ? 'Saving…' : 'Save result'}
            </button>
          ) : null}
        </div>
      </form>
    </article>
  );
}

export function RetestWorkspacePanel({
  auditId,
  auditStatus,
  items,
  evidenceList,
  canManageRetest,
  canUploadEvidence,
  draftsByItemId,
  onDraftChange,
  uploadingByItemId,
  onUploadingChange,
  onItemUpdated,
  onEvidenceCreated,
  onOpenChecklist,
}: RetestWorkspacePanelProps) {
  const [internalDraftsById, setInternalDraftsById] = useState<
    Readonly<Record<string, RetestItemDraft>>
  >({});
  const [internalUploadingById, setInternalUploadingById] = useState<
    Readonly<Record<string, boolean>>
  >({});
  const itemsRef = useRef(items);
  itemsRef.current = items;

  const activeDraftsById = draftsByItemId ?? internalDraftsById;
  const activeUploadingById = uploadingByItemId ?? internalUploadingById;

  function handleCardDraftChange(itemId: string, change: RetestItemDraftChange) {
    if (onDraftChange) {
      onDraftChange(itemId, change);
      return;
    }
    setInternalDraftsById((prev) => {
      if (change === null) {
        if (!Object.hasOwn(prev, itemId)) {
          return prev;
        }
        const copy = { ...prev };
        delete copy[itemId];
        return copy;
      }
      const savedItem = itemsRef.current.find((entry) => entry.id === itemId);
      const baseDraft: RetestItemDraft =
        prev[itemId] ??
        (savedItem
          ? toSavedRetestItemDraft(savedItem)
          : { outcome: 'PENDING', notes: '', evidenceIds: [] });
      const nextDraft = change(baseDraft);
      if (savedItem && !isRetestItemDraftDirty(savedItem, nextDraft)) {
        if (!Object.hasOwn(prev, itemId)) {
          return prev;
        }
        const copy = { ...prev };
        delete copy[itemId];
        return copy;
      }
      return {
        ...prev,
        [itemId]: nextDraft,
      };
    });
  }

  function handleCardUploadingChange(itemId: string, uploading: boolean) {
    if (onUploadingChange) {
      onUploadingChange(itemId, uploading);
      return;
    }
    setInternalUploadingById((prev) => {
      if (!uploading) {
        if (!Object.hasOwn(prev, itemId)) {
          return prev;
        }
        const copy = { ...prev };
        delete copy[itemId];
        return copy;
      }
      return {
        ...prev,
        [itemId]: true,
      };
    });
  }

  const completedCount = items.filter((item) => item.outcome !== 'PENDING').length;
  const totalCount = items.length;
  const percent = totalCount === 0 ? 0 : Math.round((completedCount / totalCount) * 100);
  const isEditableStatus = isAuditEditableForRetest(auditStatus);
  const canEdit = canManageRetest && isEditableStatus;
  const canUpload = canUploadEvidence && isEditableStatus;

  return (
    <section
      aria-label="Re-test findings"
      data-testid="workspace-top-view-retest"
      className="min-w-0 space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-5 shadow-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-lg font-semibold text-slate-900">Re-test verification</h2>
            <span
              data-testid="retest-progress-summary"
              className="inline-flex items-center rounded-full border border-slate-300 bg-slate-100 px-3 py-0.5 text-xs font-semibold text-slate-900"
            >
              {completedCount} of {totalCount} re-tested
            </span>
          </div>
          <p className="text-xs text-slate-700">
            Verify each open or remediated finding carried forward from the source audit before
            publishing this re-test report.
          </p>
        </div>

        <button
          type="button"
          data-testid="retest-open-checklist-btn"
          onClick={onOpenChecklist}
          className="rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          Open checklist
        </button>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white px-4 py-3">
        <div className="flex items-center justify-between text-xs font-semibold text-slate-800">
          <span>Completion</span>
          <span>{percent}%</span>
        </div>
        <div
          role="progressbar"
          aria-label="Re-test completion progress"
          aria-valuenow={completedCount}
          aria-valuemin={0}
          aria-valuemax={totalCount}
          className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-200"
        >
          <div className="h-full bg-brand" style={{ width: `${percent}%` }} />
        </div>
      </div>

      {auditStatus === 'DRAFT' ? (
        <div
          data-testid="retest-draft-notice"
          className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs font-medium text-amber-950"
        >
          Start the audit before recording re-test outcomes. Complete any required rules of
          engagement signature and start the audit from the header above.
        </div>
      ) : null}

      <div className="space-y-4">
        {items.map((item) => (
          <RetestItemCard
            key={item.id}
            auditId={auditId}
            item={item}
            draft={activeDraftsById[item.id]}
            isUploading={activeUploadingById[item.id] === true}
            evidenceList={evidenceList}
            canEdit={canEdit}
            canUpload={canUpload}
            onDraftChange={handleCardDraftChange}
            onUploadingChange={handleCardUploadingChange}
            onItemUpdated={onItemUpdated}
            onEvidenceCreated={onEvidenceCreated}
          />
        ))}
      </div>
    </section>
  );
}
