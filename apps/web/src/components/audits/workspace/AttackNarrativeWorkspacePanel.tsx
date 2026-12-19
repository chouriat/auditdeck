'use client';

import { useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AttackStepResponse,
  type AuditEvidenceResponse,
  type AuditFindingResponse,
} from '@auditdeck/api-client';
import {
  EVIDENCE_FILE_INPUT_ACCEPT,
  formatEvidenceByteSize,
  MAX_EVIDENCE_SIZE_BYTES,
  type AuditStatus,
} from '@auditdeck/core';

import { SEVERITY_BADGE_META } from '../../templates/template-labels';

export interface AttackNarrativeWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly steps: readonly AttackStepResponse[];
  readonly findings: readonly AuditFindingResponse[];
  readonly evidenceList: readonly AuditEvidenceResponse[];
  readonly isEditableAudit: boolean;
  readonly canManageAttackSteps: boolean;
  readonly canManageEvidence: boolean;
  readonly onStepsChange: (nextSteps: readonly AttackStepResponse[]) => void;
  readonly onEvidenceCreated: (evidence: AuditEvidenceResponse) => void;
  readonly onJumpToFinding: (findingId: string) => void;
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

function toDatetimeLocalValue(iso: string | null): string {
  if (!iso) {
    return '';
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return '';
  }
  return parsed.toISOString().slice(0, 16);
}

function toIsoFromDatetimeInput(raw: string): string | null {
  const clean = raw.trim();
  if (clean.length === 0) {
    return null;
  }
  const parsed = new Date(clean);
  if (Number.isNaN(parsed.getTime())) {
    return clean;
  }
  return parsed.toISOString();
}

function formatStepTimestamp(iso: string | null): string | null {
  if (!iso) {
    return null;
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return `${parsed.toISOString().replace('T', ' ').slice(0, 16)} UTC`;
}

export function AttackNarrativeWorkspacePanel({
  auditId,
  auditStatus,
  steps,
  findings,
  evidenceList,
  isEditableAudit,
  canManageAttackSteps,
  canManageEvidence,
  onStepsChange,
  onEvidenceCreated,
  onJumpToFinding,
  onReturnToChecklist,
}: AttackNarrativeWorkspacePanelProps) {
  const [editingStepId, setEditingStepId] = useState<string | null>(null);
  const [description, setDescription] = useState('');
  const [atText, setAtText] = useState('');
  const [selectedFindingIds, setSelectedFindingIds] = useState<readonly string[]>([]);
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState<readonly string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [uploadingEvidence, setUploadingEvidence] = useState(false);
  const [busyStepId, setBusyStepId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const canEdit = canManageAttackSteps && isEditableAudit;
  const canUpload = canManageEvidence && isEditableAudit;

  function resetForm() {
    setEditingStepId(null);
    setDescription('');
    setAtText('');
    setSelectedFindingIds([]);
    setSelectedEvidenceIds([]);
  }

  function startEditStep(step: AttackStepResponse) {
    setEditingStepId(step.id);
    setDescription(step.description);
    setAtText(toDatetimeLocalValue(step.at));
    setSelectedFindingIds([...step.findingIds]);
    setSelectedEvidenceIds([...step.evidenceIds]);
    setErrorMessage(null);
    setNoticeMessage(null);
  }

  function handleToggleFinding(findingId: string, checked: boolean) {
    setSelectedFindingIds((prev) => {
      if (checked) {
        return prev.includes(findingId) ? prev : [...prev, findingId];
      }
      return prev.filter((id) => id !== findingId);
    });
  }

  function handleToggleEvidence(evidenceId: string, checked: boolean) {
    setSelectedEvidenceIds((prev) => {
      if (checked) {
        return prev.includes(evidenceId) ? prev : [...prev, evidenceId];
      }
      return prev.filter((id) => id !== evidenceId);
    });
  }

  async function handleUploadStepEvidence(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canUpload) {
      return;
    }

    setErrorMessage(null);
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

      const putResponse = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: buffer,
      });
      if (!putResponse.ok) {
        throw new Error(`Storage upload failed (status ${putResponse.status}).`);
      }

      const confirmed = await apiClient.evidence.confirm({
        uploadToken: presigned.uploadToken,
        internalOnly: false,
      });
      onEvidenceCreated(confirmed.evidence);
      setSelectedEvidenceIds((prev) =>
        prev.includes(confirmed.evidence.id) ? prev : [...prev, confirmed.evidence.id],
      );
      setNoticeMessage(`Uploaded and linked "${confirmed.evidence.fileName}".`);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Unable to upload step evidence right now.',
      );
    } finally {
      setUploadingEvidence(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  }

  async function handleSubmitStep(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEdit) {
      return;
    }

    const cleanDescription = description.trim();
    if (cleanDescription.length === 0) {
      setErrorMessage('Attack step description is required.');
      return;
    }

    const isoAt = toIsoFromDatetimeInput(atText);
    setErrorMessage(null);
    setNoticeMessage(null);
    setSubmitting(true);

    try {
      if (editingStepId === null) {
        const created = await apiClient.audits.createAttackStep(auditId, {
          description: cleanDescription,
          at: isoAt,
          findingIds: [...selectedFindingIds],
          evidenceIds: [...selectedEvidenceIds],
        });
        onStepsChange(created.steps);
        resetForm();
        setNoticeMessage(`Added attack narrative step #${created.step.order}.`);
      } else {
        const updated = await apiClient.attackSteps.update(editingStepId, {
          description: cleanDescription,
          at: isoAt,
          findingIds: [...selectedFindingIds],
          evidenceIds: [...selectedEvidenceIds],
        });
        onStepsChange(updated.steps);
        resetForm();
        setNoticeMessage(`Updated attack narrative step #${updated.step.order}.`);
      }
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to save attack narrative step right now.',
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleMoveStep(step: AttackStepResponse, direction: 'up' | 'down') {
    if (!canEdit || busyStepId !== null) {
      return;
    }
    const targetOrder = direction === 'up' ? step.order - 1 : step.order + 1;
    if (targetOrder < 1 || targetOrder > steps.length) {
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    setBusyStepId(step.id);
    try {
      const updated = await apiClient.attackSteps.update(step.id, {
        order: targetOrder,
      });
      onStepsChange(updated.steps);
      setNoticeMessage(`Moved step to #${updated.step.order}.`);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to reorder attack narrative step.',
      );
    } finally {
      setBusyStepId(null);
    }
  }

  async function handleDeleteStep(step: AttackStepResponse) {
    if (!canEdit || busyStepId !== null) {
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    setBusyStepId(step.id);
    try {
      const deleted = await apiClient.attackSteps.delete(step.id);
      onStepsChange(deleted.steps);
      if (editingStepId === step.id) {
        resetForm();
      }
      setNoticeMessage(`Removed step #${step.order}.`);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to remove attack narrative step.',
      );
    } finally {
      setBusyStepId(null);
    }
  }

  return (
    <section
      aria-label="Attack narrative"
      data-testid="workspace-attack-narrative-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Attack narrative ({steps.length} {steps.length === 1 ? 'step' : 'steps'})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Ordered exploitation chain showing how vulnerabilities, misconfigurations, and evidence
            chained together from initial entry to objective impact.
          </p>
        </div>

        <button
          type="button"
          onClick={onReturnToChecklist}
          className="min-h-8 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          ← Return to checklist
        </button>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          data-testid="attack-narrative-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {noticeMessage ? (
        <div
          role="status"
          data-testid="attack-narrative-notice"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-950"
        >
          {noticeMessage}
        </div>
      ) : null}

      {canEdit ? (
        <form
          data-testid="attack-step-form"
          onSubmit={(event) => void handleSubmitStep(event)}
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              {editingStepId === null
                ? `Add step #${steps.length + 1}`
                : 'Edit attack narrative step'}
            </h3>
            {editingStepId !== null ? (
              <button
                type="button"
                onClick={resetForm}
                className="min-h-7 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel edit
              </button>
            ) : null}
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label
                htmlFor="attack-step-description"
                className="block text-xs font-semibold text-slate-800"
              >
                Step description <span className="text-rose-700">*</span>
              </label>
              <textarea
                id="attack-step-description"
                data-testid="attack-step-description-input"
                rows={3}
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                placeholder="Describe the action taken, exploitation technique, and pivot or impact…"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="attack-step-at"
                className="block text-xs font-semibold text-slate-800"
              >
                Timestamp (UTC, optional)
              </label>
              <input
                id="attack-step-at"
                data-testid="attack-step-at-input"
                type="datetime-local"
                value={atText}
                onChange={(event) => setAtText(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <fieldset className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
              <legend className="px-1 text-xs font-semibold text-slate-800">
                Linked findings ({selectedFindingIds.length})
              </legend>
              {findings.length === 0 ? (
                <p className="text-xs text-slate-600">No findings recorded on this audit yet.</p>
              ) : (
                <div
                  role="region"
                  aria-label="Selectable findings for attack step"
                  tabIndex={0}
                  className="max-h-36 space-y-1.5 overflow-y-auto pr-1"
                >
                  {findings.map((finding) => {
                    const checked = selectedFindingIds.includes(finding.id);
                    return (
                      <label
                        key={finding.id}
                        className="flex min-h-7 cursor-pointer items-center gap-2 rounded-md px-1.5 py-1 text-xs text-slate-800 hover:bg-slate-50"
                      >
                        <input
                          type="checkbox"
                          data-testid={`attack-step-finding-checkbox-${finding.code}`}
                          checked={checked}
                          onChange={(event) =>
                            handleToggleFinding(finding.id, event.target.checked)
                          }
                          className="h-4 w-4 rounded border-slate-300"
                        />
                        <span className="font-mono font-semibold text-slate-900">
                          {finding.code}
                        </span>
                        <span className="truncate">{finding.title}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </fieldset>

            <fieldset className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
              <legend className="px-1 text-xs font-semibold text-slate-800">
                Linked evidence ({selectedEvidenceIds.length})
              </legend>
              {canUpload ? (
                <div>
                  <label
                    htmlFor="attack-step-evidence-upload"
                    className="block text-[11px] font-medium text-slate-700"
                  >
                    Upload new step evidence
                  </label>
                  <input
                    ref={fileInputRef}
                    id="attack-step-evidence-upload"
                    data-testid="attack-step-evidence-upload-input"
                    type="file"
                    accept={EVIDENCE_FILE_INPUT_ACCEPT}
                    disabled={uploadingEvidence}
                    onChange={(event) => void handleUploadStepEvidence(event)}
                    className="mt-1 block w-full text-xs text-slate-700 file:mr-2 file:min-h-7 file:rounded-md file:border file:border-slate-300 file:bg-slate-50 file:px-2.5 file:py-1 file:text-xs file:font-semibold file:text-slate-800 hover:file:bg-slate-100"
                  />
                </div>
              ) : null}
              {evidenceList.length === 0 ? (
                <p className="text-xs text-slate-600">No evidence uploaded on this audit yet.</p>
              ) : (
                <div
                  role="region"
                  aria-label="Selectable evidence for attack step"
                  tabIndex={0}
                  className="max-h-32 space-y-1.5 overflow-y-auto pr-1"
                >
                  {evidenceList.map((ev) => {
                    const checked = selectedEvidenceIds.includes(ev.id);
                    return (
                      <label
                        key={ev.id}
                        className="flex min-h-7 cursor-pointer items-center gap-2 rounded-md px-1.5 py-1 text-xs text-slate-800 hover:bg-slate-50"
                      >
                        <input
                          type="checkbox"
                          data-testid={`attack-step-evidence-checkbox-${ev.id}`}
                          checked={checked}
                          onChange={(event) => handleToggleEvidence(ev.id, event.target.checked)}
                          className="h-4 w-4 rounded border-slate-300"
                        />
                        <span className="truncate font-medium text-slate-900">{ev.fileName}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </fieldset>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              data-testid="attack-step-submit-btn"
              disabled={submitting || uploadingEvidence}
              className="min-h-9 rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {submitting
                ? 'Saving…'
                : editingStepId === null
                  ? 'Add attack step'
                  : 'Save step changes'}
            </button>
          </div>
        </form>
      ) : (
        <p className="text-xs text-slate-600">
          {isEditableAudit
            ? 'Only assigned auditors, Lead Auditors, or Owners can edit the attack narrative.'
            : `Attack narrative is read-only while the audit is ${auditStatus}.`}
        </p>
      )}

      {steps.length === 0 ? (
        <div
          data-testid="attack-steps-empty"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-8 text-center text-sm text-slate-700"
        >
          No attack narrative steps recorded yet. Add steps in chronological or chain order to show
          how findings combined into end-to-end impact.
        </div>
      ) : (
        <ol data-testid="attack-steps-list" className="space-y-3">
          {steps.map((step, index) => {
            const formattedAt = formatStepTimestamp(step.at);
            const isBusy = busyStepId === step.id;
            return (
              <li
                key={step.id}
                data-testid={`attack-step-item-${step.order}`}
                data-step-id={step.id}
                className="rounded-xl border border-slate-200 bg-white p-4 shadow-2xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1 rounded-full border border-slate-900 bg-slate-900 px-2.5 py-0.5 font-mono text-xs font-bold text-white">
                        <span>Step #{step.order}</span>
                      </span>
                      {formattedAt ? (
                        <span className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-700">
                          {formattedAt}
                        </span>
                      ) : null}
                    </div>
                    <p
                      data-testid={`attack-step-description-${step.order}`}
                      className="text-sm font-medium whitespace-pre-wrap text-slate-900"
                    >
                      {step.description}
                    </p>
                  </div>

                  {canEdit ? (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        data-testid={`attack-step-move-up-${step.id}`}
                        aria-label={`Move step ${step.order} up`}
                        disabled={index === 0 || isBusy}
                        onClick={() => void handleMoveStep(step, 'up')}
                        className="min-h-7 min-w-7 rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        ↑ Up
                      </button>
                      <button
                        type="button"
                        data-testid={`attack-step-move-down-${step.id}`}
                        aria-label={`Move step ${step.order} down`}
                        disabled={index === steps.length - 1 || isBusy}
                        onClick={() => void handleMoveStep(step, 'down')}
                        className="min-h-7 min-w-7 rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        ↓ Down
                      </button>
                      <button
                        type="button"
                        data-testid={`attack-step-edit-${step.id}`}
                        disabled={isBusy}
                        onClick={() => startEditStep(step)}
                        className="min-h-7 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        data-testid={`attack-step-delete-${step.id}`}
                        disabled={isBusy}
                        onClick={() => void handleDeleteStep(step)}
                        className="min-h-7 rounded-lg border border-rose-300 bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        Delete
                      </button>
                    </div>
                  ) : null}
                </div>

                {step.findings.length > 0 || step.evidence.length > 0 ? (
                  <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-2.5">
                    {step.findings.map((finding) => {
                      const sev = SEVERITY_BADGE_META[finding.riskLevel];
                      return (
                        <button
                          key={finding.id}
                          type="button"
                          onClick={() => onJumpToFinding(finding.id)}
                          className={`inline-flex min-h-7 items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-semibold hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${sev.className}`}
                        >
                          {sev.icon ? <span aria-hidden="true">{sev.icon}</span> : null}
                          <span className="font-mono">{finding.code}</span>
                          <span className="max-w-52 truncate">{finding.title}</span>
                        </button>
                      );
                    })}
                    {step.evidence.map((ev) => (
                      <span
                        key={ev.id}
                        className="inline-flex min-h-7 items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-800"
                      >
                        <span aria-hidden="true">📎</span>
                        <span>{ev.fileName}</span>
                      </span>
                    ))}
                  </div>
                ) : null}
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
