'use client';

import { useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditEvidenceResponse,
  type SeCampaignResponse,
} from '@auditdeck/api-client';
import {
  EVIDENCE_FILE_INPUT_ACCEPT,
  formatEvidenceByteSize,
  MAX_EVIDENCE_SIZE_BYTES,
  SeCampaignTypeValues,
  type AuditStatus,
  type GateSeCampaignInput,
  type SeCampaignType,
} from '@auditdeck/core';

export interface SeCampaignsWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly campaigns: readonly SeCampaignResponse[];
  readonly evidenceList: readonly AuditEvidenceResponse[];
  readonly isEditableAudit: boolean;
  readonly canManageSeCampaigns: boolean;
  readonly canManageEvidence: boolean;
  readonly onCampaignsChange: (
    nextCampaigns: readonly SeCampaignResponse[],
    nextGateSeCampaigns: readonly GateSeCampaignInput[],
  ) => void;
  readonly onEvidenceCreated: (evidence: AuditEvidenceResponse) => void;
  readonly onReturnToChecklist: () => void;
}

const SE_CAMPAIGN_TYPE_LABELS: Readonly<Record<SeCampaignType, string>> = Object.freeze({
  PHISHING: 'Simulated phishing (email)',
  VISHING: 'Voice phishing (vishing)',
  SMISHING: 'SMS / messaging phishing (smishing)',
  PHYSICAL: 'Physical tailgating / badge simulation',
  PRETEXTING: 'Helpdesk / role pretexting',
});

interface MetricsDraft {
  readonly sent: string;
  readonly delivered: string;
  readonly opened: string;
  readonly clicked: string;
  readonly submitted: string;
  readonly reported: string;
  readonly minutesToFirstReport: string;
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

function buildMetricsDraft(campaign: SeCampaignResponse): MetricsDraft {
  return {
    sent: campaign.metrics ? String(campaign.metrics.sent) : String(campaign.populationSize),
    delivered: campaign.metrics ? String(campaign.metrics.delivered) : '0',
    opened: campaign.metrics ? String(campaign.metrics.opened) : '0',
    clicked: campaign.metrics ? String(campaign.metrics.clicked) : '0',
    submitted: campaign.metrics ? String(campaign.metrics.submitted) : '0',
    reported: campaign.metrics ? String(campaign.metrics.reported) : '0',
    minutesToFirstReport:
      campaign.metrics &&
      campaign.metrics.minutesToFirstReport !== undefined &&
      campaign.metrics.minutesToFirstReport !== null
        ? String(campaign.metrics.minutesToFirstReport)
        : '',
  };
}

function formatRate(value: number): string {
  return `${value.toFixed(2).replace(/\.00$/, '')}%`;
}

function formatSeCampaignApiError(err: unknown, fallback: string): string {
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

export function SeCampaignsWorkspacePanel({
  auditId,
  auditStatus,
  campaigns,
  evidenceList,
  isEditableAudit,
  canManageSeCampaigns,
  canManageEvidence,
  onCampaignsChange,
  onEvidenceCreated,
  onReturnToChecklist,
}: SeCampaignsWorkspacePanelProps) {
  const [editingCampaignId, setEditingCampaignId] = useState<string | null>(null);
  const [campaignType, setCampaignType] = useState<SeCampaignType>('PHISHING');
  const [populationText, setPopulationText] = useState('100');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [approverName, setApproverName] = useState('');
  const [approverRole, setApproverRole] = useState('');
  const [approvalDate, setApprovalDate] = useState('');
  const [approvalEvidenceId, setApprovalEvidenceId] = useState('');
  const [notes, setNotes] = useState('');

  const [metricsDrafts, setMetricsDrafts] = useState<Readonly<Record<string, MetricsDraft>>>({});
  const [submittingCampaign, setSubmittingCampaign] = useState(false);
  const [uploadingApprovalDoc, setUploadingApprovalDoc] = useState(false);
  const [savingMetricsId, setSavingMetricsId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const canEdit = canManageSeCampaigns && isEditableAudit;
  const canUpload = canManageEvidence && isEditableAudit;

  function resetCampaignForm() {
    setEditingCampaignId(null);
    setCampaignType('PHISHING');
    setPopulationText('100');
    setStartDate('');
    setEndDate('');
    setApproverName('');
    setApproverRole('');
    setApprovalDate('');
    setApprovalEvidenceId('');
    setNotes('');
  }

  function startEditCampaign(campaign: SeCampaignResponse) {
    setEditingCampaignId(campaign.id);
    setCampaignType(campaign.type);
    setPopulationText(String(campaign.populationSize));
    setStartDate(campaign.startAt ? campaign.startAt.slice(0, 10) : '');
    setEndDate(campaign.endAt ? campaign.endAt.slice(0, 10) : '');
    setApproverName(campaign.approval?.name ?? '');
    setApproverRole(campaign.approval?.role ?? '');
    setApprovalDate(campaign.approval?.date ? campaign.approval.date.slice(0, 10) : '');
    setApprovalEvidenceId(
      campaign.approval?.evidenceId ?? campaign.approval?.documentEvidenceId ?? '',
    );
    setNotes(campaign.notes ?? '');
    setErrorMessage(null);
    setNoticeMessage(null);
  }

  function getMetricsDraft(campaign: SeCampaignResponse): MetricsDraft {
    return metricsDrafts[campaign.id] ?? buildMetricsDraft(campaign);
  }

  function updateMetricsDraft(campaign: SeCampaignResponse, patch: Partial<MetricsDraft>) {
    const current = getMetricsDraft(campaign);
    setMetricsDrafts((prev) => ({
      ...prev,
      [campaign.id]: {
        ...current,
        ...patch,
      },
    }));
  }

  async function handleUploadApprovalEvidence(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canUpload) {
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    if (file.size === 0 || file.size > MAX_EVIDENCE_SIZE_BYTES) {
      setErrorMessage(
        `Approval document must be between 1 byte and ${formatEvidenceByteSize(MAX_EVIDENCE_SIZE_BYTES)}.`,
      );
      event.target.value = '';
      return;
    }

    setUploadingApprovalDoc(true);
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
      setApprovalEvidenceId(confirmed.evidence.id);
      if (approvalDate.trim().length === 0) {
        setApprovalDate(new Date().toISOString().slice(0, 10));
      }
      setNoticeMessage(
        `Uploaded approval evidence "${confirmed.evidence.fileName}". Complete approver fields and save campaign.`,
      );
    } catch (err) {
      setErrorMessage(
        formatSeCampaignApiError(err, 'Unable to upload campaign approval evidence right now.'),
      );
    } finally {
      setUploadingApprovalDoc(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  }

  async function handleSubmitCampaign(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEdit) {
      return;
    }

    const parsedPop = Number(populationText.trim());
    if (!Number.isInteger(parsedPop) || parsedPop < 1) {
      setErrorMessage('Target population size must be an integer of at least 1.');
      return;
    }

    const cleanName = approverName.trim();
    const cleanRole = approverRole.trim();
    const cleanDate = approvalDate.trim();
    const cleanEvId = approvalEvidenceId.trim();
    const hasAnyApprovalField =
      cleanName.length > 0 || cleanRole.length > 0 || cleanDate.length > 0 || cleanEvId.length > 0;

    if (
      hasAnyApprovalField &&
      (cleanName.length === 0 ||
        cleanRole.length === 0 ||
        cleanDate.length === 0 ||
        cleanEvId.length === 0)
    ) {
      setErrorMessage(
        'To record campaign approval, provide approver name, role, approval date, and signed approval evidence document (or leave all four empty while awaiting sign-off).',
      );
      return;
    }

    const approvalPayload = hasAnyApprovalField
      ? {
          name: cleanName,
          role: cleanRole,
          date: cleanDate,
          evidenceId: cleanEvId,
        }
      : null;

    setErrorMessage(null);
    setNoticeMessage(null);
    setSubmittingCampaign(true);
    try {
      if (editingCampaignId === null) {
        const created = await apiClient.audits.createSeCampaign(auditId, {
          type: campaignType,
          populationSize: parsedPop,
          approval: approvalPayload,
          startAt: startDate.trim().length > 0 ? startDate.trim() : null,
          endAt: endDate.trim().length > 0 ? endDate.trim() : null,
          notes: notes.trim().length > 0 ? notes.trim() : null,
        });
        onCampaignsChange(created.campaigns, created.gateSeCampaigns);
        resetCampaignForm();
        setNoticeMessage(
          created.campaign.isApproved
            ? `Created approved ${SE_CAMPAIGN_TYPE_LABELS[created.campaign.type]} campaign. Aggregate metrics entry is unlocked.`
            : `Created ${SE_CAMPAIGN_TYPE_LABELS[created.campaign.type]} campaign. Record written approval to unlock aggregate metrics.`,
        );
      } else {
        const updated = await apiClient.seCampaigns.update(editingCampaignId, {
          type: campaignType,
          populationSize: parsedPop,
          approval: approvalPayload,
          startAt: startDate.trim().length > 0 ? startDate.trim() : null,
          endAt: endDate.trim().length > 0 ? endDate.trim() : null,
          notes: notes.trim().length > 0 ? notes.trim() : null,
        });
        onCampaignsChange(updated.campaigns, updated.gateSeCampaigns);
        resetCampaignForm();
        setNoticeMessage(
          `Saved changes to ${SE_CAMPAIGN_TYPE_LABELS[updated.campaign.type]} campaign.`,
        );
      }
    } catch (err) {
      setErrorMessage(
        formatSeCampaignApiError(err, 'Unable to save social engineering campaign right now.'),
      );
    } finally {
      setSubmittingCampaign(false);
    }
  }

  async function handleSaveMetrics(
    event: React.FormEvent<HTMLFormElement>,
    campaign: SeCampaignResponse,
  ) {
    event.preventDefault();
    if (!canEdit) {
      return;
    }

    const draft = getMetricsDraft(campaign);
    const sent = Number(draft.sent.trim());
    const delivered = Number(draft.delivered.trim());
    const opened = Number(draft.opened.trim());
    const clicked = Number(draft.clicked.trim());
    const submitted = Number(draft.submitted.trim());
    const reported = Number(draft.reported.trim());
    const cleanMinutes = draft.minutesToFirstReport.trim();
    const minutesToFirstReport = cleanMinutes.length > 0 ? Number(cleanMinutes) : null;

    if (
      [sent, delivered, opened, clicked, submitted, reported].some(
        (n) => !Number.isInteger(n) || n < 0,
      ) ||
      (minutesToFirstReport !== null &&
        (!Number.isFinite(minutesToFirstReport) || minutesToFirstReport < 0))
    ) {
      setErrorMessage('Aggregate campaign counts must be non-negative integers.');
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    setSavingMetricsId(campaign.id);
    try {
      const updated = await apiClient.seCampaigns.update(campaign.id, {
        metrics: {
          sent,
          delivered,
          opened,
          clicked,
          submitted,
          reported,
          minutesToFirstReport,
        },
      });
      onCampaignsChange(updated.campaigns, updated.gateSeCampaigns);
      setMetricsDrafts((prev) => ({
        ...prev,
        [campaign.id]: buildMetricsDraft(updated.campaign),
      }));
      setNoticeMessage(
        `Saved aggregate metrics and calculated funnel rates for ${SE_CAMPAIGN_TYPE_LABELS[updated.campaign.type]}.`,
      );
    } catch (err) {
      setErrorMessage(
        formatSeCampaignApiError(err, 'Unable to save social engineering campaign metrics.'),
      );
    } finally {
      setSavingMetricsId(null);
    }
  }

  async function handleDeleteCampaign(campaign: SeCampaignResponse) {
    if (!canEdit || deletingId !== null) {
      return;
    }
    setErrorMessage(null);
    setNoticeMessage(null);
    setDeletingId(campaign.id);
    try {
      const removed = await apiClient.seCampaigns.delete(campaign.id);
      onCampaignsChange(removed.campaigns, removed.gateSeCampaigns);
      if (editingCampaignId === campaign.id) {
        resetCampaignForm();
      }
      setNoticeMessage(`Deleted ${SE_CAMPAIGN_TYPE_LABELS[campaign.type]} campaign.`);
    } catch (err) {
      setErrorMessage(
        formatSeCampaignApiError(err, 'Unable to delete social engineering campaign.'),
      );
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <section
      aria-label="Social engineering campaigns"
      data-testid="workspace-se-campaigns-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Social engineering campaigns ({campaigns.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Simulated phishing, vishing, smishing, physical, and pretexting campaigns with separate
            written approval and aggregate-only funnel metrics (FR-99).
          </p>
        </div>

        <button
          type="button"
          onClick={onReturnToChecklist}
          className="min-h-8 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          ← Return to checklist
        </button>
      </div>

      <div
        data-testid="se-aggregate-only-notice"
        className="rounded-xl border border-indigo-200 bg-indigo-50 px-4 py-3 text-xs text-indigo-950"
      >
        <p className="font-semibold">
          <span aria-hidden="true">🛡 </span>Aggregate-only storage &amp; reporting (FR-99)
        </p>
        <p className="mt-0.5 text-indigo-900">
          AuditDeck stores and reports population counts and funnel percentages only. Individual
          recipient names, email addresses, or phone numbers cannot be entered.
        </p>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          data-testid="se-campaigns-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {noticeMessage ? (
        <div
          role="status"
          data-testid="se-campaigns-notice"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-950"
        >
          {noticeMessage}
        </div>
      ) : null}

      {canEdit ? (
        <form
          data-testid="se-campaign-form"
          onSubmit={(event) => void handleSubmitCampaign(event)}
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              {editingCampaignId === null
                ? 'Create social engineering campaign'
                : 'Edit campaign & written approval'}
            </h3>
            {editingCampaignId !== null ? (
              <button
                type="button"
                onClick={resetCampaignForm}
                className="min-h-7 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel edit
              </button>
            ) : null}
          </div>

          <div className="grid gap-4 sm:grid-cols-4">
            <div>
              <label
                htmlFor="se-campaign-type"
                className="block text-xs font-semibold text-slate-800"
              >
                Campaign type <span className="text-rose-700">*</span>
              </label>
              <select
                id="se-campaign-type"
                data-testid="se-type-select"
                value={campaignType}
                onChange={(event) => setCampaignType(event.target.value as SeCampaignType)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {SeCampaignTypeValues.map((value) => (
                  <option key={value} value={value}>
                    {SE_CAMPAIGN_TYPE_LABELS[value]}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="se-population-size"
                className="block text-xs font-semibold text-slate-800"
              >
                Target population size <span className="text-rose-700">*</span>
              </label>
              <input
                id="se-population-size"
                data-testid="se-population-input"
                type="number"
                min={1}
                value={populationText}
                onChange={(event) => setPopulationText(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label htmlFor="se-start-date" className="block text-xs font-semibold text-slate-800">
                Start date (optional)
              </label>
              <input
                id="se-start-date"
                data-testid="se-start-date-input"
                type="date"
                value={startDate}
                onChange={(event) => setStartDate(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label htmlFor="se-end-date" className="block text-xs font-semibold text-slate-800">
                End date (optional)
              </label>
              <input
                id="se-end-date"
                data-testid="se-end-date-input"
                type="date"
                value={endDate}
                onChange={(event) => setEndDate(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>

          <fieldset className="space-y-3 rounded-lg border border-slate-200 bg-white p-3.5">
            <legend className="px-1 text-xs font-semibold text-slate-900">
              Written campaign approval (required before entering metrics &amp; before publishing)
            </legend>

            <div className="grid gap-3 sm:grid-cols-2">
              {canUpload ? (
                <div>
                  <label
                    htmlFor="se-approval-upload"
                    className="block text-xs font-semibold text-slate-800"
                  >
                    Upload signed approval evidence
                  </label>
                  <input
                    ref={fileInputRef}
                    id="se-approval-upload"
                    data-testid="se-approval-upload-input"
                    type="file"
                    accept={EVIDENCE_FILE_INPUT_ACCEPT}
                    disabled={uploadingApprovalDoc}
                    onChange={(event) => void handleUploadApprovalEvidence(event)}
                    className="mt-1 block w-full text-xs text-slate-700 file:mr-2.5 file:min-h-7 file:rounded-lg file:border file:border-slate-300 file:bg-slate-50 file:px-3 file:py-1 file:text-xs file:font-semibold file:text-slate-800 hover:file:bg-slate-100"
                  />
                </div>
              ) : null}

              <div>
                <label
                  htmlFor="se-approval-evidence"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Approval evidence document
                </label>
                <select
                  id="se-approval-evidence"
                  data-testid="se-approval-evidence-select"
                  value={approvalEvidenceId}
                  onChange={(event) => setApprovalEvidenceId(event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  <option value="">Select uploaded approval evidence…</option>
                  {evidenceList.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      {ev.fileName} ({formatEvidenceByteSize(ev.size)})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="se-approver-name"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Approver name
                </label>
                <input
                  id="se-approver-name"
                  data-testid="se-approver-name-input"
                  type="text"
                  value={approverName}
                  onChange={(event) => setApproverName(event.target.value)}
                  placeholder="e.g. Dana Director"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>

              <div>
                <label
                  htmlFor="se-approver-role"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Approver role
                </label>
                <input
                  id="se-approver-role"
                  data-testid="se-approver-role-input"
                  type="text"
                  value={approverRole}
                  onChange={(event) => setApproverRole(event.target.value)}
                  placeholder="e.g. VP Security & People Ops"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>

              <div>
                <label
                  htmlFor="se-approval-date"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Approval date
                </label>
                <input
                  id="se-approval-date"
                  data-testid="se-approval-date-input"
                  type="date"
                  value={approvalDate}
                  onChange={(event) => setApprovalDate(event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
            </div>
          </fieldset>

          <div>
            <label htmlFor="se-notes" className="block text-xs font-semibold text-slate-800">
              Aggregate campaign notes (optional — do not enter individual names)
            </label>
            <textarea
              id="se-notes"
              data-testid="se-notes-input"
              rows={2}
              value={notes}
              onChange={(event) => setNotes(event.target.value)}
              placeholder="Pretext theme, department cohort summary, and awareness observations…"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              data-testid="se-campaign-submit-btn"
              disabled={submittingCampaign || uploadingApprovalDoc}
              className="min-h-9 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {submittingCampaign
                ? 'Saving…'
                : editingCampaignId === null
                  ? 'Create campaign'
                  : 'Save campaign changes'}
            </button>
          </div>
        </form>
      ) : (
        <p className="text-xs text-slate-600">
          {isEditableAudit
            ? 'Only assigned auditors, Lead Auditors, or Owners can manage social engineering campaigns.'
            : `Social engineering campaigns are read-only while the audit is ${auditStatus}.`}
        </p>
      )}

      {campaigns.length === 0 ? (
        <div
          data-testid="se-campaigns-empty"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-8 text-center text-sm text-slate-700"
        >
          No social engineering campaigns recorded on this engagement yet.
        </div>
      ) : (
        <div data-testid="se-campaigns-list" className="space-y-4">
          {campaigns.map((campaign) => {
            const draft = getMetricsDraft(campaign);
            const metricsEditable = canEdit && campaign.isApproved;
            const windowLabel =
              campaign.startAt || campaign.endAt
                ? `${campaign.startAt ? campaign.startAt.slice(0, 10) : '—'} → ${campaign.endAt ? campaign.endAt.slice(0, 10) : '—'}`
                : 'Dates not specified';

            return (
              <article
                key={campaign.id}
                data-testid={`se-campaign-card-${campaign.id}`}
                className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-2xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-slate-900">
                        {SE_CAMPAIGN_TYPE_LABELS[campaign.type]}
                      </h3>
                      <span
                        data-testid={`se-approval-badge-${campaign.id}`}
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                          campaign.isApproved
                            ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                            : 'border-amber-300 bg-amber-50 text-amber-950'
                        }`}
                      >
                        <span aria-hidden="true">{campaign.isApproved ? '✓' : '⚠'}</span>
                        <span>
                          {campaign.isApproved
                            ? `Approved by ${campaign.approval?.name ?? ''}`
                            : 'Pending approval — metrics locked'}
                        </span>
                      </span>
                    </div>
                    <p className="text-xs text-slate-700">
                      Population: <strong>{campaign.populationSize}</strong> · Window:{' '}
                      <span className="font-mono">{windowLabel}</span>
                      {campaign.approvalEvidence
                        ? ` · Evidence: ${campaign.approvalEvidence.fileName}`
                        : ''}
                    </p>
                    {campaign.notes ? (
                      <p className="text-xs text-slate-800">{campaign.notes}</p>
                    ) : null}
                  </div>

                  {canEdit ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        data-testid={`se-edit-campaign-${campaign.id}`}
                        onClick={() => startEditCampaign(campaign)}
                        className="min-h-7 rounded-lg border border-slate-300 bg-slate-50 px-3 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {campaign.isApproved ? 'Edit campaign' : 'Record approval'}
                      </button>
                      <button
                        type="button"
                        data-testid={`se-delete-campaign-${campaign.id}`}
                        disabled={deletingId === campaign.id}
                        onClick={() => void handleDeleteCampaign(campaign)}
                        className="min-h-7 rounded-lg border border-rose-300 bg-rose-50 px-3 py-1 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {deletingId === campaign.id ? 'Deleting…' : 'Delete'}
                      </button>
                    </div>
                  ) : null}
                </div>

                {campaign.rates ? (
                  <div
                    data-testid={`se-rates-${campaign.id}`}
                    className="grid gap-2.5 rounded-lg border border-slate-200 bg-slate-50 p-3 sm:grid-cols-6"
                  >
                    <div>
                      <p className="text-[11px] font-medium text-slate-600">Delivery rate</p>
                      <p className="text-sm font-bold text-slate-900">
                        {formatRate(campaign.rates.deliveryRate)}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] font-medium text-slate-600">Open rate</p>
                      <p className="text-sm font-bold text-slate-900">
                        {formatRate(campaign.rates.openRate)}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] font-medium text-slate-600">Click rate</p>
                      <p className="text-sm font-bold text-amber-900">
                        {formatRate(campaign.rates.clickRate)}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] font-medium text-slate-600">Submitted rate</p>
                      <p className="text-sm font-bold text-rose-900">
                        {formatRate(campaign.rates.submitRate)}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] font-medium text-slate-600">Reported rate</p>
                      <p className="text-sm font-bold text-emerald-900">
                        {formatRate(campaign.rates.reportRate)}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] font-medium text-slate-600">First report</p>
                      <p className="text-sm font-bold text-slate-900">
                        {campaign.metrics?.minutesToFirstReport !== null &&
                        campaign.metrics?.minutesToFirstReport !== undefined
                          ? `${campaign.metrics.minutesToFirstReport} min`
                          : '—'}
                      </p>
                    </div>
                  </div>
                ) : null}

                {!campaign.isApproved ? (
                  <div
                    data-testid={`se-metrics-locked-${campaign.id}`}
                    className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950"
                  >
                    <span aria-hidden="true">🔒 </span>
                    <strong>Aggregate metrics locked:</strong> Record written approval and signed
                    approval evidence before entering sent, delivered, clicked, or submitted counts.
                  </div>
                ) : null}

                <form
                  data-testid={`se-metrics-form-${campaign.id}`}
                  onSubmit={(event) => void handleSaveMetrics(event, campaign)}
                  className="space-y-3 border-t border-slate-100 pt-3"
                >
                  <div className="grid gap-3 sm:grid-cols-7">
                    {(
                      [
                        { key: 'sent', label: 'Sent' },
                        { key: 'delivered', label: 'Delivered' },
                        { key: 'opened', label: 'Opened' },
                        { key: 'clicked', label: 'Clicked' },
                        { key: 'submitted', label: 'Submitted' },
                        { key: 'reported', label: 'Reported' },
                        { key: 'minutesToFirstReport', label: 'First report (min)' },
                      ] as const
                    ).map((field) => {
                      const inputId = `se-metric-${campaign.id}-${field.key}`;
                      return (
                        <div key={field.key}>
                          <label
                            htmlFor={inputId}
                            className="block text-[11px] font-semibold text-slate-700"
                          >
                            {field.label}
                          </label>
                          <input
                            id={inputId}
                            data-testid={`se-metric-${field.key}-${campaign.id}`}
                            type="number"
                            min={0}
                            disabled={!metricsEditable}
                            value={draft[field.key]}
                            onChange={(event) =>
                              updateMetricsDraft(campaign, { [field.key]: event.target.value })
                            }
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 disabled:bg-slate-100 disabled:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                        </div>
                      );
                    })}
                  </div>

                  {canEdit ? (
                    <div className="flex justify-end">
                      <button
                        type="submit"
                        data-testid={`se-save-metrics-${campaign.id}`}
                        disabled={!metricsEditable || savingMetricsId === campaign.id}
                        className="min-h-8 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {savingMetricsId === campaign.id
                          ? 'Saving metrics…'
                          : 'Save aggregate metrics'}
                      </button>
                    </div>
                  ) : null}
                </form>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
