'use client';

import Link from 'next/link';
import { type ChangeEvent, type FormEvent, useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type CorrectiveActionPlanResponse,
  type EvidenceRequestResponse,
  type ResponderPortalAuditDetailResponse,
} from '@auditdeck/api-client';
import {
  EVIDENCE_FILE_INPUT_ACCEPT,
  formatEvidenceByteSize,
  MAX_EVIDENCE_SIZE_BYTES,
  summarizeEvidenceRequests,
} from '@auditdeck/core';

import {
  AUDIT_STATUS_META,
  CAP_DECISION_META,
  DEADLINE_STATUS_META,
  EVIDENCE_REQUEST_STATUS_META,
  FINDING_CLASSIFICATION_META,
  FINDING_STATUS_META,
} from '../audits/workspace/workspace-labels';
import { TARGET_TYPE_ICONS, TARGET_TYPE_LABELS } from '../targets/TargetFormFields';
import {
  AUDIT_OBJECTIVE_LABELS,
  AUDIT_PARTY_LABELS,
  SEVERITY_BADGE_META,
} from '../templates/template-labels';

export interface ResponderAuditDetailClientProps {
  readonly initialData: ResponderPortalAuditDetailResponse;
}

interface CapFormDraft {
  readonly plannedAction: string;
  readonly ownerName: string;
  readonly targetDate: string;
  readonly comment: string;
}

async function computeBrowserSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  let out = '';
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, '0');
  }
  return out;
}

function formatDateShort(iso: string | null): string | null {
  if (!iso) {
    return null;
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toISOString().slice(0, 10);
}

export function ResponderAuditDetailClient({ initialData }: ResponderAuditDetailClientProps) {
  const [requests, setRequests] = useState<readonly EvidenceRequestResponse[]>(
    initialData.evidenceRequests,
  );
  const [capsByFindingId, setCapsByFindingId] = useState<
    Readonly<Record<string, readonly CorrectiveActionPlanResponse[]>>
  >(() =>
    Object.fromEntries(
      initialData.sharedFindings.map((finding) => [
        finding.id,
        finding.correctiveActionPlans ?? [],
      ]),
    ),
  );
  const [capDraftsByFindingId, setCapDraftsByFindingId] = useState<
    Readonly<Record<string, CapFormDraft>>
  >(() =>
    Object.fromEntries(
      initialData.sharedFindings.map((finding) => [
        finding.id,
        {
          plannedAction: '',
          ownerName: initialData.responder.name,
          targetDate: '',
          comment: '',
        },
      ]),
    ),
  );
  const [submittingCapFindingId, setSubmittingCapFindingId] = useState<string | null>(null);
  const [uploadingReqId, setUploadingReqId] = useState<string | null>(null);
  const [submittingReqId, setSubmittingReqId] = useState<string | null>(null);
  const [downloadingEvidenceId, setDownloadingEvidenceId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const summary = useMemo(() => summarizeEvidenceRequests(requests), [requests]);
  const auditStatusMeta = AUDIT_STATUS_META[initialData.audit.status];
  const capDeadline = initialData.audit.capDeadline ?? null;
  const capDeadlineMeta = capDeadline?.status ? DEADLINE_STATUS_META[capDeadline.status] : null;
  const hasCapWorkflow = Boolean(initialData.audit.canSubmitCaps || capDeadline !== null);

  function updateCapDraft(findingId: string, patch: Partial<CapFormDraft>) {
    setCapDraftsByFindingId((prev) => {
      const existing = prev[findingId] ?? {
        plannedAction: '',
        ownerName: initialData.responder.name,
        targetDate: '',
        comment: '',
      };
      return {
        ...prev,
        [findingId]: {
          ...existing,
          ...patch,
        },
      };
    });
  }

  async function handleSubmitCap(
    findingId: string,
    findingCode: string,
    event: FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault();
    if (!initialData.audit.canSubmitCaps) {
      return;
    }

    const draft = capDraftsByFindingId[findingId] ?? {
      plannedAction: '',
      ownerName: initialData.responder.name,
      targetDate: '',
      comment: '',
    };
    const cleanPlannedAction = draft.plannedAction.trim();
    const cleanOwnerName = draft.ownerName.trim();
    const cleanTargetDate = draft.targetDate.trim();
    const cleanComment = draft.comment.trim();

    if (
      cleanPlannedAction.length === 0 ||
      cleanOwnerName.length === 0 ||
      cleanTargetDate.length === 0
    ) {
      setErrorMessage(
        'Planned action, action owner, and target completion date are required to submit a corrective action plan.',
      );
      return;
    }

    setErrorMessage(null);
    setStatusMessage(null);
    setSubmittingCapFindingId(findingId);
    try {
      const { correctiveActionPlan } = await apiClient.findings.createCorrectiveActionPlan(
        findingId,
        {
          plannedAction: cleanPlannedAction,
          ownerName: cleanOwnerName,
          targetDate: cleanTargetDate,
          ...(cleanComment.length > 0 ? { comment: cleanComment } : {}),
        },
      );
      setCapsByFindingId((prev) => ({
        ...prev,
        [findingId]: [correctiveActionPlan, ...(prev[findingId] ?? [])],
      }));
      updateCapDraft(findingId, {
        plannedAction: '',
        targetDate: '',
        comment: '',
      });
      setStatusMessage(
        `Submitted corrective action plan for ${findingCode}. The Lead Auditor will review your plan.`,
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to submit corrective action plan right now.',
      );
    } finally {
      setSubmittingCapFindingId(null);
    }
  }

  async function handleFileSelected(
    req: EvidenceRequestResponse,
    event: ChangeEvent<HTMLInputElement>,
  ) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) {
      return;
    }

    if (file.size === 0 || file.size > MAX_EVIDENCE_SIZE_BYTES) {
      setErrorMessage(
        `Evidence file must be between 1 byte and ${formatEvidenceByteSize(MAX_EVIDENCE_SIZE_BYTES)}.`,
      );
      return;
    }

    setErrorMessage(null);
    setStatusMessage(null);
    setUploadingReqId(req.id);
    try {
      const buffer = await file.arrayBuffer();
      const sha256 = await computeBrowserSha256Hex(buffer);

      const presigned = await apiClient.evidence.presign({
        auditId: initialData.audit.id,
        evidenceRequestId: req.id,
        fileName: file.name,
        contentType: file.type || 'application/octet-stream',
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
        throw new Error(`Storage upload failed (${putResponse.status})`);
      }

      await apiClient.evidence.confirm({
        uploadToken: presigned.uploadToken,
        internalOnly: false,
      });

      const refreshed = await apiClient.audits.listEvidenceRequests(initialData.audit.id);
      setRequests(refreshed.evidenceRequests);
      setStatusMessage(
        `Uploaded "${file.name}". Click "Submit response" when all files for "${req.title}" are attached.`,
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Unable to upload evidence file right now.',
      );
    } finally {
      setUploadingReqId(null);
    }
  }

  async function handleSubmitResponse(req: EvidenceRequestResponse) {
    setErrorMessage(null);
    setStatusMessage(null);
    setSubmittingReqId(req.id);
    try {
      const { evidenceRequest } = await apiClient.evidenceRequests.update(req.id, {
        status: 'PROVIDED',
      });
      setRequests((prev) =>
        prev.map((entry) => (entry.id === evidenceRequest.id ? evidenceRequest : entry)),
      );
      setStatusMessage(`Submitted "${evidenceRequest.title}" for auditor review.`);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to submit evidence request response.',
      );
    } finally {
      setSubmittingReqId(null);
    }
  }

  async function handleDownloadEvidence(evidenceId: string) {
    setErrorMessage(null);
    setDownloadingEvidenceId(evidenceId);
    try {
      const { downloadUrl } = await apiClient.evidence.getDownloadUrl(evidenceId);
      window.open(downloadUrl, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to generate evidence download link.',
      );
    } finally {
      setDownloadingEvidenceId(null);
    }
  }

  return (
    <main data-testid="responder-audit-detail" className="mx-auto max-w-5xl space-y-6 px-6 py-8">
      <div>
        <Link
          href="/"
          className="text-xs font-semibold text-slate-700 underline underline-offset-2 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          ← Back to Responder portal
        </Link>
      </div>

      {/* Audit header */}
      <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${auditStatusMeta.className}`}
              >
                {auditStatusMeta.icon ? (
                  <span aria-hidden="true">{auditStatusMeta.icon}</span>
                ) : null}
                <span>{auditStatusMeta.label}</span>
              </span>
              <span className="rounded-full border border-slate-300 bg-slate-100 px-2.5 py-0.5 text-xs font-medium text-slate-800">
                {AUDIT_PARTY_LABELS[initialData.audit.party]}
              </span>
              {initialData.audit.objectives.map((objective) => (
                <span
                  key={objective}
                  className="rounded-full border border-indigo-300 bg-indigo-50 px-2.5 py-0.5 text-xs font-medium text-indigo-950"
                >
                  {AUDIT_OBJECTIVE_LABELS[objective]}
                </span>
              ))}
            </div>

            <h1 className="text-3xl text-slate-900 sm:text-4xl">{initialData.audit.title}</h1>
            <p className="text-xs text-slate-700">
              Auditee:{' '}
              <span className="font-semibold text-slate-900">{initialData.audit.auditee.name}</span>{' '}
              · Lead auditor:{' '}
              <span className="font-semibold text-slate-900">{initialData.audit.lead.name}</span>
            </p>

            {initialData.audit.targets.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                {initialData.audit.targets.map((target) => (
                  <span
                    key={target.id}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-xs text-slate-800"
                  >
                    <span aria-hidden="true">{TARGET_TYPE_ICONS[target.type]}</span>
                    <span>
                      {target.name} ({TARGET_TYPE_LABELS[target.type]} · {target.environment})
                    </span>
                  </span>
                ))}
              </div>
            ) : null}
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-4">
          <div className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2">
            <p className="text-xs font-medium text-amber-950">Requested</p>
            <p className="mt-0.5 text-lg font-semibold text-amber-950">
              {summary.byStatus.REQUESTED}
            </p>
          </div>
          <div className="rounded-lg border border-indigo-200 bg-indigo-50/70 px-3 py-2">
            <p className="text-xs font-medium text-indigo-950">Provided</p>
            <p className="mt-0.5 text-lg font-semibold text-indigo-950">
              {summary.byStatus.PROVIDED}
            </p>
          </div>
          <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2">
            <p className="text-xs font-medium text-emerald-950">Accepted</p>
            <p className="mt-0.5 text-lg font-semibold text-emerald-950">
              {summary.byStatus.ACCEPTED}
            </p>
          </div>
          <div className="rounded-lg border border-rose-200 bg-rose-50/70 px-3 py-2">
            <p className="text-xs font-medium text-rose-950">Rejected (needs update)</p>
            <p className="mt-0.5 text-lg font-semibold text-rose-950">
              {summary.byStatus.REJECTED}
            </p>
          </div>
        </div>
      </section>

      {errorMessage ? (
        <div
          role="alert"
          data-testid="responder-audit-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {statusMessage ? (
        <div
          role="status"
          data-testid="responder-audit-status"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-xs font-medium text-emerald-950"
        >
          {statusMessage}
        </div>
      ) : null}

      {/* Evidence requests */}
      <section
        aria-label="Evidence requests"
        data-testid="responder-evidence-requests-section"
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
      >
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Evidence requests ({requests.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Upload supporting files (PDF, PNG, JPEG, WebP, TXT, JSON, HAR, CSV, or ZIP up to 25 MB)
            and submit each request when ready for review.
          </p>
        </div>

        {requests.length === 0 ? (
          <p
            data-testid="responder-requests-empty"
            className="rounded-lg border border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center text-xs text-slate-700"
          >
            No evidence requests are currently addressed to you on this audit.
          </p>
        ) : (
          <ul className="space-y-4">
            {requests.map((req) => {
              const statusMeta = EVIDENCE_REQUEST_STATUS_META[req.status];
              const dueShort = formatDateShort(req.dueDate);
              const isLocked = !initialData.audit.canUploadResponses || req.status === 'ACCEPTED';
              const isUploading = uploadingReqId === req.id;
              const isSubmitting = submittingReqId === req.id;

              return (
                <li
                  key={req.id}
                  data-testid={`responder-request-card-${req.id}`}
                  className="space-y-3 rounded-xl border border-slate-200 bg-slate-50/60 p-4"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          data-testid={`responder-request-status-${req.id}`}
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${statusMeta.className}`}
                        >
                          {statusMeta.icon ? (
                            <span aria-hidden="true">{statusMeta.icon}</span>
                          ) : null}
                          <span>{statusMeta.label}</span>
                        </span>
                        {dueShort ? (
                          <span className="text-xs font-medium text-slate-700">Due {dueShort}</span>
                        ) : null}
                      </div>

                      <h3 className="text-sm font-semibold text-slate-900">{req.title}</h3>
                      {req.description ? (
                        <p className="whitespace-pre-wrap text-xs text-slate-700">
                          {req.description}
                        </p>
                      ) : null}
                    </div>

                    {!isLocked ? (
                      <button
                        type="button"
                        disabled={isUploading || isSubmitting || req.evidence.length === 0}
                        data-testid={`responder-submit-request-btn-${req.id}`}
                        onClick={() => void handleSubmitResponse(req)}
                        className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {isSubmitting
                          ? 'Submitting…'
                          : req.status === 'PROVIDED'
                            ? 'Resubmit response'
                            : 'Submit response'}
                      </button>
                    ) : req.status === 'ACCEPTED' ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-950">
                        <span aria-hidden="true">✓</span>
                        <span>Accepted by auditor</span>
                      </span>
                    ) : null}
                  </div>

                  {req.controlRefs.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {req.controlRefs.map((controlRef) => (
                        <code
                          key={controlRef}
                          className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono text-xs text-emerald-950"
                        >
                          {controlRef}
                        </code>
                      ))}
                    </div>
                  ) : null}

                  {/* Uploaded files & upload input */}
                  <div className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-xs font-semibold text-slate-800">
                        Uploaded files ({req.evidence.length})
                      </p>
                      {!isLocked ? (
                        <div>
                          <label
                            htmlFor={`responder-file-input-${req.id}`}
                            className="inline-block cursor-pointer rounded-md border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100"
                          >
                            {isUploading ? 'Uploading…' : 'Upload evidence file'}
                          </label>
                          <input
                            id={`responder-file-input-${req.id}`}
                            type="file"
                            accept={EVIDENCE_FILE_INPUT_ACCEPT}
                            disabled={isUploading || isSubmitting}
                            data-testid={`responder-file-input-${req.id}`}
                            onChange={(event) => void handleFileSelected(req, event)}
                            className="sr-only"
                          />
                        </div>
                      ) : null}
                    </div>

                    {req.evidence.length === 0 ? (
                      <p className="text-xs text-slate-700">
                        No evidence uploaded yet. Upload at least one file before submitting.
                      </p>
                    ) : (
                      <ul className="space-y-2">
                        {req.evidence.map((ev) => (
                          <li
                            key={ev.id}
                            data-testid={`responder-evidence-file-${ev.id}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs"
                          >
                            <div className="min-w-0">
                              <span className="font-medium text-slate-900">{ev.fileName}</span>{' '}
                              <span className="text-slate-700">
                                ({formatEvidenceByteSize(ev.size)})
                              </span>
                            </div>
                            <button
                              type="button"
                              disabled={downloadingEvidenceId === ev.id}
                              data-testid={`responder-download-evidence-btn-${ev.id}`}
                              onClick={() => void handleDownloadEvidence(ev.id)}
                              className="rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                            >
                              {downloadingEvidenceId === ev.id ? 'Opening…' : 'Download'}
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {/* Shared findings */}
      <section
        aria-label="Shared findings"
        data-testid="responder-shared-findings-section"
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
      >
        <div className="space-y-2">
          <h2 className="text-lg font-semibold text-slate-900">
            Shared findings ({initialData.sharedFindings.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            {hasCapWorkflow
              ? 'Findings shared with your organization by the audit team. Submit a corrective action plan for each finding below.'
              : 'Findings shared with your organization by the audit team.'}
          </p>

          {capDeadline ? (
            <div
              data-testid="responder-cap-deadline-banner"
              className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs text-slate-800"
            >
              {capDeadline.dueDate && capDeadlineMeta ? (
                <>
                  <span className="font-semibold text-slate-900">
                    Corrective action plan response deadline: {capDeadline.dueDate}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${capDeadlineMeta.className}`}
                  >
                    {capDeadlineMeta.icon ? (
                      <span aria-hidden="true">{capDeadlineMeta.icon}</span>
                    ) : null}
                    <span>{capDeadlineMeta.label}</span>
                  </span>
                </>
              ) : (
                <span>
                  <strong className="font-semibold text-slate-900">CAP response window:</strong>{' '}
                  {capDeadline.deadlineDays} days from report publication.
                </span>
              )}
            </div>
          ) : null}
        </div>

        {initialData.sharedFindings.length === 0 ? (
          <p
            data-testid="responder-shared-findings-empty"
            className="rounded-lg border border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center text-xs text-slate-700"
          >
            No findings have been shared with auditee responders on this audit yet.
          </p>
        ) : (
          <ul className="space-y-4">
            {initialData.sharedFindings.map((finding) => {
              const severityMeta = SEVERITY_BADGE_META[finding.riskLevel];
              const statusMeta = FINDING_STATUS_META[finding.status];
              const classificationMeta = finding.classification
                ? FINDING_CLASSIFICATION_META[finding.classification]
                : null;

              return (
                <li
                  key={finding.id}
                  data-testid={`responder-shared-finding-${finding.id}`}
                  className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/60 p-4"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-xs font-semibold text-slate-900">
                      {finding.code}
                    </code>
                    {classificationMeta ? (
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${classificationMeta.className}`}
                      >
                        {classificationMeta.icon ? (
                          <span aria-hidden="true">{classificationMeta.icon}</span>
                        ) : null}
                        <span>{classificationMeta.label}</span>
                      </span>
                    ) : (
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${severityMeta.className}`}
                      >
                        {severityMeta.icon ? (
                          <span aria-hidden="true">{severityMeta.icon}</span>
                        ) : null}
                        <span>{severityMeta.label}</span>
                      </span>
                    )}
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${statusMeta.className}`}
                    >
                      {statusMeta.icon ? <span aria-hidden="true">{statusMeta.icon}</span> : null}
                      <span>{statusMeta.label}</span>
                    </span>
                    {typeof finding.cvssScore === 'number' ? (
                      <span
                        data-testid={`responder-shared-finding-cvss-${finding.id}`}
                        className="inline-flex items-center rounded-full border border-slate-300 bg-white px-2.5 py-0.5 text-xs font-semibold text-slate-800"
                      >
                        CVSS {finding.cvssScore.toFixed(1)}
                      </span>
                    ) : null}
                    {finding.cweId ? (
                      <code
                        data-testid={`responder-shared-finding-cwe-${finding.id}`}
                        className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-xs text-slate-800"
                      >
                        {finding.cweId}
                      </code>
                    ) : null}
                    {finding.affectedAsset ? (
                      <span className="text-xs text-slate-700">
                        Asset:{' '}
                        <span className="font-medium text-slate-900">{finding.affectedAsset}</span>
                      </span>
                    ) : null}
                  </div>

                  <h3 className="text-sm font-semibold text-slate-900">{finding.title}</h3>
                  <p className="whitespace-pre-wrap text-xs text-slate-800">
                    {finding.description}
                  </p>

                  {finding.affectedLocations && finding.affectedLocations.length > 0 ? (
                    <div
                      data-testid={`responder-shared-finding-locations-${finding.id}`}
                      className="rounded-lg border border-slate-200 bg-white p-3 text-xs"
                    >
                      <p className="font-semibold text-slate-900">Affected locations</p>
                      <ul className="mt-1 space-y-1">
                        {finding.affectedLocations.map((loc, idx) => (
                          <li key={`${loc.url}-${idx}`} className="font-mono text-slate-800">
                            {loc.method ? `${loc.method} ` : ''}
                            {loc.url}
                            {loc.parameter ? ` (parameter: ${loc.parameter})` : ''}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}

                  {finding.stepsToReproduce ? (
                    <div
                      data-testid={`responder-shared-finding-steps-${finding.id}`}
                      className="rounded-lg border border-slate-200 bg-white p-3 text-xs"
                    >
                      <p className="font-semibold text-slate-900">Steps to reproduce</p>
                      <p className="mt-1 whitespace-pre-wrap text-slate-700">
                        {finding.stepsToReproduce}
                      </p>
                    </div>
                  ) : null}

                  {finding.proofRequest || finding.proofResponse ? (
                    <div
                      data-testid={`responder-shared-finding-proof-${finding.id}`}
                      className="grid gap-2 sm:grid-cols-2"
                    >
                      {finding.proofRequest ? (
                        <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                          <p className="font-semibold text-slate-900">HTTP request proof</p>
                          <pre className="mt-1 overflow-x-auto whitespace-pre-wrap font-mono text-xs text-slate-800">
                            {finding.proofRequest}
                          </pre>
                        </div>
                      ) : null}
                      {finding.proofResponse ? (
                        <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                          <p className="font-semibold text-slate-900">HTTP response proof</p>
                          <pre className="mt-1 overflow-x-auto whitespace-pre-wrap font-mono text-xs text-slate-800">
                            {finding.proofResponse}
                          </pre>
                        </div>
                      ) : null}
                    </div>
                  ) : null}

                  {finding.remediation ? (
                    <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                      <p className="font-semibold text-slate-900">Recommended remediation</p>
                      <p className="mt-1 whitespace-pre-wrap text-slate-700">
                        {finding.remediation}
                      </p>
                    </div>
                  ) : null}

                  {finding.evidence.length > 0 ? (
                    <div className="space-y-1.5 rounded-lg border border-slate-200 bg-white p-3">
                      <p className="text-xs font-semibold text-slate-800">
                        Shared finding evidence ({finding.evidence.length})
                      </p>
                      <ul className="space-y-1">
                        {finding.evidence.map((ev) => (
                          <li
                            key={ev.id}
                            data-testid={`responder-finding-evidence-${ev.id}`}
                            className="flex flex-wrap items-center justify-between gap-2 text-xs"
                          >
                            <span className="text-slate-900">
                              {ev.fileName} ({formatEvidenceByteSize(ev.size)})
                            </span>
                            <button
                              type="button"
                              disabled={downloadingEvidenceId === ev.id}
                              data-testid={`responder-download-finding-evidence-btn-${ev.id}`}
                              onClick={() => void handleDownloadEvidence(ev.id)}
                              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                            >
                              {downloadingEvidenceId === ev.id ? 'Opening…' : 'Download'}
                            </button>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}

                  {/* Corrective Action Plans (FR-94 / PLAN 5.7) */}
                  {(() => {
                    const findingCaps =
                      capsByFindingId[finding.id] ?? finding.correctiveActionPlans ?? [];
                    if (!hasCapWorkflow && findingCaps.length === 0) {
                      return null;
                    }
                    const hasActiveOrAcceptedCap = findingCaps.some(
                      (cap) => cap.decision === 'PENDING' || cap.decision === 'ACCEPTED',
                    );
                    const hasPriorRejection = findingCaps.some(
                      (cap) => cap.decision === 'REJECTED',
                    );
                    const canShowCapForm =
                      Boolean(initialData.audit.canSubmitCaps) && !hasActiveOrAcceptedCap;
                    const draft = capDraftsByFindingId[finding.id] ?? {
                      plannedAction: '',
                      ownerName: initialData.responder.name,
                      targetDate: '',
                      comment: '',
                    };
                    const isSubmittingCap = submittingCapFindingId === finding.id;

                    return (
                      <div
                        data-testid={`responder-finding-caps-${finding.id}`}
                        className="space-y-3 border-t border-slate-200 pt-3"
                      >
                        <h4 className="text-xs font-semibold text-slate-900">
                          Corrective action plan ({findingCaps.length})
                        </h4>

                        {findingCaps.length > 0 ? (
                          <ul className="space-y-2.5">
                            {findingCaps.map((cap) => {
                              const decisionMeta = CAP_DECISION_META[cap.decision];
                              const targetShort = formatDateShort(cap.targetDate) ?? cap.targetDate;
                              return (
                                <li
                                  key={cap.id}
                                  data-testid={`responder-cap-card-${cap.id}`}
                                  className="space-y-2 rounded-lg border border-slate-200 bg-white p-3 text-xs"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span
                                        data-testid={`responder-cap-status-${cap.id}`}
                                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${decisionMeta.className}`}
                                      >
                                        {decisionMeta.icon ? (
                                          <span aria-hidden="true">{decisionMeta.icon}</span>
                                        ) : null}
                                        <span>{decisionMeta.label}</span>
                                      </span>
                                      <span className="text-slate-700">
                                        Owner:{' '}
                                        <strong className="font-semibold text-slate-900">
                                          {cap.ownerName}
                                        </strong>
                                      </span>
                                      <span className="text-slate-700">
                                        · Target date:{' '}
                                        <strong className="font-mono font-semibold text-slate-900">
                                          {targetShort}
                                        </strong>
                                      </span>
                                    </div>
                                  </div>

                                  <p className="whitespace-pre-wrap text-slate-800">
                                    {cap.plannedAction}
                                  </p>

                                  {cap.comment ? (
                                    <p className="text-slate-700">
                                      <strong className="font-semibold text-slate-900">
                                        Comment:
                                      </strong>{' '}
                                      {cap.comment}
                                    </p>
                                  ) : null}

                                  {cap.decision !== 'PENDING' ? (
                                    <div
                                      data-testid={`responder-cap-decision-feedback-${cap.id}`}
                                      className={`rounded-lg border px-3 py-2 ${
                                        cap.decision === 'ACCEPTED'
                                          ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950'
                                          : 'border-rose-200 bg-rose-50/70 text-rose-950'
                                      }`}
                                    >
                                      <p className="font-semibold">
                                        {cap.decision === 'ACCEPTED'
                                          ? 'Accepted by Lead Auditor'
                                          : 'Rejected by Lead Auditor — please submit a revised plan'}
                                      </p>
                                      {cap.decisionComment ? (
                                        <p className="mt-0.5 whitespace-pre-wrap">
                                          {cap.decisionComment}
                                        </p>
                                      ) : null}
                                    </div>
                                  ) : null}
                                </li>
                              );
                            })}
                          </ul>
                        ) : null}

                        {canShowCapForm ? (
                          <form
                            data-testid={`responder-cap-form-${finding.id}`}
                            onSubmit={(event) =>
                              void handleSubmitCap(finding.id, finding.code, event)
                            }
                            className="space-y-3 rounded-lg border border-slate-200 bg-white p-4 text-xs"
                          >
                            <p className="font-semibold text-slate-900">
                              {hasPriorRejection
                                ? `Submit revised corrective action plan for ${finding.code}`
                                : `Submit corrective action plan for ${finding.code}`}
                            </p>

                            <div>
                              <label
                                htmlFor={`responder-cap-planned-action-${finding.id}`}
                                className="block text-xs font-semibold text-slate-800"
                              >
                                Planned corrective action *
                              </label>
                              <textarea
                                id={`responder-cap-planned-action-${finding.id}`}
                                rows={3}
                                required
                                disabled={isSubmittingCap}
                                value={draft.plannedAction}
                                data-testid={`responder-cap-planned-action-${finding.id}`}
                                onChange={(event) =>
                                  updateCapDraft(finding.id, {
                                    plannedAction: event.target.value,
                                  })
                                }
                                placeholder="Describe the concrete remediation steps your team will execute…"
                                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                              />
                            </div>

                            <div className="grid gap-3 sm:grid-cols-2">
                              <div>
                                <label
                                  htmlFor={`responder-cap-owner-${finding.id}`}
                                  className="block text-xs font-semibold text-slate-800"
                                >
                                  Action owner *
                                </label>
                                <input
                                  id={`responder-cap-owner-${finding.id}`}
                                  type="text"
                                  required
                                  disabled={isSubmittingCap}
                                  value={draft.ownerName}
                                  data-testid={`responder-cap-owner-${finding.id}`}
                                  onChange={(event) =>
                                    updateCapDraft(finding.id, {
                                      ownerName: event.target.value,
                                    })
                                  }
                                  placeholder="e.g. Nadia Khelifi"
                                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                />
                              </div>

                              <div>
                                <label
                                  htmlFor={`responder-cap-target-date-${finding.id}`}
                                  className="block text-xs font-semibold text-slate-800"
                                >
                                  Target completion date *
                                </label>
                                <input
                                  id={`responder-cap-target-date-${finding.id}`}
                                  type="date"
                                  required
                                  disabled={isSubmittingCap}
                                  value={draft.targetDate}
                                  data-testid={`responder-cap-target-date-${finding.id}`}
                                  onChange={(event) =>
                                    updateCapDraft(finding.id, {
                                      targetDate: event.target.value,
                                    })
                                  }
                                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                />
                              </div>
                            </div>

                            <div>
                              <label
                                htmlFor={`responder-cap-comment-${finding.id}`}
                                className="block text-xs font-semibold text-slate-800"
                              >
                                Comments (optional)
                              </label>
                              <textarea
                                id={`responder-cap-comment-${finding.id}`}
                                rows={2}
                                disabled={isSubmittingCap}
                                value={draft.comment}
                                data-testid={`responder-cap-comment-${finding.id}`}
                                onChange={(event) =>
                                  updateCapDraft(finding.id, {
                                    comment: event.target.value,
                                  })
                                }
                                placeholder="Change window, ticket reference, or compensating controls…"
                                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                              />
                            </div>

                            <div className="flex justify-end">
                              <button
                                type="submit"
                                disabled={isSubmittingCap}
                                data-testid={`responder-submit-cap-btn-${finding.id}`}
                                className="rounded-lg bg-brand px-4 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                              >
                                {isSubmittingCap
                                  ? 'Submitting…'
                                  : hasPriorRejection
                                    ? 'Submit revised corrective action plan'
                                    : 'Submit corrective action plan'}
                              </button>
                            </div>
                          </form>
                        ) : null}
                      </div>
                    );
                  })()}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </main>
  );
}
