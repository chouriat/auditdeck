'use client';

import Link from 'next/link';
import { type ChangeEvent, useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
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
  const [uploadingReqId, setUploadingReqId] = useState<string | null>(null);
  const [submittingReqId, setSubmittingReqId] = useState<string | null>(null);
  const [downloadingEvidenceId, setDownloadingEvidenceId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const summary = useMemo(() => summarizeEvidenceRequests(requests), [requests]);
  const auditStatusMeta = AUDIT_STATUS_META[initialData.audit.status];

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
                <span aria-hidden="true">{auditStatusMeta.icon}</span>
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

            <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
              {initialData.audit.title}
            </h1>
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
                          <span aria-hidden="true">{statusMeta.icon}</span>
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
                        className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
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
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Shared findings ({initialData.sharedFindings.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Findings shared with your organization by the audit team.
          </p>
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
                        <span aria-hidden="true">{classificationMeta.icon}</span>
                        <span>{classificationMeta.label}</span>
                      </span>
                    ) : (
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${severityMeta.className}`}
                      >
                        <span aria-hidden="true">{severityMeta.icon}</span>
                        <span>{severityMeta.label}</span>
                      </span>
                    )}
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${statusMeta.className}`}
                    >
                      <span aria-hidden="true">{statusMeta.icon}</span>
                      <span>{statusMeta.label}</span>
                    </span>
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
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </main>
  );
}
