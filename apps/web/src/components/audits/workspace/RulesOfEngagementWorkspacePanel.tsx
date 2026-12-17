'use client';

import { useEffect, useMemo, useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditDetailEnvelopeResponse,
  type AuditDetailResponse,
  type AuditEvidenceResponse,
} from '@auditdeck/api-client';
import {
  EVIDENCE_FILE_INPUT_ACCEPT,
  extractRulesOfEngagementFromDetails,
  formatEvidenceByteSize,
  isRulesOfEngagementSigned,
  MAX_EVIDENCE_SIZE_BYTES,
} from '@auditdeck/core';

export interface RulesOfEngagementWorkspacePanelProps {
  readonly audit: AuditDetailResponse;
  readonly evidenceList: readonly AuditEvidenceResponse[];
  readonly isEditableAudit: boolean;
  readonly canUpdateAudit: boolean;
  readonly canManageEvidence: boolean;
  readonly onAuditEnvelopeUpdated: (envelope: AuditDetailEnvelopeResponse) => void;
  readonly onEvidenceCreated: (evidence: AuditEvidenceResponse) => void;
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

function splitNonEmptyLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function readPentestBucket(
  objectiveDetails: Readonly<Record<string, unknown>>,
): Readonly<Record<string, unknown>> {
  const raw = Object.hasOwn(objectiveDetails, 'PENETRATION_SOCIAL_ENGINEERING')
    ? objectiveDetails['PENETRATION_SOCIAL_ENGINEERING']
    : null;
  if (typeof raw === 'object' && raw !== null && !Array.isArray(raw)) {
    return raw as Readonly<Record<string, unknown>>;
  }
  return {};
}

function formatTestApproach(raw: unknown): string {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return 'Not specified';
  }
  switch (raw.trim()) {
    case 'BLACK_BOX':
      return 'Black-box (unauthenticated / zero prior knowledge)';
    case 'GREY_BOX':
      return 'Grey-box (scoped credentials & partial architecture)';
    case 'WHITE_BOX':
      return 'White-box (full source, architecture & privileged access)';
    default:
      return raw.trim();
  }
}

export function RulesOfEngagementWorkspacePanel({
  audit,
  evidenceList,
  isEditableAudit,
  canUpdateAudit,
  canManageEvidence,
  onAuditEnvelopeUpdated,
  onEvidenceCreated,
  onReturnToChecklist,
}: RulesOfEngagementWorkspacePanelProps) {
  const pentestBucket = useMemo(
    () => readPentestBucket(audit.objectiveDetails),
    [audit.objectiveDetails],
  );
  const currentRoe = useMemo(
    () => extractRulesOfEngagementFromDetails(audit.objectiveDetails),
    [audit.objectiveDetails],
  );
  const roeSigned = useMemo(
    () => isRulesOfEngagementSigned(audit.objectiveDetails),
    [audit.objectiveDetails],
  );

  const [allowedTechniquesText, setAllowedTechniquesText] = useState(() =>
    currentRoe ? currentRoe.allowedTechniques.join('\n') : '',
  );
  const [forbiddenTechniquesText, setForbiddenTechniquesText] = useState(() =>
    currentRoe ? currentRoe.forbiddenTechniques.join('\n') : '',
  );
  const [testingWindows, setTestingWindows] = useState(() => currentRoe?.testingWindows ?? '');
  const [sourceIpsText, setSourceIpsText] = useState(() =>
    currentRoe ? currentRoe.sourceIps.join('\n') : '',
  );
  const [emergencyStopContact, setEmergencyStopContact] = useState(
    () => currentRoe?.emergencyStopContact ?? '',
  );
  const [dataHandling, setDataHandling] = useState(() => currentRoe?.dataHandling ?? '');
  const [signedBy, setSignedBy] = useState(() => currentRoe?.signedBy ?? '');
  const [signedDate, setSignedDate] = useState(() =>
    currentRoe?.signedDate ? currentRoe.signedDate.slice(0, 10) : '',
  );
  const [documentEvidenceId, setDocumentEvidenceId] = useState(
    () => currentRoe?.documentEvidenceId ?? '',
  );

  const [uploadingDoc, setUploadingDoc] = useState(false);
  const [downloadingDoc, setDownloadingDoc] = useState(false);
  const [savingRoe, setSavingRoe] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setAllowedTechniquesText(currentRoe ? currentRoe.allowedTechniques.join('\n') : '');
    setForbiddenTechniquesText(currentRoe ? currentRoe.forbiddenTechniques.join('\n') : '');
    setTestingWindows(currentRoe?.testingWindows ?? '');
    setSourceIpsText(currentRoe ? currentRoe.sourceIps.join('\n') : '');
    setEmergencyStopContact(currentRoe?.emergencyStopContact ?? '');
    setDataHandling(currentRoe?.dataHandling ?? '');
    setSignedBy(currentRoe?.signedBy ?? '');
    setSignedDate(currentRoe?.signedDate ? currentRoe.signedDate.slice(0, 10) : '');
    setDocumentEvidenceId(currentRoe?.documentEvidenceId ?? '');
  }, [currentRoe]);

  const canEditRoe = canUpdateAudit && isEditableAudit;
  const canUploadDoc = canManageEvidence && isEditableAudit;

  const selectedEvidence = useMemo(
    () =>
      documentEvidenceId.trim().length > 0
        ? (evidenceList.find((ev) => ev.id === documentEvidenceId.trim()) ?? null)
        : null,
    [documentEvidenceId, evidenceList],
  );

  async function handleUploadSignedDocument(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canUploadDoc) {
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);

    if (file.size === 0) {
      setErrorMessage('Signed Rules of Engagement document must not be empty.');
      event.target.value = '';
      return;
    }
    if (file.size > MAX_EVIDENCE_SIZE_BYTES) {
      setErrorMessage(
        `Signed Rules of Engagement document exceeds maximum size of ${formatEvidenceByteSize(MAX_EVIDENCE_SIZE_BYTES)}.`,
      );
      event.target.value = '';
      return;
    }

    setUploadingDoc(true);
    try {
      const buffer = await file.arrayBuffer();
      const sha256 = await computeBrowserSha256Hex(buffer);

      const presigned = await apiClient.evidence.presign({
        auditId: audit.id,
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
      setDocumentEvidenceId(confirmed.evidence.id);
      if (signedDate.trim().length === 0) {
        setSignedDate(new Date().toISOString().slice(0, 10));
      }
      setNoticeMessage(
        `Uploaded signed RoE document "${confirmed.evidence.fileName}". Complete signer fields and save to activate.`,
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Unable to upload signed Rules of Engagement document right now.',
      );
    } finally {
      setUploadingDoc(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  }

  async function handleDownloadSignedDocument() {
    if (!selectedEvidence || downloadingDoc) {
      return;
    }
    setDownloadingDoc(true);
    setErrorMessage(null);
    try {
      const download = await apiClient.evidence.getDownloadUrl(selectedEvidence.id);
      window.open(download.downloadUrl, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to download signed Rules of Engagement document.',
      );
    } finally {
      setDownloadingDoc(false);
    }
  }

  async function handleSaveRulesOfEngagement(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditRoe) {
      return;
    }

    const allowedTechniques = splitNonEmptyLines(allowedTechniquesText);
    const forbiddenTechniques = splitNonEmptyLines(forbiddenTechniquesText);
    const sourceIps = splitNonEmptyLines(sourceIpsText);
    const cleanWindows = testingWindows.trim();
    const cleanStopContact = emergencyStopContact.trim();
    const cleanDataHandling = dataHandling.trim();
    const cleanSignedBy = signedBy.trim();
    const cleanSignedDate = signedDate.trim();
    const cleanDocId = documentEvidenceId.trim();

    if (allowedTechniques.length === 0) {
      setErrorMessage('Enter at least one allowed technique.');
      return;
    }
    if (cleanStopContact.length === 0) {
      setErrorMessage('Emergency stop contact is required.');
      return;
    }
    if (cleanDataHandling.length === 0) {
      setErrorMessage('Data-handling rules are required.');
      return;
    }
    if ((cleanSignedDate.length > 0 || cleanDocId.length > 0) && cleanSignedBy.length === 0) {
      setErrorMessage('Signer name and role are required when attaching a signed RoE document.');
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    setSavingRoe(true);
    try {
      const nextRoe: Record<string, unknown> = {
        allowedTechniques,
        forbiddenTechniques,
        ...(cleanWindows.length > 0
          ? { testingWindows: cleanWindows }
          : currentRoe?.testingWindows !== undefined
            ? { testingWindows: null }
            : {}),
        sourceIps,
        emergencyStopContact: cleanStopContact,
        dataHandling: cleanDataHandling,
        ...(cleanSignedBy.length > 0
          ? { signedBy: cleanSignedBy }
          : currentRoe?.signedBy !== undefined
            ? { signedBy: null }
            : {}),
        ...(cleanSignedDate.length > 0
          ? { signedDate: cleanSignedDate }
          : currentRoe?.signedDate !== undefined
            ? { signedDate: null }
            : {}),
        ...(cleanDocId.length > 0
          ? { documentEvidenceId: cleanDocId }
          : currentRoe?.documentEvidenceId !== undefined
            ? { documentEvidenceId: null }
            : {}),
      };

      const updatedEnvelope = await apiClient.audits.update(audit.id, {
        objectiveDetails: {
          PENETRATION_SOCIAL_ENGINEERING: {
            ...pentestBucket,
            rulesOfEngagement: nextRoe,
          },
        },
      });
      onAuditEnvelopeUpdated(updatedEnvelope);
      setNoticeMessage(
        isRulesOfEngagementSigned(updatedEnvelope.audit.objectiveDetails)
          ? 'Saved and signed Rules of Engagement. The engagement may now transition past DRAFT.'
          : 'Saved draft Rules of Engagement. Upload the signed RoE document and record signer details before starting the audit.',
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to save Rules of Engagement right now.',
      );
    } finally {
      setSavingRoe(false);
    }
  }

  return (
    <section
      aria-label="Rules of engagement"
      data-testid="workspace-rules-of-engagement-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-lg font-semibold text-slate-900">Rules of engagement</h2>
            <span
              data-testid="roe-status-badge"
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                roeSigned
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                  : 'border-amber-300 bg-amber-50 text-amber-950'
              }`}
            >
              <span aria-hidden="true">{roeSigned ? '✓' : '⚠'}</span>
              <span>{roeSigned ? 'Signed & verified' : 'Unsigned — blocks start'}</span>
            </span>
          </div>
          <p className="text-xs text-slate-700">
            Authorized penetration testing techniques, emergency stop contact, data-handling rules,
            and signed RoE evidence document required before transitioning DRAFT → IN_PROGRESS
            (FR-99).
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

      <div className="grid gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs sm:grid-cols-3">
        <div>
          <p className="font-semibold text-slate-700">Test approach</p>
          <p data-testid="roe-test-approach" className="mt-0.5 font-medium text-slate-900">
            {formatTestApproach(pentestBucket['testApproach'])}
          </p>
        </div>
        <div>
          <p className="font-semibold text-slate-700">Start gate (DRAFT → IN_PROGRESS)</p>
          <p className="mt-0.5 font-medium text-slate-900">
            {roeSigned
              ? `Satisfied — signed by ${currentRoe?.signedBy ?? ''}`
              : 'Blocked until signed RoE document is attached'}
          </p>
        </div>
        <div>
          <p className="font-semibold text-slate-700">Signed document</p>
          <p className="mt-0.5 font-medium text-slate-900">
            {selectedEvidence ? selectedEvidence.fileName : 'No evidence document attached'}
          </p>
        </div>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          data-testid="roe-error-banner"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {noticeMessage ? (
        <div
          role="status"
          data-testid="roe-notice-banner"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-950"
        >
          {noticeMessage}
        </div>
      ) : null}

      <form
        data-testid="roe-form"
        onSubmit={(event) => void handleSaveRulesOfEngagement(event)}
        className="space-y-5"
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor="roe-allowed-techniques"
              className="block text-xs font-semibold text-slate-800"
            >
              Allowed techniques (one per line) <span className="text-rose-700">*</span>
            </label>
            <textarea
              id="roe-allowed-techniques"
              data-testid="roe-allowed-techniques-input"
              rows={3}
              disabled={!canEditRoe}
              value={allowedTechniquesText}
              onChange={(event) => setAllowedTechniquesText(event.target.value)}
              placeholder="e.g. Authenticated OWASP Top 10 web & API testing"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-forbidden-techniques"
              className="block text-xs font-semibold text-slate-800"
            >
              Forbidden techniques (one per line, optional)
            </label>
            <textarea
              id="roe-forbidden-techniques"
              data-testid="roe-forbidden-techniques-input"
              rows={3}
              disabled={!canEditRoe}
              value={forbiddenTechniquesText}
              onChange={(event) => setForbiddenTechniquesText(event.target.value)}
              placeholder="e.g. Volumetric denial of service (DoS/DDoS)"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-emergency-stop"
              className="block text-xs font-semibold text-slate-800"
            >
              Emergency stop contact <span className="text-rose-700">*</span>
            </label>
            <input
              id="roe-emergency-stop"
              data-testid="roe-emergency-stop-input"
              type="text"
              disabled={!canEditRoe}
              value={emergencyStopContact}
              onChange={(event) => setEmergencyStopContact(event.target.value)}
              placeholder="e.g. SOC Duty Lead (+1-555-0199 / soc@example.com)"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-testing-windows"
              className="block text-xs font-semibold text-slate-800"
            >
              Testing windows (optional)
            </label>
            <input
              id="roe-testing-windows"
              data-testid="roe-testing-windows-input"
              type="text"
              disabled={!canEditRoe}
              value={testingWindows}
              onChange={(event) => setTestingWindows(event.target.value)}
              placeholder="e.g. Mon–Fri 08:00–18:00 UTC"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label htmlFor="roe-source-ips" className="block text-xs font-semibold text-slate-800">
              Source IP addresses / CIDR ranges (one per line, optional)
            </label>
            <textarea
              id="roe-source-ips"
              data-testid="roe-source-ips-input"
              rows={2}
              disabled={!canEditRoe}
              value={sourceIpsText}
              onChange={(event) => setSourceIpsText(event.target.value)}
              placeholder="e.g. 198.51.100.24/32"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-data-handling"
              className="block text-xs font-semibold text-slate-800"
            >
              Data-handling &amp; destruction rules <span className="text-rose-700">*</span>
            </label>
            <textarea
              id="roe-data-handling"
              data-testid="roe-data-handling-input"
              rows={2}
              disabled={!canEditRoe}
              value={dataHandling}
              onChange={(event) => setDataHandling(event.target.value)}
              placeholder="e.g. Redact PII in screenshots and purge exploit artifacts within 7 days"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>
        </div>

        <fieldset className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4">
          <legend className="px-1 text-xs font-semibold text-slate-900">
            Signed Rules of Engagement document &amp; authorization sign-off
          </legend>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="roe-document-upload"
                className="block text-xs font-semibold text-slate-800"
              >
                Upload signed RoE document (evidence)
              </label>
              <input
                ref={fileInputRef}
                id="roe-document-upload"
                data-testid="roe-document-upload-input"
                type="file"
                accept={EVIDENCE_FILE_INPUT_ACCEPT}
                disabled={!canUploadDoc || uploadingDoc}
                onChange={(event) => void handleUploadSignedDocument(event)}
                className="mt-1 block w-full text-xs text-slate-700 file:mr-3 file:min-h-7 file:rounded-lg file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-800 hover:file:bg-slate-100 disabled:opacity-50"
              />
              {uploadingDoc ? (
                <p className="mt-1 text-xs font-medium text-slate-700">Uploading signed RoE…</p>
              ) : null}
            </div>

            <div>
              <label
                htmlFor="roe-document-evidence-select"
                className="block text-xs font-semibold text-slate-800"
              >
                Signed RoE evidence document
              </label>
              <div className="mt-1 flex items-center gap-2">
                <select
                  id="roe-document-evidence-select"
                  data-testid="roe-document-evidence-select"
                  disabled={!canEditRoe}
                  value={documentEvidenceId}
                  onChange={(event) => setDocumentEvidenceId(event.target.value)}
                  className="block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  <option value="">Select uploaded signed RoE evidence…</option>
                  {evidenceList.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      {ev.fileName} ({formatEvidenceByteSize(ev.size)})
                    </option>
                  ))}
                </select>
                {selectedEvidence ? (
                  <button
                    type="button"
                    data-testid="roe-document-download-btn"
                    disabled={downloadingDoc}
                    onClick={() => void handleDownloadSignedDocument()}
                    className="min-h-8 shrink-0 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {downloadingDoc ? 'Opening…' : 'Download'}
                  </button>
                ) : null}
              </div>
            </div>

            <div>
              <label htmlFor="roe-signed-by" className="block text-xs font-semibold text-slate-800">
                Signed by (name &amp; title)
              </label>
              <input
                id="roe-signed-by"
                data-testid="roe-signed-by-input"
                type="text"
                disabled={!canEditRoe}
                value={signedBy}
                onChange={(event) => setSignedBy(event.target.value)}
                placeholder="e.g. Dana Director, VP Security"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="roe-signed-date"
                className="block text-xs font-semibold text-slate-800"
              >
                Signed date
              </label>
              <input
                id="roe-signed-date"
                data-testid="roe-signed-date-input"
                type="date"
                disabled={!canEditRoe}
                value={signedDate}
                onChange={(event) => setSignedDate(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>
        </fieldset>

        {canEditRoe ? (
          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="submit"
              data-testid="roe-save-btn"
              disabled={savingRoe || uploadingDoc}
              className="min-h-9 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {savingRoe ? 'Saving…' : 'Save rules of engagement'}
            </button>
          </div>
        ) : (
          <p className="text-xs text-slate-600">
            {isEditableAudit
              ? 'Only an Owner or Lead Auditor can modify or sign the Rules of Engagement.'
              : `Rules of Engagement are read-only while the audit is ${audit.status}.`}
          </p>
        )}
      </form>
    </section>
  );
}
