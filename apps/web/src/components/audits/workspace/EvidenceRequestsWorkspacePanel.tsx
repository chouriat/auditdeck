'use client';

import { type ChangeEvent, type FormEvent, useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditItemResponse,
  type AuditResponderInvitationResponse,
  type AuditResponderResponse,
  type EvidenceRequestResponse,
} from '@auditdeck/api-client';
import {
  EVIDENCE_FILE_INPUT_ACCEPT,
  EvidenceRequestStatusValues,
  formatEvidenceByteSize,
  isAuditChecklistEditable,
  MAX_EVIDENCE_SIZE_BYTES,
  summarizeEvidenceRequests,
  type AuditStatus,
  type EvidenceRequestStatus,
} from '@auditdeck/core';

import { AuditRespondersManagerPanel } from './AuditRespondersManagerPanel';
import { EVIDENCE_REQUEST_STATUS_META } from './workspace-labels';

export interface EvidenceRequestsWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly requests: readonly EvidenceRequestResponse[];
  readonly responders: readonly AuditResponderResponse[];
  readonly pendingInvitations: readonly AuditResponderInvitationResponse[];
  readonly items: readonly AuditItemResponse[];
  readonly availableControlRefs: readonly string[];
  readonly canManageEvidenceRequests: boolean;
  readonly canManageResponders: boolean;
  readonly onRequestsChange: (next: readonly EvidenceRequestResponse[]) => void;
  readonly onRespondersChange: (next: {
    readonly responders: readonly AuditResponderResponse[];
    readonly pendingInvitations: readonly AuditResponderInvitationResponse[];
  }) => void;
  readonly onJumpToChecklistItem: (itemId: string) => void;
  readonly onReturnToChecklist: () => void;
}

type StatusFilter = 'ALL' | EvidenceRequestStatus;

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

function isRequestOverdue(req: EvidenceRequestResponse): boolean {
  if (!req.dueDate || req.status === 'ACCEPTED') {
    return false;
  }
  const dueMs = Date.parse(req.dueDate);
  return !Number.isNaN(dueMs) && dueMs < Date.now();
}

export function EvidenceRequestsWorkspacePanel({
  auditId,
  auditStatus,
  requests,
  responders,
  pendingInvitations,
  items,
  availableControlRefs,
  canManageEvidenceRequests,
  canManageResponders,
  onRequestsChange,
  onRespondersChange,
  onJumpToChecklistItem,
  onReturnToChecklist,
}: EvidenceRequestsWorkspacePanelProps) {
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [createFormOpen, setCreateFormOpen] = useState(false);

  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [requestedFromUserId, setRequestedFromUserId] = useState('');
  const [requestedFromName, setRequestedFromName] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [selectedControlRefs, setSelectedControlRefs] = useState<string[]>([]);
  const [selectedItemIds, setSelectedItemIds] = useState<string[]>([]);

  const [creating, setCreating] = useState(false);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [uploadingReqId, setUploadingReqId] = useState<string | null>(null);
  const [downloadingEvidenceId, setDownloadingEvidenceId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const isEditable = isAuditChecklistEditable(auditStatus);
  const canEditRequests = canManageEvidenceRequests && isEditable;

  const summary = useMemo(() => summarizeEvidenceRequests(requests), [requests]);

  const itemById = useMemo(() => {
    const map = new Map<string, AuditItemResponse>();
    for (const item of items) {
      map.set(item.id, item);
    }
    return map;
  }, [items]);

  const filteredRequests = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return requests.filter((req) => {
      if (statusFilter !== 'ALL' && req.status !== statusFilter) {
        return false;
      }
      if (q.length === 0) {
        return true;
      }
      const haystack = [
        req.title,
        req.description ?? '',
        req.requestedFromUser?.name ?? '',
        req.requestedFromUser?.email ?? '',
        req.requestedFromName ?? '',
        ...req.controlRefs,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [requests, searchQuery, statusFilter]);

  function handleToggleControlRef(controlRef: string, checked: boolean) {
    setSelectedControlRefs((prev) =>
      checked ? [...new Set([...prev, controlRef])] : prev.filter((ref) => ref !== controlRef),
    );
  }

  function handleToggleItemId(itemId: string, checked: boolean) {
    setSelectedItemIds((prev) =>
      checked ? [...new Set([...prev, itemId])] : prev.filter((id) => id !== itemId),
    );
  }

  async function handleCreateRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const cleanTitle = title.trim();
    if (cleanTitle.length === 0) {
      setErrorMessage('Enter a title for the evidence request.');
      return;
    }

    setErrorMessage(null);
    setCreating(true);
    try {
      const { evidenceRequest } = await apiClient.audits.createEvidenceRequest(auditId, {
        title: cleanTitle,
        description: description.trim() || null,
        requestedFromUserId: requestedFromUserId || null,
        requestedFromName: requestedFromName.trim() || null,
        dueDate: dueDate || null,
        controlRefs: selectedControlRefs,
        auditItemIds: selectedItemIds,
      });
      onRequestsChange([...requests, evidenceRequest]);
      setTitle('');
      setDescription('');
      setRequestedFromUserId('');
      setRequestedFromName('');
      setDueDate('');
      setSelectedControlRefs([]);
      setSelectedItemIds([]);
      setCreateFormOpen(false);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to create evidence request right now.',
      );
    } finally {
      setCreating(false);
    }
  }

  async function handleTransitionStatus(requestId: string, nextStatus: EvidenceRequestStatus) {
    setErrorMessage(null);
    setUpdatingId(requestId);
    try {
      const { evidenceRequest } = await apiClient.evidenceRequests.update(requestId, {
        status: nextStatus,
      });
      onRequestsChange(
        requests.map((entry) => (entry.id === evidenceRequest.id ? evidenceRequest : entry)),
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to update evidence request status.',
      );
    } finally {
      setUpdatingId(null);
    }
  }

  async function handleReassignResponder(requestId: string, nextUserId: string) {
    setErrorMessage(null);
    setUpdatingId(requestId);
    try {
      const { evidenceRequest } = await apiClient.evidenceRequests.update(requestId, {
        requestedFromUserId: nextUserId.length > 0 ? nextUserId : null,
      });
      onRequestsChange(
        requests.map((entry) => (entry.id === evidenceRequest.id ? evidenceRequest : entry)),
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to update evidence request addressee.',
      );
    } finally {
      setUpdatingId(null);
    }
  }

  async function handleUploadFileToRequest(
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
    setUploadingReqId(req.id);
    try {
      const buffer = await file.arrayBuffer();
      const sha256 = await computeBrowserSha256Hex(buffer);
      const presigned = await apiClient.evidence.presign({
        auditId,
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

      const refreshed = await apiClient.audits.listEvidenceRequests(auditId);
      onRequestsChange(refreshed.evidenceRequests);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Unable to upload evidence file.',
      );
    } finally {
      setUploadingReqId(null);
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
    <section
      aria-label="Evidence requests and auditee responders"
      data-testid="workspace-evidence-requests-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Evidence requests &amp; auditee responders
          </h2>
          <p className="mt-1 text-sm text-slate-700">
            Request documentation or artifacts from auditee responders, review submitted files, and
            accept or reject evidence per framework control or checklist item.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canEditRequests ? (
            <button
              type="button"
              data-testid="toggle-new-evidence-request-btn"
              aria-expanded={createFormOpen}
              onClick={() => {
                setErrorMessage(null);
                setCreateFormOpen((prev) => !prev);
              }}
              className="rounded-lg bg-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {createFormOpen ? 'Cancel new request' : 'New evidence request'}
            </button>
          ) : null}
          <button
            type="button"
            onClick={onReturnToChecklist}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Back to checklist
          </button>
        </div>
      </div>

      {/* Summary metrics */}
      <div
        data-testid="evidence-requests-summary-cards"
        className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6"
      >
        <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5">
          <p className="text-xs font-medium text-slate-700">Total requests</p>
          <p className="mt-1 text-lg font-semibold text-slate-900">{summary.total}</p>
        </div>
        <div className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2.5">
          <p className="text-xs font-medium text-amber-950">Requested</p>
          <p className="mt-1 text-lg font-semibold text-amber-950">{summary.byStatus.REQUESTED}</p>
        </div>
        <div className="rounded-lg border border-indigo-200 bg-indigo-50/70 px-3 py-2.5">
          <p className="text-xs font-medium text-indigo-950">Provided</p>
          <p className="mt-1 text-lg font-semibold text-indigo-950">{summary.byStatus.PROVIDED}</p>
        </div>
        <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2.5">
          <p className="text-xs font-medium text-emerald-950">Accepted</p>
          <p className="mt-1 text-lg font-semibold text-emerald-950">{summary.byStatus.ACCEPTED}</p>
        </div>
        <div className="rounded-lg border border-rose-200 bg-rose-50/70 px-3 py-2.5">
          <p className="text-xs font-medium text-rose-950">Rejected</p>
          <p className="mt-1 text-lg font-semibold text-rose-950">{summary.byStatus.REJECTED}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5">
          <p className="text-xs font-medium text-slate-700">Overdue</p>
          <p className="mt-1 text-lg font-semibold text-slate-900">{summary.overdueCount}</p>
        </div>
      </div>

      {/* Audit-scoped responder management */}
      <AuditRespondersManagerPanel
        auditId={auditId}
        auditStatus={auditStatus}
        responders={responders}
        pendingInvitations={pendingInvitations}
        canManageResponders={canManageResponders}
        idPrefix="evidence-tab-responders"
        onRespondersChange={onRespondersChange}
      />

      {errorMessage ? (
        <div
          role="alert"
          data-testid="evidence-requests-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {/* New evidence request form */}
      {createFormOpen && canEditRequests ? (
        <form
          data-testid="new-evidence-request-form"
          onSubmit={(event) => void handleCreateRequest(event)}
          className="space-y-4 rounded-xl border border-slate-300 bg-slate-50 p-4"
        >
          <h3 className="text-sm font-semibold text-slate-900">Create evidence request</h3>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label
                htmlFor="new-ev-req-title"
                className="block text-xs font-semibold text-slate-800"
              >
                Request title *
              </label>
              <input
                id="new-ev-req-title"
                type="text"
                required
                maxLength={300}
                value={title}
                data-testid="new-ev-req-title-input"
                onChange={(event) => setTitle(event.target.value)}
                placeholder="e.g. Information Security Policy (latest signed approval)"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="new-ev-req-description"
                className="block text-xs font-semibold text-slate-800"
              >
                Instructions / expected artifact details
              </label>
              <textarea
                id="new-ev-req-description"
                rows={3}
                value={description}
                data-testid="new-ev-req-description-input"
                onChange={(event) => setDescription(event.target.value)}
                placeholder="Specify scope, time period, or format expected from the responder."
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="new-ev-req-responder"
                className="block text-xs font-semibold text-slate-800"
              >
                Assigned responder
              </label>
              <select
                id="new-ev-req-responder"
                value={requestedFromUserId}
                data-testid="new-ev-req-responder-select"
                onChange={(event) => setRequestedFromUserId(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                <option value="">
                  All responders invited to this audit (visible to every responder on this audit)
                </option>
                {responders.map((responder) => (
                  <option key={responder.userId} value={responder.userId}>
                    {responder.name} ({responder.email})
                  </option>
                ))}
              </select>
              <p className="mt-1 text-xs text-slate-700">
                Requests without a specific responder selected (including requests addressed only by
                contact or team label) are visible to all responders invited to this audit.
              </p>
            </div>

            <div>
              <label
                htmlFor="new-ev-req-external-name"
                className="block text-xs font-semibold text-slate-800"
              >
                Contact or team label (optional)
              </label>
              <input
                id="new-ev-req-external-name"
                type="text"
                maxLength={200}
                value={requestedFromName}
                data-testid="new-ev-req-external-name-input"
                onChange={(event) => setRequestedFromName(event.target.value)}
                placeholder="e.g. IT Operations / SecOps"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="new-ev-req-due-date"
                className="block text-xs font-semibold text-slate-800"
              >
                Due date (optional)
              </label>
              <input
                id="new-ev-req-due-date"
                type="date"
                value={dueDate}
                data-testid="new-ev-req-due-date-input"
                onChange={(event) => setDueDate(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>

          {availableControlRefs.length > 0 ? (
            <div>
              <p className="text-xs font-semibold text-slate-800">
                Linked framework controls ({selectedControlRefs.length} selected)
              </p>
              <div
                role="region"
                aria-label="Selectable framework controls"
                tabIndex={0}
                className="mt-1.5 grid max-h-40 gap-2.5 overflow-y-auto rounded-lg border border-slate-300 bg-white p-2.5 sm:grid-cols-3 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {availableControlRefs.map((controlRef) => {
                  const checkboxId = `new-ev-req-ctrl-${controlRef.replace(/[^a-zA-Z0-9_-]/g, '_')}`;
                  return (
                    <label
                      key={controlRef}
                      htmlFor={checkboxId}
                      className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-xs text-slate-900 hover:bg-slate-100"
                    >
                      <input
                        id={checkboxId}
                        type="checkbox"
                        checked={selectedControlRefs.includes(controlRef)}
                        onChange={(event) =>
                          handleToggleControlRef(controlRef, event.target.checked)
                        }
                        className="h-4 w-4 shrink-0"
                      />
                      <code className="font-mono text-xs">{controlRef}</code>
                    </label>
                  );
                })}
              </div>
            </div>
          ) : null}

          {items.length > 0 ? (
            <div>
              <p className="text-xs font-semibold text-slate-800">
                Linked checklist items ({selectedItemIds.length} selected)
              </p>
              <div
                role="region"
                aria-label="Selectable checklist items"
                tabIndex={0}
                className="mt-1.5 grid max-h-44 gap-2.5 overflow-y-auto rounded-lg border border-slate-300 bg-white p-2.5 sm:grid-cols-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {items.map((item) => {
                  const checkboxId = `new-ev-req-item-${item.id}`;
                  return (
                    <label
                      key={item.id}
                      htmlFor={checkboxId}
                      className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-xs text-slate-900 hover:bg-slate-100"
                    >
                      <input
                        id={checkboxId}
                        type="checkbox"
                        checked={selectedItemIds.includes(item.id)}
                        onChange={(event) => handleToggleItemId(item.id, event.target.checked)}
                        className="h-4 w-4 shrink-0"
                      />
                      <span className="min-w-0 truncate">
                        <code className="font-mono font-semibold">{item.itemKey}</code> —{' '}
                        {item.title}
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setCreateFormOpen(false)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              data-testid="submit-new-evidence-request-btn"
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {creating ? 'Creating…' : 'Create request'}
            </button>
          </div>
        </form>
      ) : null}

      {/* Filter & search controls */}
      <div className="flex flex-wrap items-end justify-between gap-3 border-t border-slate-200 pt-4">
        <div
          role="group"
          aria-label="Filter evidence requests by status"
          className="flex flex-wrap items-center gap-1.5"
        >
          {(['ALL', ...EvidenceRequestStatusValues] as readonly StatusFilter[]).map((filterKey) => {
            const active = statusFilter === filterKey;
            const count = filterKey === 'ALL' ? requests.length : summary.byStatus[filterKey];
            const label =
              filterKey === 'ALL'
                ? `All (${count})`
                : `${EVIDENCE_REQUEST_STATUS_META[filterKey].label} (${count})`;
            return (
              <button
                key={filterKey}
                type="button"
                aria-pressed={active}
                data-testid={`evidence-request-filter-${filterKey}`}
                onClick={() => setStatusFilter(filterKey)}
                className={`rounded-full border px-3 py-1 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  active
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-100'
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        <div className="min-w-56">
          <label
            htmlFor="evidence-requests-search"
            className="block text-xs font-semibold text-slate-800"
          >
            Search requests
          </label>
          <input
            id="evidence-requests-search"
            type="search"
            value={searchQuery}
            data-testid="evidence-requests-search-input"
            onChange={(event) => setSearchQuery(event.target.value)}
            placeholder="Title, control ref, or responder…"
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          />
        </div>
      </div>

      {/* Request list */}
      {filteredRequests.length === 0 ? (
        <div
          data-testid="evidence-requests-empty"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-6 py-10 text-center"
        >
          <p className="text-sm font-semibold text-slate-900">
            {requests.length === 0
              ? 'No evidence requests created yet'
              : 'No evidence requests match the current filter'}
          </p>
          <p className="mt-1 text-xs text-slate-700">
            {requests.length === 0
              ? 'Create an evidence request above and invite an auditee responder to collect supporting artifacts.'
              : 'Clear the status or search filter to view all evidence requests.'}
          </p>
        </div>
      ) : (
        <ul className="space-y-4">
          {filteredRequests.map((req) => {
            const statusMeta = EVIDENCE_REQUEST_STATUS_META[req.status];
            const overdue = isRequestOverdue(req);
            const dueShort = formatDateShort(req.dueDate);
            const isBusy = updatingId === req.id || uploadingReqId === req.id;

            return (
              <li
                key={req.id}
                data-testid={`evidence-request-card-${req.id}`}
                className="space-y-3 rounded-xl border border-slate-200 bg-white p-4 shadow-2xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        data-testid={`evidence-request-status-${req.id}`}
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${statusMeta.className}`}
                      >
                        {statusMeta.icon ? <span aria-hidden="true">{statusMeta.icon}</span> : null}
                        <span>{statusMeta.label}</span>
                      </span>
                      {overdue ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-rose-300 bg-rose-50 px-2.5 py-0.5 text-xs font-semibold text-rose-950">
                          <span aria-hidden="true">⚠</span>
                          <span>Overdue</span>
                        </span>
                      ) : null}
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

                    <p className="text-xs text-slate-700">
                      <span className="font-semibold text-slate-800">Requested from:</span>{' '}
                      {req.requestedFromUser
                        ? `${req.requestedFromUser.name} (${req.requestedFromUser.email})`
                        : 'All responders invited to this audit'}
                      {req.requestedFromUserId !== null &&
                      !responders.some((r) => r.userId === req.requestedFromUserId) ? (
                        <span className="ml-1.5 inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-xs font-semibold text-amber-950">
                          <span aria-hidden="true">⚠</span>
                          <span>Access revoked — hidden until re-addressed</span>
                        </span>
                      ) : null}
                      {req.requestedFromName ? ` · ${req.requestedFromName}` : ''}
                    </p>

                    {canEditRequests ? (
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <label
                          htmlFor={`ev-req-assignee-${req.id}`}
                          className="text-xs font-semibold text-slate-800"
                        >
                          Re-address to:
                        </label>
                        <select
                          id={`ev-req-assignee-${req.id}`}
                          disabled={isBusy}
                          value={req.requestedFromUserId ?? ''}
                          data-testid={`ev-req-assignee-select-${req.id}`}
                          onChange={(event) =>
                            void handleReassignResponder(req.id, event.target.value)
                          }
                          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          <option value="">
                            All responders invited to this audit (shared across audit responders)
                          </option>
                          {req.requestedFromUserId !== null &&
                          !responders.some((r) => r.userId === req.requestedFromUserId) ? (
                            <option value={req.requestedFromUserId} disabled>
                              {req.requestedFromUser
                                ? `${req.requestedFromUser.name} (${req.requestedFromUser.email}) — access revoked`
                                : 'Revoked responder'}
                            </option>
                          ) : null}
                          {responders.map((responder) => (
                            <option key={responder.userId} value={responder.userId}>
                              {responder.name} ({responder.email})
                            </option>
                          ))}
                        </select>
                      </div>
                    ) : null}
                  </div>

                  {canEditRequests ? (
                    <div className="flex flex-wrap items-center gap-2">
                      {req.evidence.length > 0 && req.status !== 'ACCEPTED' ? (
                        <button
                          type="button"
                          disabled={isBusy}
                          data-testid={`accept-evidence-request-btn-${req.id}`}
                          onClick={() => void handleTransitionStatus(req.id, 'ACCEPTED')}
                          className="rounded-lg bg-emerald-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-900 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Accept evidence
                        </button>
                      ) : null}
                      {req.status === 'PROVIDED' || req.status === 'ACCEPTED' ? (
                        <button
                          type="button"
                          disabled={isBusy}
                          data-testid={`reject-evidence-request-btn-${req.id}`}
                          onClick={() => void handleTransitionStatus(req.id, 'REJECTED')}
                          className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Reject
                        </button>
                      ) : null}
                      {req.status === 'REJECTED' || req.status === 'ACCEPTED' ? (
                        <button
                          type="button"
                          disabled={isBusy}
                          data-testid={`reopen-evidence-request-btn-${req.id}`}
                          onClick={() => void handleTransitionStatus(req.id, 'REQUESTED')}
                          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Re-request
                        </button>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                {req.controlRefs.length > 0 || req.auditItemIds.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {req.controlRefs.map((controlRef) => (
                      <code
                        key={controlRef}
                        className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono text-xs text-emerald-950"
                      >
                        {controlRef}
                      </code>
                    ))}
                    {req.auditItemIds.map((itemId) => {
                      const linkedItem = itemById.get(itemId);
                      return (
                        <button
                          key={itemId}
                          type="button"
                          onClick={() => onJumpToChecklistItem(itemId)}
                          className="rounded border border-slate-300 bg-slate-100 px-2.5 py-1.5 font-mono text-xs font-semibold text-slate-900 hover:bg-slate-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          {linkedItem ? linkedItem.itemKey : itemId}
                        </button>
                      );
                    })}
                  </div>
                ) : null}

                {/* Attached evidence */}
                <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-slate-800">
                      Attached evidence ({req.evidence.length})
                    </p>
                    {canEditRequests ? (
                      <div>
                        <label
                          htmlFor={`auditor-req-upload-${req.id}`}
                          className="inline-block cursor-pointer rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100"
                        >
                          {uploadingReqId === req.id ? 'Uploading…' : 'Attach public file'}
                        </label>
                        <input
                          id={`auditor-req-upload-${req.id}`}
                          type="file"
                          accept={EVIDENCE_FILE_INPUT_ACCEPT}
                          disabled={isBusy}
                          data-testid={`auditor-req-upload-input-${req.id}`}
                          onChange={(event) => void handleUploadFileToRequest(req, event)}
                          className="sr-only"
                        />
                      </div>
                    ) : null}
                  </div>

                  {req.evidence.length === 0 ? (
                    <p className="text-xs text-slate-700">
                      No evidence files submitted for this request yet.
                    </p>
                  ) : (
                    <ul className="space-y-2">
                      {req.evidence.map((ev) => (
                        <li
                          key={ev.id}
                          data-testid={`evidence-request-file-${ev.id}`}
                          className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                        >
                          <div className="min-w-0">
                            <span className="font-medium text-slate-900">{ev.fileName}</span>{' '}
                            <span className="text-slate-700">
                              ({formatEvidenceByteSize(ev.size)} · uploaded by {ev.uploadedBy.name})
                            </span>
                          </div>
                          <button
                            type="button"
                            disabled={downloadingEvidenceId === ev.id}
                            data-testid={`download-request-evidence-btn-${ev.id}`}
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
  );
}
