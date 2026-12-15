'use client';

import Link from 'next/link';
import { type FormEvent, useCallback, useEffect, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditViewerMemberOptionResponse,
  type CreatedShareLinkResponse,
  type ReportSnapshotSummaryResponse,
  type ShareLinkSummaryResponse,
} from '@auditdeck/api-client';
import { DEFAULT_SHARE_LINK_EXPIRY_DAYS, MAX_SHARE_LINK_EXPIRY_DAYS } from '@auditdeck/core';

export interface ReportSharingSectionProps {
  readonly auditId: string;
  readonly snapshots: readonly ReportSnapshotSummaryResponse[];
  readonly canManageSharing: boolean;
  readonly onSharingChanged?: (() => void) | undefined;
}

const SHARE_LINK_STATUS_STYLES: Readonly<
  Record<ShareLinkSummaryResponse['status'], { readonly label: string; readonly className: string }>
> = {
  ACTIVE: {
    label: 'Active',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  EXPIRED: {
    label: 'Expired',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  REVOKED: {
    label: 'Revoked',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
};

export function ReportSharingSection({
  auditId,
  snapshots,
  canManageSharing,
  onSharingChanged,
}: ReportSharingSectionProps) {
  const latestSnapshotId = snapshots[0]?.id ?? '';
  const [selectedReportId, setSelectedReportId] = useState<string>(latestSnapshotId);

  // Viewer member sharing state
  const [viewerMembers, setViewerMembers] = useState<readonly AuditViewerMemberOptionResponse[]>(
    [],
  );
  const [selectedViewerIds, setSelectedViewerIds] = useState<readonly string[]>([]);
  const [loadingViewers, setLoadingViewers] = useState<boolean>(true);
  const [savingViewers, setSavingViewers] = useState<boolean>(false);
  const [viewersError, setViewersError] = useState<string | null>(null);
  const [viewersNotice, setViewersNotice] = useState<string | null>(null);

  // Expiring share links state
  const [shareLinks, setShareLinks] = useState<readonly ShareLinkSummaryResponse[]>([]);
  const [loadingLinks, setLoadingLinks] = useState<boolean>(true);
  const [expiryDaysInput, setExpiryDaysInput] = useState<string>(
    String(DEFAULT_SHARE_LINK_EXPIRY_DAYS),
  );
  const [creatingLink, setCreatingLink] = useState<boolean>(false);
  const [revokingLinkId, setRevokingLinkId] = useState<string | null>(null);
  const [createdLink, setCreatedLink] = useState<CreatedShareLinkResponse | null>(null);
  const [copiedNotice, setCopiedNotice] = useState<boolean>(false);
  const [linksError, setLinksError] = useState<string | null>(null);

  useEffect(() => {
    if (snapshots.length === 0) {
      return;
    }
    if (!snapshots.some((s) => s.id === selectedReportId)) {
      setSelectedReportId(snapshots[0]!.id);
    }
  }, [snapshots, selectedReportId]);

  const loadViewers = useCallback(async () => {
    if (!canManageSharing) {
      setLoadingViewers(false);
      return;
    }
    setViewersError(null);
    setLoadingViewers(true);
    try {
      const res = await apiClient.audits.listViewers(auditId);
      setViewerMembers(res.viewerMembers);
      setSelectedViewerIds(res.sharedViewerUserIds);
    } catch (err) {
      setViewersError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to load Viewer member sharing settings.',
      );
    } finally {
      setLoadingViewers(false);
    }
  }, [auditId, canManageSharing]);

  const loadShareLinks = useCallback(
    async (reportId: string) => {
      if (!canManageSharing || !reportId) {
        setLoadingLinks(false);
        return;
      }
      setLinksError(null);
      setLoadingLinks(true);
      try {
        const res = await apiClient.reports.listShareLinks(reportId);
        setShareLinks(res.shareLinks);
      } catch (err) {
        setLinksError(
          err instanceof ApiClientError || err instanceof Error
            ? err.message
            : 'Unable to load report share links.',
        );
      } finally {
        setLoadingLinks(false);
      }
    },
    [canManageSharing],
  );

  useEffect(() => {
    void loadViewers();
  }, [loadViewers]);

  useEffect(() => {
    if (selectedReportId) {
      void loadShareLinks(selectedReportId);
    }
  }, [selectedReportId, loadShareLinks]);

  if (!canManageSharing || snapshots.length === 0) {
    return null;
  }

  function handleToggleViewer(userId: string) {
    setViewersNotice(null);
    setViewersError(null);
    setSelectedViewerIds((prev) =>
      prev.includes(userId) ? prev.filter((id) => id !== userId) : [...prev, userId],
    );
  }

  async function handleSaveViewers() {
    setViewersError(null);
    setViewersNotice(null);
    setSavingViewers(true);
    try {
      const res = await apiClient.audits.setViewers(auditId, {
        viewerUserIds: [...selectedViewerIds],
      });
      setViewerMembers(res.viewerMembers);
      setSelectedViewerIds(res.sharedViewerUserIds);
      setViewersNotice(
        res.sharedViewerUserIds.length === 0
          ? 'Removed Viewer member access from this published report.'
          : res.sharedViewerUserIds.length === 1
            ? 'Shared published report with 1 Viewer member.'
            : `Shared published report with ${res.sharedViewerUserIds.length} Viewer members.`,
      );
      onSharingChanged?.();
    } catch (err) {
      setViewersError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to update Viewer member access.',
      );
    } finally {
      setSavingViewers(false);
    }
  }

  async function handleCreateShareLink(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedReportId) {
      return;
    }

    setLinksError(null);
    setCopiedNotice(false);
    const parsedDays = Number.parseInt(expiryDaysInput.trim(), 10);
    if (
      !Number.isInteger(parsedDays) ||
      parsedDays < 1 ||
      parsedDays > MAX_SHARE_LINK_EXPIRY_DAYS
    ) {
      setLinksError(`Expiry must be a whole number between 1 and ${MAX_SHARE_LINK_EXPIRY_DAYS}.`);
      return;
    }

    setCreatingLink(true);
    try {
      const created = await apiClient.reports.createShareLink(selectedReportId, {
        expiresInDays: parsedDays,
      });
      setCreatedLink(created);
      setShareLinks((prev) => [created.shareLink, ...prev]);
      onSharingChanged?.();
    } catch (err) {
      setLinksError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to create expiring share link.',
      );
    } finally {
      setCreatingLink(false);
    }
  }

  async function handleRevokeShareLink(shareLinkId: string) {
    setLinksError(null);
    setRevokingLinkId(shareLinkId);
    try {
      const res = await apiClient.shareLinks.revoke(shareLinkId);
      setShareLinks((prev) =>
        prev.map((item) => (item.id === res.shareLink.id ? res.shareLink : item)),
      );
      if (createdLink?.shareLink.id === res.shareLink.id) {
        setCreatedLink(null);
      }
      onSharingChanged?.();
    } catch (err) {
      setLinksError(
        err instanceof ApiClientError || err instanceof Error
          ? err.message
          : 'Unable to revoke share link.',
      );
    } finally {
      setRevokingLinkId(null);
    }
  }

  async function handleCopyShareLink(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedNotice(true);
    } catch {
      setCopiedNotice(false);
    }
  }

  return (
    <div
      data-testid="report-sharing-section"
      className="space-y-4 rounded-lg border border-slate-200 bg-slate-50 p-4"
    >
      <div>
        <h3 className="text-sm font-semibold text-slate-900">
          Client (Viewer) sharing &amp; expiring share links
        </h3>
        <p className="text-xs text-slate-700">
          Grant Viewer members read-only access to this published report and its Next Steps tracker,
          or create a revocable share link expiring in at most {MAX_SHARE_LINK_EXPIRY_DAYS} days
          (FR-62).
        </p>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* 1. Viewer member access */}
        <div
          data-testid="viewer-members-share-panel"
          className="space-y-3 rounded-lg border border-slate-200 bg-white p-4"
        >
          <div>
            <h4 className="text-xs font-semibold tracking-wide text-slate-900 uppercase">
              Viewer member access
            </h4>
            <p className="mt-0.5 text-xs text-slate-700">
              Shared Viewers see published reports and external evidence only, and can update status
              on remediation actions assigned to them.
            </p>
          </div>

          {viewersError ? (
            <p
              role="alert"
              data-testid="audit-viewers-error"
              className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-950"
            >
              {viewersError}
            </p>
          ) : null}

          {viewersNotice ? (
            <p
              role="status"
              data-testid="audit-viewers-saved"
              className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-950"
            >
              ✓ {viewersNotice}
            </p>
          ) : null}

          {loadingViewers ? (
            <p className="text-xs text-slate-700">Loading Viewer members…</p>
          ) : viewerMembers.length === 0 ? (
            <p data-testid="no-viewer-members-hint" className="text-xs text-slate-700">
              No organization members currently hold the <strong>Viewer (Client)</strong> role.
              Invite a Viewer from{' '}
              <Link
                href="/settings/organization"
                className="font-semibold text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Organization settings
              </Link>
              .
            </p>
          ) : (
            <fieldset className="space-y-2">
              <legend className="sr-only">Viewer members with report access</legend>
              <ul className="space-y-1.5">
                {viewerMembers.map((member) => {
                  const checked = selectedViewerIds.includes(member.userId);
                  const checkboxId = `share-viewer-${member.userId}`;
                  return (
                    <li key={member.userId}>
                      <label
                        htmlFor={checkboxId}
                        className="flex cursor-pointer items-center justify-between gap-2 rounded-lg border border-slate-200 px-3 py-2 text-xs hover:bg-slate-50"
                      >
                        <span className="flex items-center gap-2">
                          <input
                            id={checkboxId}
                            type="checkbox"
                            checked={checked}
                            data-testid={`share-viewer-checkbox-${member.userId}`}
                            onChange={() => handleToggleViewer(member.userId)}
                            className="h-4 w-4 rounded border-slate-300 text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                          <span className="font-semibold text-slate-900">{member.name}</span>
                        </span>
                        <span className="text-slate-700">{member.email}</span>
                      </label>
                    </li>
                  );
                })}
              </ul>

              <div className="pt-1">
                <button
                  type="button"
                  disabled={savingViewers}
                  data-testid="save-audit-viewers-btn"
                  onClick={() => void handleSaveViewers()}
                  className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {savingViewers ? 'Saving…' : 'Save Viewer access'}
                </button>
              </div>
            </fieldset>
          )}
        </div>

        {/* 2. Expiring share links */}
        <div
          data-testid="expiring-share-links-panel"
          className="space-y-3 rounded-lg border border-slate-200 bg-white p-4"
        >
          <div>
            <h4 className="text-xs font-semibold tracking-wide text-slate-900 uppercase">
              Expiring share links (≤ {MAX_SHARE_LINK_EXPIRY_DAYS} days)
            </h4>
            <p className="mt-0.5 text-xs text-slate-700">
              Generates a 32-byte random bearer token and stores only its SHA-256 hash. Revoke at
              any time.
            </p>
          </div>

          {linksError ? (
            <p
              role="alert"
              data-testid="share-links-error"
              className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-950"
            >
              {linksError}
            </p>
          ) : null}

          <form
            onSubmit={(event) => void handleCreateShareLink(event)}
            className="flex flex-wrap items-end gap-2.5"
          >
            <div>
              <label
                htmlFor="share-link-snapshot-select"
                className="block text-xs font-semibold text-slate-800"
              >
                Snapshot version
              </label>
              <select
                id="share-link-snapshot-select"
                value={selectedReportId}
                data-testid="share-link-snapshot-select"
                onChange={(event) => {
                  setSelectedReportId(event.target.value);
                  setCreatedLink(null);
                }}
                className="mt-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {snapshots.map((snap, idx) => (
                  <option key={snap.id} value={snap.id}>
                    v{snap.version}
                    {idx === 0 ? ' (Latest)' : ''}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="share-link-expiry-days-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Expires in (days)
              </label>
              <input
                id="share-link-expiry-days-input"
                type="number"
                min={1}
                max={MAX_SHARE_LINK_EXPIRY_DAYS}
                required
                value={expiryDaysInput}
                data-testid="share-link-expiry-days-input"
                onChange={(event) => setExpiryDaysInput(event.target.value)}
                className="mt-1 w-24 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <button
              type="submit"
              disabled={creatingLink || !selectedReportId}
              data-testid="create-share-link-btn"
              className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {creatingLink ? 'Creating…' : 'Create share link'}
            </button>
          </form>

          {createdLink ? (
            <div
              role="status"
              data-testid="created-share-link-banner"
              className="space-y-2 rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-xs text-emerald-950"
            >
              <p className="font-semibold">
                ✓ Share link created — copy now (only the SHA-256 hash is stored):
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  readOnly
                  aria-label="Created share link URL"
                  value={createdLink.shareUrl}
                  data-testid="created-share-link-url"
                  className="min-w-0 flex-1 rounded-lg border border-emerald-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
                <button
                  type="button"
                  data-testid="copy-share-link-btn"
                  onClick={() => void handleCopyShareLink(createdLink.shareUrl)}
                  className="rounded-lg border border-emerald-400 bg-white px-2.5 py-1.5 text-xs font-semibold text-emerald-950 hover:bg-emerald-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {copiedNotice ? 'Copied!' : 'Copy link'}
                </button>
              </div>
            </div>
          ) : null}

          {loadingLinks ? (
            <p className="text-xs text-slate-700">Loading share links…</p>
          ) : shareLinks.length === 0 ? (
            <p data-testid="no-share-links-hint" className="text-xs text-slate-700">
              No share links created for this snapshot yet.
            </p>
          ) : (
            <ul data-testid="share-links-list" className="divide-y divide-slate-200">
              {shareLinks.map((link) => {
                const badge = SHARE_LINK_STATUS_STYLES[link.status];
                return (
                  <li
                    key={link.id}
                    data-testid={`share-link-row-${link.id}`}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
                  >
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          data-testid={`share-link-status-${link.id}`}
                          className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${badge.className}`}
                        >
                          {badge.label}
                        </span>
                        <span className="font-semibold text-slate-900">
                          Snapshot v{link.reportVersion}
                        </span>
                      </div>
                      <p className="text-slate-700">
                        Expires <strong className="font-mono">{link.expiresAt.slice(0, 10)}</strong>
                        {link.revokedAt ? ` · Revoked ${link.revokedAt.slice(0, 10)}` : ''}
                      </p>
                    </div>

                    {link.status === 'ACTIVE' ? (
                      <button
                        type="button"
                        disabled={revokingLinkId === link.id}
                        data-testid={`revoke-share-link-btn-${link.id}`}
                        onClick={() => void handleRevokeShareLink(link.id)}
                        className="rounded-lg border border-rose-300 bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {revokingLinkId === link.id ? 'Revoking…' : 'Revoke'}
                      </button>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
