'use client';

import { useState } from 'react';

import { ApiClientError, apiClient, type AssetResponse } from '@auditdeck/api-client';

export interface AssetsWorkspacePanelProps {
  readonly auditeeId: string;
  readonly auditeeName: string;
  readonly assets: readonly AssetResponse[];
  readonly canManageAssets: boolean;
  readonly onAssetsChange: (nextAssets: readonly AssetResponse[]) => void;
  readonly onOpenRiskRegister?: (() => void) | undefined;
  readonly onReturnToChecklist: () => void;
}

const CIA_OPTIONS: ReadonlyArray<{ readonly value: number; readonly label: string }> = [
  { value: 1, label: '1 — Minimal' },
  { value: 2, label: '2 — Low' },
  { value: 3, label: '3 — Moderate' },
  { value: 4, label: '4 — High' },
  { value: 5, label: '5 — Critical' },
];

function formatAssetApiError(err: unknown, fallback: string): string {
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

export function AssetsWorkspacePanel({
  auditeeId,
  auditeeName,
  assets,
  canManageAssets,
  onAssetsChange,
  onOpenRiskRegister,
  onReturnToChecklist,
}: AssetsWorkspacePanelProps) {
  const [editingAssetId, setEditingAssetId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [assetType, setAssetType] = useState('Database');
  const [owner, setOwner] = useState('');
  const [confidentiality, setConfidentiality] = useState<number>(3);
  const [integrity, setIntegrity] = useState<number>(3);
  const [availability, setAvailability] = useState<number>(3);

  const [submitting, setSubmitting] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);

  function resetForm() {
    setEditingAssetId(null);
    setName('');
    setAssetType('Database');
    setOwner('');
    setConfidentiality(3);
    setIntegrity(3);
    setAvailability(3);
  }

  function startEditAsset(asset: AssetResponse) {
    setEditingAssetId(asset.id);
    setName(asset.name);
    setAssetType(asset.type);
    setOwner(asset.owner ?? '');
    setConfidentiality(asset.confidentiality);
    setIntegrity(asset.integrity);
    setAvailability(asset.availability);
    setErrorMessage(null);
    setNoticeMessage(null);
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManageAssets) {
      return;
    }

    const cleanName = name.trim();
    const cleanType = assetType.trim();
    if (cleanName.length === 0 || cleanType.length === 0) {
      setErrorMessage('Asset name and asset type are required.');
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    setSubmitting(true);
    try {
      if (editingAssetId === null) {
        const created = await apiClient.auditees.createAsset(auditeeId, {
          name: cleanName,
          type: cleanType,
          owner: owner.trim().length > 0 ? owner.trim() : null,
          confidentiality,
          integrity,
          availability,
        });
        onAssetsChange(created.assets);
        resetForm();
        setNoticeMessage(`Added asset "${created.asset.name}" to ${auditeeName}.`);
      } else {
        const updated = await apiClient.assets.update(editingAssetId, {
          name: cleanName,
          type: cleanType,
          owner: owner.trim().length > 0 ? owner.trim() : null,
          confidentiality,
          integrity,
          availability,
        });
        onAssetsChange(updated.assets);
        resetForm();
        setNoticeMessage(`Updated asset "${updated.asset.name}".`);
      }
    } catch (err) {
      setErrorMessage(formatAssetApiError(err, 'Unable to save asset right now.'));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDelete(asset: AssetResponse) {
    if (!canManageAssets || deletingId !== null) {
      return;
    }
    setErrorMessage(null);
    setNoticeMessage(null);
    setDeletingId(asset.id);
    try {
      const removed = await apiClient.assets.delete(asset.id);
      onAssetsChange(removed.assets);
      if (editingAssetId === asset.id) {
        resetForm();
      }
      setNoticeMessage(`Removed asset "${asset.name}".`);
    } catch (err) {
      setErrorMessage(formatAssetApiError(err, 'Unable to delete asset right now.'));
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <section
      aria-label="Auditee asset register"
      data-testid="workspace-assets-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Asset register — {auditeeName} ({assets.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Inventory of information assets scoped to <strong>{auditeeName}</strong> with
            Confidentiality, Integrity, and Availability (1–5) ratings linked to risk register
            entries (FR-100).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onOpenRiskRegister ? (
            <button
              type="button"
              data-testid="assets-open-risk-register-btn"
              onClick={onOpenRiskRegister}
              className="min-h-7 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Open risk register →
            </button>
          ) : null}
          <button
            type="button"
            data-testid="assets-return-checklist-btn"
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
          data-testid="assets-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {noticeMessage ? (
        <div
          role="status"
          data-testid="assets-notice"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-950"
        >
          {noticeMessage}
        </div>
      ) : null}

      {canManageAssets ? (
        <form
          data-testid="asset-form"
          onSubmit={(event) => void handleSubmit(event)}
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              {editingAssetId === null ? 'Add asset to auditee inventory' : 'Edit asset'}
            </h3>
            {editingAssetId !== null ? (
              <button
                type="button"
                data-testid="asset-cancel-edit-btn"
                onClick={resetForm}
                className="min-h-7 rounded-lg border border-slate-300 bg-white px-3 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel edit
              </button>
            ) : null}
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label
                htmlFor="asset-name-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Asset name *
              </label>
              <input
                id="asset-name-input"
                data-testid="asset-name-input"
                type="text"
                required
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="e.g. Customer Billing Database"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="asset-type-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Asset type *
              </label>
              <input
                id="asset-type-input"
                data-testid="asset-type-input"
                type="text"
                required
                value={assetType}
                onChange={(event) => setAssetType(event.target.value)}
                placeholder="e.g. Database, Application, Identity Store"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="asset-owner-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Asset owner
              </label>
              <input
                id="asset-owner-input"
                data-testid="asset-owner-input"
                type="text"
                value={owner}
                onChange={(event) => setOwner(event.target.value)}
                placeholder="e.g. Platform Engineering"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label
                htmlFor="asset-confidentiality-select"
                className="block text-xs font-semibold text-slate-800"
              >
                Confidentiality (1–5) *
              </label>
              <select
                id="asset-confidentiality-select"
                data-testid="asset-confidentiality-select"
                value={confidentiality}
                onChange={(event) => setConfidentiality(Number(event.target.value))}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {CIA_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="asset-integrity-select"
                className="block text-xs font-semibold text-slate-800"
              >
                Integrity (1–5) *
              </label>
              <select
                id="asset-integrity-select"
                data-testid="asset-integrity-select"
                value={integrity}
                onChange={(event) => setIntegrity(Number(event.target.value))}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {CIA_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="asset-availability-select"
                className="block text-xs font-semibold text-slate-800"
              >
                Availability (1–5) *
              </label>
              <select
                id="asset-availability-select"
                data-testid="asset-availability-select"
                value={availability}
                onChange={(event) => setAvailability(Number(event.target.value))}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {CIA_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={submitting}
              data-testid="asset-submit-btn"
              className="min-h-7 rounded-lg bg-slate-900 px-4 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {submitting ? 'Saving…' : editingAssetId === null ? 'Add asset' : 'Save asset'}
            </button>
          </div>
        </form>
      ) : null}

      {assets.length === 0 ? (
        <div
          data-testid="assets-empty-state"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center text-sm text-slate-700"
        >
          No assets recorded for {auditeeName} yet. Add critical databases, applications, or
          infrastructure assets above to link them to risk register entries.
        </div>
      ) : (
        <div
          role="region"
          aria-label="Auditee assets inventory table"
          tabIndex={0}
          className="overflow-x-auto rounded-xl border border-slate-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          <table
            data-testid="assets-table"
            className="min-w-full divide-y divide-slate-200 text-xs"
          >
            <thead className="bg-slate-50 text-left font-semibold text-slate-800">
              <tr>
                <th scope="col" className="px-3.5 py-2.5">
                  Asset
                </th>
                <th scope="col" className="px-3.5 py-2.5">
                  Type
                </th>
                <th scope="col" className="px-3.5 py-2.5">
                  Owner
                </th>
                <th scope="col" className="px-3.5 py-2.5">
                  C
                </th>
                <th scope="col" className="px-3.5 py-2.5">
                  I
                </th>
                <th scope="col" className="px-3.5 py-2.5">
                  A
                </th>
                {canManageAssets ? (
                  <th scope="col" className="px-3.5 py-2.5 text-right">
                    Actions
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white text-slate-900">
              {assets.map((asset) => (
                <tr key={asset.id} data-testid={`asset-row-${asset.id}`}>
                  <td className="px-3.5 py-2.5 font-semibold">{asset.name}</td>
                  <td className="px-3.5 py-2.5">{asset.type}</td>
                  <td className="px-3.5 py-2.5 text-slate-700">{asset.owner ?? '—'}</td>
                  <td className="px-3.5 py-2.5 font-mono font-semibold">{asset.confidentiality}</td>
                  <td className="px-3.5 py-2.5 font-mono font-semibold">{asset.integrity}</td>
                  <td className="px-3.5 py-2.5 font-mono font-semibold">{asset.availability}</td>
                  {canManageAssets ? (
                    <td className="px-3.5 py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          data-testid={`asset-edit-btn-${asset.id}`}
                          onClick={() => startEditAsset(asset)}
                          className="min-h-7 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          disabled={deletingId === asset.id}
                          data-testid={`asset-delete-btn-${asset.id}`}
                          onClick={() => void handleDelete(asset)}
                          className="min-h-7 rounded-md border border-rose-300 bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          {deletingId === asset.id ? 'Removing…' : 'Delete'}
                        </button>
                      </div>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
