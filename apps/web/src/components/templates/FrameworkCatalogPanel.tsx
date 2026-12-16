'use client';

import { type ChangeEvent, type FormEvent, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type FrameworkCatalogSummaryResponse,
  type FrameworkControlResponse,
} from '@auditdeck/api-client';
import { type FrameworkKind } from '@auditdeck/core';

export interface FrameworkCatalogPanelProps {
  readonly initialFrameworks: readonly FrameworkCatalogSummaryResponse[];
  readonly canImportFrameworks: boolean;
}

const FRAMEWORK_KIND_LABELS: Readonly<Record<FrameworkKind, string>> = Object.freeze({
  STANDARD: 'Standard',
  ATTESTATION: 'Attestation',
  REGULATION: 'Regulation',
  CONTRACT: 'Contract',
  CUSTOM: 'Custom',
});

function sortFrameworks(
  list: readonly FrameworkCatalogSummaryResponse[],
): FrameworkCatalogSummaryResponse[] {
  return [...list].sort((a, b) => {
    if (a.isSystem !== b.isSystem) {
      return a.isSystem ? 1 : -1;
    }
    const keyCmp = a.key.localeCompare(b.key);
    if (keyCmp !== 0) {
      return keyCmp;
    }
    return b.version - a.version;
  });
}

export function FrameworkCatalogPanel({
  initialFrameworks,
  canImportFrameworks,
}: FrameworkCatalogPanelProps) {
  const [frameworks, setFrameworks] = useState<readonly FrameworkCatalogSummaryResponse[]>(() =>
    sortFrameworks(initialFrameworks),
  );
  const [expandedFrameworkId, setExpandedFrameworkId] = useState<string | null>(null);
  const [controlsByFrameworkId, setControlsByFrameworkId] = useState<
    Readonly<Record<string, readonly FrameworkControlResponse[]>>
  >({});
  const [loadingFrameworkId, setLoadingFrameworkId] = useState<string | null>(null);

  const [showImportPanel, setShowImportPanel] = useState(false);
  const [yamlText, setYamlText] = useState('');
  const [importing, setImporting] = useState(false);
  const [importFieldErrors, setImportFieldErrors] = useState<Readonly<
    Record<string, string>
  > | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  async function handleToggleControls(frameworkId: string) {
    if (expandedFrameworkId === frameworkId) {
      setExpandedFrameworkId(null);
      return;
    }
    setExpandedFrameworkId(frameworkId);
    if (controlsByFrameworkId[frameworkId]) {
      return;
    }

    setLoadingFrameworkId(frameworkId);
    setErrorMessage(null);
    try {
      const detail = await apiClient.frameworks.getControls(frameworkId);
      setControlsByFrameworkId((prev) => ({
        ...prev,
        [frameworkId]: detail.controls,
      }));
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to load framework controls right now.',
      );
      setExpandedFrameworkId(null);
    } finally {
      setLoadingFrameworkId(null);
    }
  }

  async function handleYamlFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    setErrorMessage(null);
    setImportFieldErrors(null);
    const content = await file.text();
    setYamlText(content);
  }

  async function handleImportSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canImportFrameworks) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);
    setImportFieldErrors(null);

    if (yamlText.trim().length === 0) {
      setErrorMessage('Paste or choose a compliance framework YAML file before importing.');
      return;
    }

    setImporting(true);
    try {
      const imported = await apiClient.frameworks.importYaml({ yaml: yamlText });
      const createdSummaries = imported.frameworks.map((entry) => entry.framework);
      setFrameworks((prev) => sortFrameworks([...prev, ...createdSummaries]));
      setControlsByFrameworkId((prev) => {
        const next = { ...prev };
        for (const entry of imported.frameworks) {
          next[entry.framework.id] = entry.controls;
        }
        return next;
      });
      setYamlText('');
      setShowImportPanel(false);
      setStatusMessage(
        `Imported ${createdSummaries.length} compliance ${createdSummaries.length === 1 ? 'framework' : 'frameworks'} (${createdSummaries.map((fw) => fw.key).join(', ')}).`,
      );
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMessage(err.message);
        if (err.fields && Object.keys(err.fields).length > 0) {
          setImportFieldErrors(err.fields);
        }
      } else {
        setErrorMessage('Unable to import compliance framework YAML right now.');
      }
    } finally {
      setImporting(false);
    }
  }

  return (
    <section
      aria-label="Compliance framework catalog"
      data-testid="framework-catalog-section"
      className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Compliance framework catalog ({frameworks.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Built-in and organization-imported compliance frameworks used by checklist control
            mappings (FR-97).
          </p>
        </div>

        {canImportFrameworks ? (
          <button
            type="button"
            data-testid="toggle-framework-import-btn"
            aria-expanded={showImportPanel}
            onClick={() => {
              setErrorMessage(null);
              setImportFieldErrors(null);
              setShowImportPanel((prev) => !prev);
            }}
            className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            {showImportPanel ? 'Close framework import' : 'Import framework YAML'}
          </button>
        ) : null}
      </div>

      {statusMessage ? (
        <div
          role="status"
          data-testid="framework-catalog-status-banner"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2 text-xs font-medium text-emerald-950"
        >
          {statusMessage}
        </div>
      ) : null}

      {errorMessage ? (
        <div
          role="alert"
          data-testid="framework-catalog-error-banner"
          className="space-y-1.5 rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-950"
        >
          <p className="font-semibold">{errorMessage}</p>
          {importFieldErrors ? (
            <ul data-testid="framework-import-field-errors" className="list-disc space-y-0.5 pl-4">
              {Object.entries(importFieldErrors).map(([fieldPath, msg]) => (
                <li key={fieldPath}>
                  <code className="font-mono font-semibold">{fieldPath}</code>: {msg}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      {showImportPanel && canImportFrameworks ? (
        <form
          data-testid="framework-import-form"
          onSubmit={(e) => void handleImportSubmit(e)}
          className="space-y-3 rounded-xl border border-slate-300 bg-slate-50 p-4"
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="framework-yaml-file-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Load from .yaml / .yml file (optional)
              </label>
              <input
                id="framework-yaml-file-input"
                type="file"
                accept=".yaml,.yml,text/yaml,application/x-yaml"
                onChange={(e) => void handleYamlFileChange(e)}
                className="mt-1 block w-full text-xs text-slate-800 file:mr-3 file:rounded-md file:border file:border-slate-300 file:bg-white file:px-2.5 file:py-1 file:text-xs file:font-semibold file:text-slate-800 hover:file:bg-slate-100"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="framework-yaml-textarea"
              className="block text-xs font-semibold text-slate-800"
            >
              Framework catalog YAML *
            </label>
            <textarea
              id="framework-yaml-textarea"
              data-testid="framework-yaml-textarea"
              rows={8}
              value={yamlText}
              onChange={(e) => setYamlText(e.target.value)}
              placeholder={`key: CUSTOM-2026\nname: Custom Security Baseline\nkind: CUSTOM\ncontrols:\n  - id: CB-1.1\n    title: Information security charter`}
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setShowImportPanel(false);
                setErrorMessage(null);
                setImportFieldErrors(null);
              }}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={importing}
              data-testid="submit-framework-import-btn"
              className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {importing ? 'Importing…' : 'Validate & import framework'}
            </button>
          </div>
        </form>
      ) : null}

      <ul className="divide-y divide-slate-200">
        {frameworks.map((fw) => {
          const isExpanded = expandedFrameworkId === fw.id;
          const loadedControls = controlsByFrameworkId[fw.id];
          const isLoading = loadingFrameworkId === fw.id;

          return (
            <li key={fw.id} data-testid={`framework-card-${fw.key}`} className="py-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-slate-900">{fw.name}</span>
                    <code className="rounded border border-slate-300 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-800">
                      {fw.key}
                    </code>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                        fw.isSystem
                          ? 'border-slate-300 bg-slate-100 text-slate-800'
                          : 'border-indigo-300 bg-indigo-50 text-indigo-950'
                      }`}
                    >
                      {fw.isSystem ? 'System' : 'Organization'} · v{fw.version}
                    </span>
                    <span className="rounded border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700">
                      {FRAMEWORK_KIND_LABELS[fw.kind]}
                    </span>
                  </div>
                  <p className="text-xs text-slate-700">{fw.controlCount} controls</p>
                </div>

                <button
                  type="button"
                  data-testid={`framework-view-controls-btn-${fw.key}`}
                  aria-expanded={isExpanded}
                  onClick={() => void handleToggleControls(fw.id)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {isLoading
                    ? 'Loading…'
                    : isExpanded
                      ? 'Hide controls'
                      : `View controls (${fw.controlCount})`}
                </button>
              </div>

              {isExpanded && loadedControls ? (
                <div
                  role="region"
                  aria-label={`${fw.name} controls`}
                  tabIndex={0}
                  data-testid={`framework-controls-list-${fw.key}`}
                  className="mt-3 max-h-72 overflow-y-auto rounded-lg border border-slate-200 bg-slate-50 p-3 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  <ul className="space-y-1.5 text-xs">
                    {loadedControls.map((ctrl) => (
                      <li
                        key={ctrl.id}
                        className="flex flex-wrap items-baseline gap-2 border-b border-slate-200/70 pb-1.5 last:border-b-0 last:pb-0"
                      >
                        <code className="font-mono font-bold text-slate-900">
                          {ctrl.controlRef}
                        </code>
                        <span className="text-slate-800">{ctrl.title}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
