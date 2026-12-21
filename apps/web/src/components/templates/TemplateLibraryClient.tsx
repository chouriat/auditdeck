'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { type ChangeEvent, type FormEvent, useState } from 'react';

import { ApiClientError, apiClient, type TemplateSummaryResponse } from '@auditdeck/api-client';

import {
  AUDIT_OBJECTIVE_LABELS,
  AUDIT_PARTY_LABELS,
  suggestAvailableCloneKey,
} from './template-labels';

export interface TemplateLibraryClientProps {
  readonly initialTemplates: readonly TemplateSummaryResponse[];
  readonly canEditTemplates: boolean;
}

type ScopeFilter = 'all' | 'system' | 'org';

function sortTemplates(items: readonly TemplateSummaryResponse[]): TemplateSummaryResponse[] {
  return [...items].sort((a, b) => {
    if (a.isSystem !== b.isSystem) {
      return a.isSystem ? 1 : -1;
    }
    return a.name.localeCompare(b.name);
  });
}

export function TemplateLibraryClient({
  initialTemplates,
  canEditTemplates,
}: TemplateLibraryClientProps) {
  const router = useRouter();
  const [templates, setTemplates] = useState<readonly TemplateSummaryResponse[]>(() =>
    sortTemplates(initialTemplates),
  );
  const [scopeFilter, setScopeFilter] = useState<ScopeFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');

  // Clone form state
  const [cloningTemplateId, setCloningTemplateId] = useState<string | null>(null);
  const [cloneName, setCloneName] = useState('');
  const [cloneKey, setCloneKey] = useState('');
  const [clonePending, setClonePending] = useState(false);

  // YAML import state
  const [showImportPanel, setShowImportPanel] = useState(false);
  const [importYamlText, setImportYamlText] = useState('');
  const [importPending, setImportPending] = useState(false);
  const [importFieldErrors, setImportFieldErrors] = useState<Readonly<
    Record<string, string>
  > | null>(null);

  // Global feedback banners
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const systemCount = templates.filter((item) => item.isSystem).length;
  const orgCount = templates.filter((item) => !item.isSystem).length;

  const existingKeys = new Set(templates.map((tpl) => tpl.key));

  const filteredTemplates = templates.filter((tpl) => {
    if (scopeFilter === 'system' && !tpl.isSystem) {
      return false;
    }
    if (scopeFilter === 'org' && tpl.isSystem) {
      return false;
    }
    const q = searchQuery.trim().toLowerCase();
    if (q.length > 0) {
      return (
        tpl.name.toLowerCase().includes(q) ||
        tpl.key.toLowerCase().includes(q) ||
        (tpl.description?.toLowerCase().includes(q) ?? false)
      );
    }
    return true;
  });

  function openCloneForm(template: TemplateSummaryResponse) {
    setErrorMessage(null);
    setStatusMessage(null);
    setCloningTemplateId(template.id);
    setCloneName(`${template.name} (Copy)`);
    setCloneKey(suggestAvailableCloneKey(template.key, existingKeys));
  }

  async function handleCloneSubmit(event: FormEvent<HTMLFormElement>, sourceId: string) {
    event.preventDefault();
    if (!canEditTemplates) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);

    const trimmedName = cloneName.trim();
    const trimmedKey = cloneKey.trim();
    if (trimmedName.length === 0 || trimmedKey.length === 0) {
      setErrorMessage('Enter both a name and a kebab-case key for the cloned template.');
      return;
    }

    setClonePending(true);
    try {
      const { template } = await apiClient.templates.clone(sourceId, {
        name: trimmedName,
        key: trimmedKey,
      });
      setTemplates((prev) => sortTemplates([...prev, template]));
      setCloningTemplateId(null);
      setStatusMessage(`Cloned template "${template.name}" (${template.key}).`);
      router.push(`/templates/${template.id}`);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to clone template right now.',
      );
    } finally {
      setClonePending(false);
    }
  }

  async function handleYamlFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    try {
      const text = await file.text();
      setImportYamlText(text);
      setImportFieldErrors(null);
      setErrorMessage(null);
    } catch {
      setErrorMessage('Unable to read the selected YAML file.');
    }
  }

  async function handleImportSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditTemplates) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);
    setImportFieldErrors(null);

    if (importYamlText.trim().length === 0) {
      setErrorMessage('Paste or select a YAML checklist template to import.');
      return;
    }

    setImportPending(true);
    try {
      const { template } = await apiClient.templates.importYaml({
        yaml: importYamlText,
      });
      setTemplates((prev) => sortTemplates([...prev, template]));
      setImportYamlText('');
      setShowImportPanel(false);
      setStatusMessage(
        `Imported template "${template.name}" (${template.key} v${template.latestVersion}).`,
      );
      router.refresh();
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMessage(err.message);
        if (err.fields && Object.keys(err.fields).length > 0) {
          setImportFieldErrors(err.fields);
        }
      } else {
        setErrorMessage('Unable to import YAML template right now.');
      }
    } finally {
      setImportPending(false);
    }
  }

  return (
    <div className="space-y-8">
      <section aria-label="Template summary metrics" className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium text-slate-500">Total templates</p>
          <p className="font-display tabular mt-2 text-4xl leading-none font-bold text-slate-900">
            {templates.length}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium text-slate-500">System templates</p>
          <p className="font-display tabular mt-2 text-4xl leading-none font-bold text-slate-900">
            {systemCount}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium text-slate-500">Organization templates</p>
          <p className="font-display tabular mt-2 text-4xl leading-none font-bold text-slate-900">
            {orgCount}
          </p>
        </div>
      </section>

      {statusMessage ? (
        <div
          role="status"
          className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-950"
        >
          {statusMessage}
        </div>
      ) : null}

      {errorMessage ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-950"
        >
          <p className="font-medium">{errorMessage}</p>
          {importFieldErrors ? (
            <ul
              data-testid="yaml-import-errors"
              className="mt-2 list-disc space-y-1 pl-5 text-xs text-rose-900"
            >
              {Object.entries(importFieldErrors).map(([fieldPath, msg]) => (
                <li key={fieldPath}>
                  <code className="rounded bg-rose-100 px-1.5 py-0.5 font-mono font-semibold text-rose-950">
                    {fieldPath}
                  </code>
                  : {msg}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      <section
        aria-label="Template controls"
        className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-4 shadow-xs"
      >
        <div className="flex flex-wrap items-center gap-3">
          <div role="group" aria-label="Filter templates by ownership" className="flex gap-1.5">
            {(
              [
                ['all', `All (${templates.length})`],
                ['org', `Organization (${orgCount})`],
                ['system', `System (${systemCount})`],
              ] as const
            ).map(([value, label]) => (
              <button
                key={value}
                type="button"
                aria-pressed={scopeFilter === value}
                onClick={() => setScopeFilter(value)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  scopeFilter === value
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div>
            <label htmlFor="template-search-input" className="sr-only">
              Search templates
            </label>
            <input
              id="template-search-input"
              type="search"
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
              placeholder="Search by name or key…"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>
        </div>

        {canEditTemplates ? (
          <button
            type="button"
            aria-expanded={showImportPanel}
            onClick={() => {
              setShowImportPanel((prev) => !prev);
              setErrorMessage(null);
              setImportFieldErrors(null);
            }}
            className="inline-flex items-center justify-center rounded-lg bg-brand px-3.5 py-2 text-sm font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            {showImportPanel ? 'Close YAML import' : 'Import YAML'}
          </button>
        ) : null}
      </section>

      {canEditTemplates && showImportPanel ? (
        <section
          aria-label="Import template from YAML"
          className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <h2 className="text-lg font-semibold text-slate-900">Import template from YAML</h2>
          <p className="mt-1 text-sm text-slate-600">
            Upload or paste a checklist YAML file conforming to SPEC §8.1. Item keys must be unique
            across templates and control references must exist in the framework catalog.
          </p>

          <form onSubmit={handleImportSubmit} className="mt-4 space-y-4">
            <div>
              <label
                htmlFor="template-yaml-file"
                className="block text-sm font-medium text-slate-800"
              >
                Load YAML file (optional)
              </label>
              <input
                id="template-yaml-file"
                type="file"
                accept=".yaml,.yml,application/yaml,text/yaml"
                onChange={handleYamlFileChange}
                className="mt-1 block w-full text-sm text-slate-700 file:mr-3 file:rounded-lg file:border file:border-slate-300 file:bg-slate-50 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-800 hover:file:bg-slate-100"
              />
            </div>

            <div>
              <label
                htmlFor="template-yaml-textarea"
                className="block text-sm font-medium text-slate-800"
              >
                Template YAML
              </label>
              <textarea
                id="template-yaml-textarea"
                rows={12}
                value={importYamlText}
                onChange={(event) => setImportYamlText(event.target.value)}
                placeholder="key: custom-web-review&#10;name: Custom Web Review&#10;version: 1&#10;..."
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                disabled={importPending}
                className="inline-flex items-center justify-center rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {importPending ? 'Validating & importing…' : 'Validate & import template'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowImportPanel(false);
                  setImportFieldErrors(null);
                }}
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel
              </button>
            </div>
          </form>
        </section>
      ) : null}

      <section aria-label="Checklist templates" data-testid="templates-list" className="space-y-4">
        {filteredTemplates.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-600">
            No templates match the current filter.
          </div>
        ) : (
          filteredTemplates.map((template) => {
            const isCloningThis = cloningTemplateId === template.id;
            return (
              <article
                key={template.id}
                data-testid={`template-card-${template.key}`}
                className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="min-w-0 flex-1 basis-80 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        href={`/templates/${template.id}`}
                        className="text-lg font-semibold text-slate-900 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {template.name}
                      </Link>
                      <code className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
                        {template.key}
                      </code>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                          template.isSystem
                            ? 'border-indigo-300 bg-indigo-50 text-indigo-950'
                            : 'border-emerald-300 bg-emerald-50 text-emerald-950'
                        }`}
                      >
                        <span aria-hidden="true">{template.isSystem ? '★' : '◆'}</span>
                        <span>
                          {template.isSystem ? 'System template' : 'Organization template'}
                        </span>
                      </span>
                    </div>

                    {template.description ? (
                      <p className="text-sm text-slate-600">{template.description}</p>
                    ) : null}

                    <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-slate-600">
                      <span className="font-medium text-slate-800">
                        Latest: v{template.latestVersion}
                      </span>
                      <span>·</span>
                      <span>
                        {template.areaCount} {template.areaCount === 1 ? 'area' : 'areas'}
                      </span>
                      <span>·</span>
                      <span>
                        {template.itemCount} {template.itemCount === 1 ? 'item' : 'items'}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      {template.objectives.map((objective) => (
                        <span
                          key={objective}
                          className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs text-slate-700"
                        >
                          {AUDIT_OBJECTIVE_LABELS[objective]}
                        </span>
                      ))}
                      {template.recommendedParties.map((party) => (
                        <span
                          key={party}
                          className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-xs text-slate-600"
                        >
                          {AUDIT_PARTY_LABELS[party]}
                        </span>
                      ))}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      <span className="text-xs font-medium text-slate-500">Versions:</span>
                      {template.versions.map((ver) => (
                        <Link
                          key={ver.id}
                          href={`/templates/${template.id}?version=${ver.version}`}
                          className="inline-flex items-center gap-1 rounded-full border border-slate-300 bg-slate-50 px-2.5 py-0.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          <span>v{ver.version}</span>
                          <span aria-hidden="true">{ver.locked ? '🔒' : '○'}</span>
                          <span>{ver.locked ? 'Locked' : 'Unlocked'}</span>
                        </Link>
                      ))}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/templates/${template.id}`}
                      className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      View items
                    </Link>
                    <a
                      href={`/api/v1/templates/${encodeURIComponent(template.id)}/export`}
                      download={`${template.key}-v${template.latestVersion}.yaml`}
                      className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      Export YAML
                    </a>
                    {canEditTemplates ? (
                      <button
                        type="button"
                        onClick={() => {
                          if (isCloningThis) {
                            setCloningTemplateId(null);
                          } else {
                            openCloneForm(template);
                          }
                        }}
                        className="inline-flex items-center justify-center rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {isCloningThis ? 'Cancel clone' : 'Clone to organization'}
                      </button>
                    ) : null}
                  </div>
                </div>

                {canEditTemplates && isCloningThis ? (
                  <form
                    onSubmit={(event) => handleCloneSubmit(event, template.id)}
                    className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-4"
                  >
                    <h3 className="text-sm font-semibold text-slate-900">
                      Clone &ldquo;{template.name}&rdquo; to your organization
                    </h3>
                    <div className="mt-3 grid gap-3 sm:grid-cols-2">
                      <div>
                        <label
                          htmlFor={`clone-name-${template.id}`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Cloned template name
                        </label>
                        <input
                          id={`clone-name-${template.id}`}
                          type="text"
                          required
                          value={cloneName}
                          onChange={(event) => setCloneName(event.target.value)}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor={`clone-key-${template.id}`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Cloned template key (kebab-case)
                        </label>
                        <input
                          id={`clone-key-${template.id}`}
                          type="text"
                          required
                          value={cloneKey}
                          onChange={(event) => setCloneKey(event.target.value)}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                    </div>
                    <div className="mt-3 flex items-center gap-2">
                      <button
                        type="submit"
                        disabled={clonePending}
                        className="inline-flex items-center justify-center rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {clonePending ? 'Cloning…' : 'Create organization clone'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setCloningTemplateId(null)}
                        className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                ) : null}
              </article>
            );
          })
        )}
      </section>
    </div>
  );
}
