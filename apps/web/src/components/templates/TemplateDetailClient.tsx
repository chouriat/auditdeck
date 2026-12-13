'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type TemplateSummaryResponse,
  type TemplateVersionDetailResponse,
} from '@auditdeck/api-client';
import { type TemplateVersionInput } from '@auditdeck/core';

import { TARGET_TYPE_ICONS, TARGET_TYPE_LABELS } from '../targets/TargetFormFields';
import {
  AUDIT_OBJECTIVE_LABELS,
  AUDIT_PARTY_LABELS,
  EVENT_TRIGGER_LABELS,
  SEVERITY_BADGE_META,
  suggestAvailableCloneKey,
} from './template-labels';
import { TemplateEditorPanel, type FrameworkCatalogHint } from './TemplateEditorPanel';

export interface TemplateDetailClientProps {
  readonly initialTemplate: TemplateSummaryResponse;
  readonly initialActiveVersion: TemplateVersionDetailResponse;
  readonly allTemplateKeys: readonly string[];
  readonly availableFrameworks: readonly FrameworkCatalogHint[];
  readonly canEditTemplates: boolean;
}

export function TemplateDetailClient({
  initialTemplate,
  initialActiveVersion,
  allTemplateKeys,
  availableFrameworks,
  canEditTemplates,
}: TemplateDetailClientProps) {
  const router = useRouter();
  const [template, setTemplate] = useState<TemplateSummaryResponse>(initialTemplate);
  const [activeVersion, setActiveVersion] =
    useState<TemplateVersionDetailResponse>(initialActiveVersion);
  const [loadingVersion, setLoadingVersion] = useState<number | null>(null);

  // Item viewer expansion state (expand first item by default)
  const [expandedItemKeys, setExpandedItemKeys] = useState<ReadonlySet<string>>(() => {
    const firstKey = initialActiveVersion.content.areas[0]?.items[0]?.key;
    return firstKey ? new Set([firstKey]) : new Set();
  });

  // Editor state
  const [isEditing, setIsEditing] = useState(false);
  const [savingVersion, setSavingVersion] = useState(false);
  const [editorFieldErrors, setEditorFieldErrors] = useState<Readonly<
    Record<string, string>
  > | null>(null);

  // Clone state
  const [showCloneForm, setShowCloneForm] = useState(false);
  const [cloneName, setCloneName] = useState(`${initialTemplate.name} (Copy)`);
  const [cloneKey, setCloneKey] = useState(() =>
    suggestAvailableCloneKey(initialTemplate.key, new Set(allTemplateKeys)),
  );
  const [cloning, setCloning] = useState(false);

  // Inline YAML export preview state
  const [exportedYaml, setExportedYaml] = useState<{
    readonly yaml: string;
    readonly fileName: string;
  } | null>(null);
  const [loadingExport, setLoadingExport] = useState(false);

  // Feedback banners
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const allCurrentItemKeys = activeVersion.content.areas.flatMap((area) =>
    area.items.map((item) => item.key),
  );
  const allExpanded =
    allCurrentItemKeys.length > 0 && allCurrentItemKeys.every((key) => expandedItemKeys.has(key));

  function toggleItemGuidance(itemKey: string) {
    setExpandedItemKeys((prev) => {
      const next = new Set(prev);
      if (next.has(itemKey)) {
        next.delete(itemKey);
      } else {
        next.add(itemKey);
      }
      return next;
    });
  }

  function handleToggleExpandAll() {
    if (allExpanded) {
      setExpandedItemKeys(new Set());
    } else {
      setExpandedItemKeys(new Set(allCurrentItemKeys));
    }
  }

  async function handleSelectVersion(versionNumber: number) {
    if (versionNumber === activeVersion.version && !isEditing) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);
    setExportedYaml(null);
    setLoadingVersion(versionNumber);
    try {
      const result = await apiClient.templates.getVersion(template.id, versionNumber);
      setTemplate(result.template);
      setActiveVersion(result.version);
      setIsEditing(false);
      const firstKey = result.version.content.areas[0]?.items[0]?.key;
      setExpandedItemKeys(firstKey ? new Set([firstKey]) : new Set());
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to load selected template version.',
      );
    } finally {
      setLoadingVersion(null);
    }
  }

  async function handlePreviewExportYaml() {
    if (exportedYaml) {
      setExportedYaml(null);
      return;
    }
    setErrorMessage(null);
    setLoadingExport(true);
    try {
      const result = await apiClient.templates.exportYaml(template.id, activeVersion.version);
      setExportedYaml(result);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to export YAML right now.',
      );
    } finally {
      setLoadingExport(false);
    }
  }

  async function handleCloneSubmit(event: FormEvent<HTMLFormElement>) {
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

    setCloning(true);
    try {
      const cloned = await apiClient.templates.clone(template.id, {
        name: trimmedName,
        key: trimmedKey,
      });
      router.push(`/templates/${cloned.template.id}`);
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to clone template right now.',
      );
      setCloning(false);
    }
  }

  async function handleSaveNewVersion(payload: TemplateVersionInput) {
    setErrorMessage(null);
    setStatusMessage(null);
    setEditorFieldErrors(null);
    setSavingVersion(true);

    try {
      const saved = await apiClient.templates.saveVersion(template.id, payload);
      setTemplate(saved.template);
      setActiveVersion(saved.version);
      setIsEditing(false);
      setExportedYaml(null);
      const firstKey = saved.version.content.areas[0]?.items[0]?.key;
      setExpandedItemKeys(firstKey ? new Set([firstKey]) : new Set());
      setStatusMessage(`Saved new version v${saved.version.version} of "${saved.template.name}".`);
      router.refresh();
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMessage(err.message);
        if (err.fields && Object.keys(err.fields).length > 0) {
          setEditorFieldErrors(err.fields);
        }
      } else {
        setErrorMessage('Unable to save new template version right now.');
      }
    } finally {
      setSavingVersion(false);
    }
  }

  const nextVersionNumber = template.latestVersion + 1;

  return (
    <div className="space-y-6">
      <div>
        <Link
          href="/templates"
          className="inline-flex items-center gap-1 text-sm font-medium text-slate-700 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          <span aria-hidden="true">←</span>
          <span>Back to template library</span>
        </Link>
      </div>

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
          {errorMessage}
        </div>
      ) : null}

      <section
        aria-label="Template overview"
        className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
                {activeVersion.content.name}
              </h1>
              <code className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-800">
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
                <span>{template.isSystem ? 'System template' : 'Organization template'}</span>
              </span>
              <span
                data-testid="active-version-badge"
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                  activeVersion.locked
                    ? 'border-amber-300 bg-amber-50 text-amber-950'
                    : 'border-slate-300 bg-slate-100 text-slate-800'
                }`}
              >
                <span aria-hidden="true">{activeVersion.locked ? '🔒' : '○'}</span>
                <span>
                  v{activeVersion.version} · {activeVersion.locked ? 'Locked' : 'Unlocked'}
                </span>
              </span>
            </div>

            {activeVersion.content.description ? (
              <p className="text-sm text-slate-600">{activeVersion.content.description}</p>
            ) : null}

            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              {activeVersion.content.objectives.map((objective) => (
                <span
                  key={objective}
                  className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs text-slate-700"
                >
                  {AUDIT_OBJECTIVE_LABELS[objective]}
                </span>
              ))}
              {activeVersion.content.recommendedParties.map((party) => (
                <span
                  key={party}
                  className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-xs text-slate-600"
                >
                  {AUDIT_PARTY_LABELS[party]}
                </span>
              ))}
            </div>

            {activeVersion.content.reportTitle ? (
              <p className="text-xs text-slate-500">
                Report title pattern:{' '}
                <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-700">
                  {activeVersion.content.reportTitle}
                </code>
              </p>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <a
              href={`/api/v1/templates/${encodeURIComponent(template.id)}/export?version=${activeVersion.version}`}
              download={`${template.key}-v${activeVersion.version}.yaml`}
              className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Export YAML
            </a>
            <button
              type="button"
              onClick={handlePreviewExportYaml}
              disabled={loadingExport}
              className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {exportedYaml
                ? 'Hide YAML preview'
                : loadingExport
                  ? 'Loading YAML…'
                  : 'Preview YAML'}
            </button>

            {canEditTemplates ? (
              <button
                type="button"
                onClick={() => {
                  setShowCloneForm((prev) => !prev);
                  setIsEditing(false);
                }}
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {showCloneForm ? 'Cancel clone' : 'Clone to organization'}
              </button>
            ) : null}

            {!template.isSystem && canEditTemplates ? (
              <button
                type="button"
                onClick={() => {
                  setIsEditing((prev) => !prev);
                  setShowCloneForm(false);
                  setEditorFieldErrors(null);
                  setErrorMessage(null);
                }}
                className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {isEditing ? 'Close editor' : 'Edit checklist'}
              </button>
            ) : null}
          </div>
        </div>

        <div
          data-testid="template-versions-list"
          className="mt-5 flex flex-wrap items-center gap-2 border-t border-slate-200 pt-4"
        >
          <span className="text-xs font-semibold text-slate-700">Version history:</span>
          {template.versions.map((ver) => {
            const isSelected = ver.version === activeVersion.version;
            return (
              <button
                key={ver.id}
                type="button"
                aria-pressed={isSelected}
                disabled={loadingVersion === ver.version}
                onClick={() => handleSelectVersion(ver.version)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  isSelected
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                <span>v{ver.version}</span>
                <span aria-hidden="true">{ver.locked ? '🔒' : '○'}</span>
                <span>{ver.locked ? 'Locked' : 'Unlocked'}</span>
              </button>
            );
          })}
        </div>

        {exportedYaml ? (
          <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-800">
                Exported YAML ({exportedYaml.fileName})
              </span>
            </div>
            <label htmlFor="exported-yaml-preview" className="sr-only">
              Exported YAML content
            </label>
            <textarea
              id="exported-yaml-preview"
              data-testid="exported-yaml-preview"
              readOnly
              rows={10}
              value={exportedYaml.yaml}
              className="mt-2 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900"
            />
          </div>
        ) : null}

        {canEditTemplates && showCloneForm ? (
          <form
            onSubmit={handleCloneSubmit}
            className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-4"
          >
            <h2 className="text-sm font-semibold text-slate-900">
              Clone &ldquo;{template.name}&rdquo; to your organization
            </h2>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="detail-clone-name"
                  className="block text-xs font-medium text-slate-700"
                >
                  Cloned template name
                </label>
                <input
                  id="detail-clone-name"
                  type="text"
                  required
                  value={cloneName}
                  onChange={(event) => setCloneName(event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
              <div>
                <label
                  htmlFor="detail-clone-key"
                  className="block text-xs font-medium text-slate-700"
                >
                  Cloned template key (kebab-case)
                </label>
                <input
                  id="detail-clone-key"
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
                disabled={cloning}
                className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {cloning ? 'Cloning…' : 'Create organization clone'}
              </button>
              <button
                type="button"
                onClick={() => setShowCloneForm(false)}
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel
              </button>
            </div>
          </form>
        ) : null}
      </section>

      {isEditing && !template.isSystem && canEditTemplates ? (
        <TemplateEditorPanel
          key={`editor-v${activeVersion.version}`}
          templateKey={template.key}
          baseVersionNumber={activeVersion.version}
          baseVersionLocked={activeVersion.locked}
          nextVersionNumber={nextVersionNumber}
          initialContent={activeVersion.content}
          availableFrameworks={availableFrameworks}
          saving={savingVersion}
          fieldErrors={editorFieldErrors}
          onSaveNewVersion={handleSaveNewVersion}
          onCancel={() => {
            setIsEditing(false);
            setEditorFieldErrors(null);
          }}
        />
      ) : (
        <section
          aria-label="Checklist items viewer"
          data-testid="template-item-viewer"
          className="space-y-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-lg font-semibold text-slate-900">
              Checklist areas ({activeVersion.content.areas.length}) · {allCurrentItemKeys.length}{' '}
              items
            </h2>
            <button
              type="button"
              onClick={handleToggleExpandAll}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {allExpanded ? 'Collapse all guidance' : 'Expand all guidance'}
            </button>
          </div>

          {activeVersion.content.areas.map((area) => (
            <section
              key={area.key}
              aria-label={`Area ${area.number}: ${area.title}`}
              data-testid={`viewer-area-${area.key}`}
              className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
            >
              <div className="border-b border-slate-200 pb-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-md bg-slate-900 px-2 py-0.5 text-xs font-semibold text-white">
                    Area {area.number}
                  </span>
                  <h3 className="text-base font-semibold text-slate-900">{area.title}</h3>
                  <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-700">
                    {area.key}
                  </code>
                  <span className="text-xs text-slate-500">
                    ({area.items.length} {area.items.length === 1 ? 'item' : 'items'})
                  </span>
                </div>
                <p className="mt-1 text-sm text-slate-600">{area.objective}</p>
              </div>

              <div className="mt-4 space-y-3">
                {area.items.map((item) => {
                  const sevMeta = SEVERITY_BADGE_META[item.defaultSeverity];
                  const isExpanded = expandedItemKeys.has(item.key);
                  return (
                    <article
                      key={item.key}
                      data-testid={`viewer-item-${item.key}`}
                      className="rounded-lg border border-slate-200 bg-slate-50 p-4"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <code className="rounded bg-white px-2 py-0.5 font-mono text-xs font-semibold text-slate-900">
                              {item.key}
                            </code>
                            <h4 className="text-sm font-semibold text-slate-900">{item.title}</h4>
                            <span
                              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${sevMeta.className}`}
                            >
                              <span aria-hidden="true">{sevMeta.icon}</span>
                              <span>{sevMeta.label}</span>
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5">
                            {item.appliesTo.map((targetType) => (
                              <span
                                key={targetType}
                                className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-xs text-slate-700"
                              >
                                <span aria-hidden="true">{TARGET_TYPE_ICONS[targetType]}</span>
                                <span>{TARGET_TYPE_LABELS[targetType]}</span>
                              </span>
                            ))}
                            {(item.controls ?? []).map((ctrl) => (
                              <code
                                key={ctrl}
                                className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-xs text-indigo-950"
                              >
                                {ctrl}
                              </code>
                            ))}
                            {(item.triggers ?? []).map((trigger) => (
                              <span
                                key={trigger}
                                className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 text-xs text-amber-950"
                              >
                                Trigger: {EVENT_TRIGGER_LABELS[trigger]}
                              </span>
                            ))}
                          </div>
                        </div>

                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          onClick={() => toggleItemGuidance(item.key)}
                          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          {isExpanded ? 'Hide guidance' : 'View guidance'}
                        </button>
                      </div>

                      {isExpanded ? (
                        <div className="mt-3 space-y-3 border-t border-slate-200 pt-3 text-xs text-slate-700">
                          <div>
                            <p className="font-semibold text-slate-900">Why it matters</p>
                            <p className="mt-0.5">{item.why}</p>
                          </div>

                          <div>
                            <p className="font-semibold text-slate-900">How to test</p>
                            <ol className="mt-1 list-decimal space-y-1 pl-5">
                              {item.howToTest.map((step, idx) => (
                                <li key={`${item.key}-step-${idx}`}>{step}</li>
                              ))}
                            </ol>
                          </div>

                          <div className="grid gap-3 sm:grid-cols-2">
                            <div>
                              <p className="font-semibold text-slate-900">Pass criteria</p>
                              <p className="mt-0.5">{item.passCriteria}</p>
                            </div>
                            <div>
                              <p className="font-semibold text-slate-900">Remediation hint</p>
                              <p className="mt-0.5">{item.remediationHint}</p>
                            </div>
                          </div>

                          {item.tools.length > 0 || item.references.length > 0 ? (
                            <div className="grid gap-3 sm:grid-cols-2">
                              {item.tools.length > 0 ? (
                                <div>
                                  <p className="font-semibold text-slate-900">Suggested tools</p>
                                  <p className="mt-0.5">{item.tools.join(', ')}</p>
                                </div>
                              ) : null}
                              {item.references.length > 0 ? (
                                <div>
                                  <p className="font-semibold text-slate-900">References</p>
                                  <p className="mt-0.5">{item.references.join(', ')}</p>
                                </div>
                              ) : null}
                            </div>
                          ) : null}
                        </div>
                      ) : null}
                    </article>
                  );
                })}
              </div>
            </section>
          ))}
        </section>
      )}
    </div>
  );
}
