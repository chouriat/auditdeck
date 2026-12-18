'use client';

import { type FormEvent, useState } from 'react';

import {
  AuditObjectiveValues,
  AuditPartyValues,
  EventTriggerValues,
  moveListItem,
  moveTemplateArea,
  renumberTemplateAreas,
  RiskLevelValues,
  TargetTypeValues,
  type AuditObjective,
  type AuditParty,
  type EventTrigger,
  type RiskLevel,
  type TargetType,
  type TemplateContent,
  type TemplateVersionInput,
} from '@auditdeck/core';

import { TARGET_TYPE_LABELS } from '../targets/TargetFormFields';
import {
  AUDIT_OBJECTIVE_LABELS,
  AUDIT_PARTY_LABELS,
  EVENT_TRIGGER_LABELS,
  SEVERITY_BADGE_META,
} from './template-labels';

export interface FrameworkCatalogHint {
  readonly key: string;
  readonly name: string;
  readonly version: number;
  readonly controlCount: number;
}

export interface TemplateEditorPanelProps {
  readonly templateKey: string;
  readonly baseVersionNumber: number;
  readonly baseVersionLocked: boolean;
  readonly nextVersionNumber: number;
  readonly initialContent: TemplateContent;
  readonly availableFrameworks: readonly FrameworkCatalogHint[];
  readonly saving: boolean;
  readonly fieldErrors: Readonly<Record<string, string>> | null;
  readonly onSaveNewVersion: (input: TemplateVersionInput) => Promise<void>;
  readonly onCancel: () => void;
}

interface EditableItemDraft {
  readonly uid: string;
  readonly key: string;
  readonly title: string;
  readonly why: string;
  readonly howToTestText: string;
  readonly passCriteria: string;
  readonly toolsText: string;
  readonly referencesText: string;
  readonly controlsText: string;
  readonly hadControlsArray: boolean;
  readonly triggers: readonly EventTrigger[];
  readonly defaultSeverity: RiskLevel;
  readonly appliesTo: readonly TargetType[];
  readonly remediationHint: string;
}

interface EditableAreaDraft {
  readonly uid: string;
  readonly key: string;
  readonly number: number;
  readonly title: string;
  readonly objective: string;
  readonly items: readonly EditableItemDraft[];
}

function splitNonEmptyLines(value: string): string[] {
  return value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function toEditableAreas(content: TemplateContent): EditableAreaDraft[] {
  return content.areas.map((area, areaIdx) => ({
    uid: `area-${areaIdx}-${area.key}`,
    key: area.key,
    number: area.number,
    title: area.title,
    objective: area.objective,
    items: area.items.map((item, itemIdx) => ({
      uid: `item-${areaIdx}-${itemIdx}-${item.key}`,
      key: item.key,
      title: item.title,
      why: item.why,
      howToTestText: item.howToTest.join('\n'),
      passCriteria: item.passCriteria,
      toolsText: item.tools.join('\n'),
      referencesText: item.references.join('\n'),
      controlsText: (item.controls ?? []).join('\n'),
      hadControlsArray: item.controls !== undefined,
      triggers: item.triggers ? [...item.triggers] : [],
      defaultSeverity: item.defaultSeverity,
      appliesTo: [...item.appliesTo],
      remediationHint: item.remediationHint,
    })),
  }));
}

export function TemplateEditorPanel({
  templateKey,
  baseVersionNumber,
  baseVersionLocked,
  nextVersionNumber,
  initialContent,
  availableFrameworks,
  saving,
  fieldErrors,
  onSaveNewVersion,
  onCancel,
}: TemplateEditorPanelProps) {
  const [name, setName] = useState(initialContent.name);
  const [description, setDescription] = useState(initialContent.description ?? '');
  const [reportTitle, setReportTitle] = useState(initialContent.reportTitle ?? '');
  const [objectives, setObjectives] = useState<readonly AuditObjective[]>(
    initialContent.objectives,
  );
  const [recommendedParties, setRecommendedParties] = useState<readonly AuditParty[]>(
    initialContent.recommendedParties,
  );
  const [areas, setAreas] = useState<readonly EditableAreaDraft[]>(() =>
    toEditableAreas(initialContent),
  );
  const [expandedItemUids, setExpandedItemUids] = useState<ReadonlySet<string>>(() => {
    const firstUid = initialContent.areas[0]?.items[0]
      ? `item-0-0-${initialContent.areas[0].items[0].key}`
      : null;
    return firstUid ? new Set([firstUid]) : new Set();
  });
  const [uidCounter, setUidCounter] = useState(1000);
  const [localError, setLocalError] = useState<string | null>(null);

  function nextUid(prefix: string): string {
    const next = uidCounter + 1;
    setUidCounter(next);
    return `${prefix}-${next}`;
  }

  function toggleObjective(objective: AuditObjective) {
    setObjectives((prev) =>
      prev.includes(objective) ? prev.filter((item) => item !== objective) : [...prev, objective],
    );
  }

  function toggleParty(party: AuditParty) {
    setRecommendedParties((prev) =>
      prev.includes(party) ? prev.filter((item) => item !== party) : [...prev, party],
    );
  }

  function toggleItemExpanded(uid: string) {
    setExpandedItemUids((prev) => {
      const next = new Set(prev);
      if (next.has(uid)) {
        next.delete(uid);
      } else {
        next.add(uid);
      }
      return next;
    });
  }

  function handleMoveArea(areaIdx: number, direction: 'up' | 'down') {
    setAreas((prev) => moveTemplateArea(prev, areaIdx, direction));
  }

  function handleAddArea() {
    const areaUid = nextUid('area');
    const itemUid = nextUid('item');
    const areaNum = areas.length + 1;
    const areaKeyCandidate = `AREA${areaNum}`;
    const newArea: EditableAreaDraft = {
      uid: areaUid,
      key: areaKeyCandidate,
      number: areaNum,
      title: `New Area ${areaNum}`,
      objective: 'Describe what this checklist area verifies.',
      items: [
        {
          uid: itemUid,
          key: `${
            templateKey
              .toUpperCase()
              .replace(/[^A-Z0-9]/g, '')
              .slice(0, 4) || 'CHK'
          }-${String(areaNum * 10 + 1)}`,
          title: 'New checklist control',
          why: 'Explain why this security control matters.',
          howToTestText: 'Document step-by-step verification steps.',
          passCriteria: 'Control is enforced and verified.',
          toolsText: '',
          referencesText: '',
          controlsText: '',
          hadControlsArray: false,
          triggers: [],
          defaultSeverity: 'MEDIUM',
          appliesTo: ['WEBSITE'],
          remediationHint: 'Provide actionable remediation guidance.',
        },
      ],
    };

    setAreas((prev) => renumberTemplateAreas([...prev, newArea]));
    setExpandedItemUids((prev) => new Set([...prev, itemUid]));
  }

  function handleRemoveArea(areaIdx: number) {
    if (areas.length <= 1) {
      return;
    }
    setAreas((prev) => renumberTemplateAreas(prev.filter((_, idx) => idx !== areaIdx)));
  }

  function updateAreaField(areaIdx: number, field: 'key' | 'title' | 'objective', value: string) {
    setAreas((prev) =>
      prev.map((area, idx) => (idx === areaIdx ? { ...area, [field]: value } : area)),
    );
  }

  function handleMoveItem(areaIdx: number, itemIdx: number, direction: 'up' | 'down') {
    setAreas((prev) =>
      prev.map((area, idx) =>
        idx === areaIdx ? { ...area, items: moveListItem(area.items, itemIdx, direction) } : area,
      ),
    );
  }

  function handleAddItem(areaIdx: number) {
    const targetArea = areas[areaIdx];
    if (!targetArea) {
      return;
    }
    const itemUid = nextUid('item');
    const nextItemNum = targetArea.items.length + 1;
    const cleanAreaPrefix = targetArea.key.trim().toUpperCase() || 'ITEM';
    const newItem: EditableItemDraft = {
      uid: itemUid,
      key: `${cleanAreaPrefix}-${String(nextItemNum).padStart(2, '0')}-CUSTOM`,
      title: 'New checklist item',
      why: 'Explain the security risk prevented by this check.',
      howToTestText: 'Verify configuration and test behaviour.',
      passCriteria: 'Meets documented security requirement.',
      toolsText: '',
      referencesText: '',
      controlsText: '',
      hadControlsArray: false,
      triggers: [],
      defaultSeverity: 'MEDIUM',
      appliesTo: ['WEBSITE'],
      remediationHint: 'Apply recommended hardening steps.',
    };

    setAreas((prev) =>
      prev.map((area, idx) =>
        idx === areaIdx ? { ...area, items: [...area.items, newItem] } : area,
      ),
    );
    setExpandedItemUids((prev) => new Set([...prev, itemUid]));
  }

  function handleRemoveItem(areaIdx: number, itemIdx: number) {
    const targetArea = areas[areaIdx];
    if (!targetArea || targetArea.items.length <= 1) {
      return;
    }
    setAreas((prev) =>
      prev.map((area, idx) =>
        idx === areaIdx
          ? { ...area, items: area.items.filter((_, iIdx) => iIdx !== itemIdx) }
          : area,
      ),
    );
  }

  function updateItem(
    areaIdx: number,
    itemIdx: number,
    updater: (item: EditableItemDraft) => EditableItemDraft,
  ) {
    setAreas((prev) =>
      prev.map((area, aIdx) =>
        aIdx === areaIdx
          ? {
              ...area,
              items: area.items.map((item, iIdx) => (iIdx === itemIdx ? updater(item) : item)),
            }
          : area,
      ),
    );
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLocalError(null);

    if (name.trim().length === 0) {
      setLocalError('Template name is required.');
      return;
    }
    if (objectives.length === 0) {
      setLocalError('Select at least one audit objective.');
      return;
    }
    if (recommendedParties.length === 0) {
      setLocalError('Select at least one recommended audit party.');
      return;
    }

    for (const area of areas) {
      for (const item of area.items) {
        if (splitNonEmptyLines(item.howToTestText).length === 0) {
          setLocalError(
            `Item "${item.key || item.title}" must have at least one "How to test" step.`,
          );
          setExpandedItemUids((prev) => new Set([...prev, item.uid]));
          return;
        }
        if (item.appliesTo.length === 0) {
          setLocalError(`Item "${item.key || item.title}" must select at least one target type.`);
          setExpandedItemUids((prev) => new Set([...prev, item.uid]));
          return;
        }
      }
    }

    const payload: TemplateVersionInput = {
      name: name.trim(),
      ...(description.trim().length > 0 ? { description: description.trim() } : {}),
      objectives: [...objectives],
      recommendedParties: [...recommendedParties],
      ...(reportTitle.trim().length > 0 ? { reportTitle: reportTitle.trim() } : {}),
      areas: areas.map((area, areaIdx) => ({
        key: area.key.trim(),
        number: areaIdx + 1,
        title: area.title.trim(),
        objective: area.objective.trim(),
        items: area.items.map((item) => {
          const controls = splitNonEmptyLines(item.controlsText);
          return {
            key: item.key.trim(),
            title: item.title.trim(),
            why: item.why.trim(),
            howToTest: splitNonEmptyLines(item.howToTestText),
            passCriteria: item.passCriteria.trim(),
            tools: splitNonEmptyLines(item.toolsText),
            references: splitNonEmptyLines(item.referencesText),
            ...(controls.length > 0 || item.hadControlsArray ? { controls } : {}),
            ...(item.triggers.length > 0 ? { triggers: [...item.triggers] } : {}),
            defaultSeverity: item.defaultSeverity,
            appliesTo: [...item.appliesTo],
            remediationHint: item.remediationHint.trim(),
          };
        }),
      })),
    };

    await onSaveNewVersion(payload);
  }

  return (
    <form
      onSubmit={handleSubmit}
      data-testid="template-editor-form"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Edit checklist — Save as version v{nextVersionNumber}
          </h2>
          <p className="mt-1 text-xs text-slate-600">
            Based on v{baseVersionNumber}. Saving creates an immutable snapshot sequence (v
            {nextVersionNumber}) so past audits never change.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center justify-center rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            {saving ? 'Saving version…' : `Save as new version (v${nextVersionNumber})`}
          </button>
          <button
            type="button"
            onClick={onCancel}
            className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Cancel
          </button>
        </div>
      </div>

      {baseVersionLocked ? (
        <div
          data-testid="locked-version-notice"
          className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950"
        >
          <span aria-hidden="true" className="mr-1.5">
            🔒
          </span>
          Version v{baseVersionNumber} is locked because an audit already uses it and cannot be
          overwritten in place. Saving your edits will create version v{nextVersionNumber}.
        </div>
      ) : null}

      {localError ? (
        <div
          role="alert"
          className="rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-950"
        >
          {localError}
        </div>
      ) : null}

      {fieldErrors && Object.keys(fieldErrors).length > 0 ? (
        <div
          role="alert"
          data-testid="editor-validation-errors"
          className="rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-950"
        >
          <p className="font-medium">Fix the following validation errors before saving:</p>
          <ul className="mt-1.5 list-disc space-y-1 pl-5 text-xs">
            {Object.entries(fieldErrors).map(([pathKey, message]) => (
              <li key={pathKey}>
                <code className="rounded bg-rose-100 px-1 py-0.5 font-mono">{pathKey}</code>:{' '}
                {message}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <section aria-label="Template metadata" className="grid gap-4 sm:grid-cols-2">
        <div>
          <label
            htmlFor="editor-template-name"
            className="block text-sm font-medium text-slate-800"
          >
            Template name
          </label>
          <input
            id="editor-template-name"
            type="text"
            required
            value={name}
            onChange={(event) => setName(event.target.value)}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          />
        </div>

        <div>
          <label htmlFor="editor-report-title" className="block text-sm font-medium text-slate-800">
            Report title pattern (optional)
          </label>
          <input
            id="editor-report-title"
            type="text"
            value={reportTitle}
            onChange={(event) => setReportTitle(event.target.value)}
            placeholder="e.g. Security Review for {target}"
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          />
        </div>

        <div className="sm:col-span-2">
          <label
            htmlFor="editor-template-description"
            className="block text-sm font-medium text-slate-800"
          >
            Description (optional)
          </label>
          <textarea
            id="editor-template-description"
            rows={2}
            value={description}
            onChange={(event) => setDescription(event.target.value)}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          />
        </div>

        <fieldset className="rounded-lg border border-slate-200 bg-slate-50 p-3">
          <legend className="px-1 text-xs font-semibold text-slate-800">Audit objectives</legend>
          <div className="mt-1 flex flex-wrap gap-2">
            {AuditObjectiveValues.map((objective) => (
              <label
                key={objective}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800"
              >
                <input
                  type="checkbox"
                  checked={objectives.includes(objective)}
                  onChange={() => toggleObjective(objective)}
                />
                <span>{AUDIT_OBJECTIVE_LABELS[objective]}</span>
              </label>
            ))}
          </div>
        </fieldset>

        <fieldset className="rounded-lg border border-slate-200 bg-slate-50 p-3">
          <legend className="px-1 text-xs font-semibold text-slate-800">
            Recommended audit parties
          </legend>
          <div className="mt-1 flex flex-wrap gap-2">
            {AuditPartyValues.map((party) => (
              <label
                key={party}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800"
              >
                <input
                  type="checkbox"
                  checked={recommendedParties.includes(party)}
                  onChange={() => toggleParty(party)}
                />
                <span>{AUDIT_PARTY_LABELS[party]}</span>
              </label>
            ))}
          </div>
        </fieldset>
      </section>

      {availableFrameworks.length > 0 ? (
        <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-700">
          <span className="font-semibold text-slate-800">Available framework keys: </span>
          {availableFrameworks.map((fw, idx) => (
            <span key={`${fw.key}-${fw.version}`}>
              {idx > 0 ? ', ' : ''}
              <code className="font-mono">{fw.key}</code> ({fw.controlCount} controls)
            </span>
          ))}
        </div>
      ) : null}

      <section aria-label="Checklist areas editor" className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-base font-semibold text-slate-900">
            Areas &amp; checklist items ({areas.length} {areas.length === 1 ? 'area' : 'areas'})
          </h3>
          <button
            type="button"
            onClick={handleAddArea}
            className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            + Add area
          </button>
        </div>

        {areas.map((area, areaIdx) => (
          <div
            key={area.uid}
            data-testid={`editor-area-${areaIdx}`}
            className="rounded-xl border border-slate-300 bg-slate-50 p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
              <div className="flex items-center gap-2">
                <span className="rounded-md bg-slate-900 px-2 py-0.5 text-xs font-semibold text-white">
                  Area {area.number}
                </span>
                <span className="text-sm font-semibold text-slate-900">
                  {area.title || 'Untitled area'}
                </span>
                <code className="rounded bg-white px-1.5 py-0.5 font-mono text-xs text-slate-700">
                  {area.key}
                </code>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  disabled={areaIdx === 0}
                  aria-label={`Move area ${area.number} up`}
                  onClick={() => handleMoveArea(areaIdx, 'up')}
                  className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  ↑ Area up
                </button>
                <button
                  type="button"
                  disabled={areaIdx === areas.length - 1}
                  aria-label={`Move area ${area.number} down`}
                  onClick={() => handleMoveArea(areaIdx, 'down')}
                  className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  ↓ Area down
                </button>
                <button
                  type="button"
                  disabled={areas.length <= 1}
                  aria-label={`Remove area ${area.number}`}
                  onClick={() => handleRemoveArea(areaIdx)}
                  className="rounded border border-rose-300 bg-white px-2.5 py-1 text-xs font-medium text-rose-800 hover:bg-rose-50 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  Remove area
                </button>
              </div>
            </div>

            <div className="mt-3 grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor={`area-key-${area.uid}`}
                  className="block text-xs font-medium text-slate-700"
                >
                  Area key
                </label>
                <input
                  id={`area-key-${area.uid}`}
                  type="text"
                  required
                  value={area.key}
                  onChange={(event) => updateAreaField(areaIdx, 'key', event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
              <div className="sm:col-span-2">
                <label
                  htmlFor={`area-title-${area.uid}`}
                  className="block text-xs font-medium text-slate-700"
                >
                  Area title
                </label>
                <input
                  id={`area-title-${area.uid}`}
                  type="text"
                  required
                  value={area.title}
                  onChange={(event) => updateAreaField(areaIdx, 'title', event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
              <div className="sm:col-span-3">
                <label
                  htmlFor={`area-objective-${area.uid}`}
                  className="block text-xs font-medium text-slate-700"
                >
                  Area objective
                </label>
                <input
                  id={`area-objective-${area.uid}`}
                  type="text"
                  required
                  value={area.objective}
                  onChange={(event) => updateAreaField(areaIdx, 'objective', event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
            </div>

            <div className="mt-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">
                  Items in area ({area.items.length})
                </span>
                <button
                  type="button"
                  onClick={() => handleAddItem(areaIdx)}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  + Add item to Area {area.number}
                </button>
              </div>

              {area.items.map((item, itemIdx) => {
                const isExpanded = expandedItemUids.has(item.uid);
                const sevMeta = SEVERITY_BADGE_META[item.defaultSeverity];
                return (
                  <div
                    key={item.uid}
                    data-testid={`editor-item-${areaIdx}-${itemIdx}`}
                    className="rounded-lg border border-slate-200 bg-white p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs font-semibold text-slate-800">
                          {item.key}
                        </code>
                        <span className="text-xs font-medium text-slate-900">{item.title}</span>
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ${sevMeta.className}`}
                        >
                          {sevMeta.icon ? <span aria-hidden="true">{sevMeta.icon}</span> : null}
                          <span>{sevMeta.label}</span>
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          disabled={itemIdx === 0}
                          aria-label={`Move item ${item.key} up`}
                          onClick={() => handleMoveItem(areaIdx, itemIdx, 'up')}
                          className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          ↑ Up
                        </button>
                        <button
                          type="button"
                          disabled={itemIdx === area.items.length - 1}
                          aria-label={`Move item ${item.key} down`}
                          onClick={() => handleMoveItem(areaIdx, itemIdx, 'down')}
                          className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          ↓ Down
                        </button>
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={`${isExpanded ? 'Collapse' : 'Edit fields for'} item ${item.key}`}
                          onClick={() => toggleItemExpanded(item.uid)}
                          className="rounded border border-slate-300 bg-slate-50 px-2.5 py-0.5 text-xs font-medium text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          {isExpanded ? 'Collapse' : 'Edit item'}
                        </button>
                        <button
                          type="button"
                          disabled={area.items.length <= 1}
                          aria-label={`Remove item ${item.key}`}
                          onClick={() => handleRemoveItem(areaIdx, itemIdx)}
                          className="rounded border border-rose-300 bg-white px-2 py-0.5 text-xs font-medium text-rose-800 hover:bg-rose-50 disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Remove
                        </button>
                      </div>
                    </div>

                    {isExpanded ? (
                      <div className="mt-3 grid gap-3 border-t border-slate-100 pt-3 sm:grid-cols-3">
                        <div>
                          <label
                            htmlFor={`item-key-${item.uid}`}
                            className="block text-xs font-medium text-slate-700"
                          >
                            Item key
                          </label>
                          <input
                            id={`item-key-${item.uid}`}
                            type="text"
                            required
                            value={item.key}
                            onChange={(event) =>
                              updateItem(areaIdx, itemIdx, (curr) => ({
                                ...curr,
                                key: event.target.value,
                              }))
                            }
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                        </div>

                        <div>
                          <label
                            htmlFor={`item-title-${item.uid}`}
                            className="block text-xs font-medium text-slate-700"
                          >
                            Item title
                          </label>
                          <input
                            id={`item-title-${item.uid}`}
                            type="text"
                            required
                            value={item.title}
                            onChange={(event) =>
                              updateItem(areaIdx, itemIdx, (curr) => ({
                                ...curr,
                                title: event.target.value,
                              }))
                            }
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                        </div>

                        <div>
                          <label
                            htmlFor={`item-severity-${item.uid}`}
                            className="block text-xs font-medium text-slate-700"
                          >
                            Default severity
                          </label>
                          <select
                            id={`item-severity-${item.uid}`}
                            value={item.defaultSeverity}
                            onChange={(event) =>
                              updateItem(areaIdx, itemIdx, (curr) => ({
                                ...curr,
                                defaultSeverity: event.target.value as RiskLevel,
                              }))
                            }
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            {RiskLevelValues.map((level) => (
                              <option key={level} value={level}>
                                {SEVERITY_BADGE_META[level].label} ({level})
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="sm:col-span-3">
                          <fieldset className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                            <legend className="px-1 text-xs font-medium text-slate-700">
                              Applicable target types
                            </legend>
                            <div className="flex flex-wrap gap-2">
                              {TargetTypeValues.map((targetType) => (
                                <label
                                  key={targetType}
                                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-xs text-slate-800"
                                >
                                  <input
                                    type="checkbox"
                                    checked={item.appliesTo.includes(targetType)}
                                    onChange={() =>
                                      updateItem(areaIdx, itemIdx, (curr) => ({
                                        ...curr,
                                        appliesTo: curr.appliesTo.includes(targetType)
                                          ? curr.appliesTo.filter((t) => t !== targetType)
                                          : [...curr.appliesTo, targetType],
                                      }))
                                    }
                                  />
                                  <span>{TARGET_TYPE_LABELS[targetType]}</span>
                                </label>
                              ))}
                            </div>
                          </fieldset>
                        </div>

                        <div className="sm:col-span-3">
                          <label
                            htmlFor={`item-why-${item.uid}`}
                            className="block text-xs font-medium text-slate-700"
                          >
                            Why it matters
                          </label>
                          <textarea
                            id={`item-why-${item.uid}`}
                            rows={2}
                            required
                            value={item.why}
                            onChange={(event) =>
                              updateItem(areaIdx, itemIdx, (curr) => ({
                                ...curr,
                                why: event.target.value,
                              }))
                            }
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                        </div>

                        <div className="sm:col-span-3">
                          <label
                            htmlFor={`item-how-${item.uid}`}
                            className="block text-xs font-medium text-slate-700"
                          >
                            How to test (one step per line)
                          </label>
                          <textarea
                            id={`item-how-${item.uid}`}
                            rows={3}
                            required
                            value={item.howToTestText}
                            onChange={(event) =>
                              updateItem(areaIdx, itemIdx, (curr) => ({
                                ...curr,
                                howToTestText: event.target.value,
                              }))
                            }
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                        </div>

                        <div className="sm:col-span-3 grid gap-3 sm:grid-cols-2">
                          <div>
                            <label
                              htmlFor={`item-pass-${item.uid}`}
                              className="block text-xs font-medium text-slate-700"
                            >
                              Pass criteria
                            </label>
                            <textarea
                              id={`item-pass-${item.uid}`}
                              rows={2}
                              required
                              value={item.passCriteria}
                              onChange={(event) =>
                                updateItem(areaIdx, itemIdx, (curr) => ({
                                  ...curr,
                                  passCriteria: event.target.value,
                                }))
                              }
                              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                            />
                          </div>

                          <div>
                            <label
                              htmlFor={`item-remediation-${item.uid}`}
                              className="block text-xs font-medium text-slate-700"
                            >
                              Remediation hint
                            </label>
                            <textarea
                              id={`item-remediation-${item.uid}`}
                              rows={2}
                              required
                              value={item.remediationHint}
                              onChange={(event) =>
                                updateItem(areaIdx, itemIdx, (curr) => ({
                                  ...curr,
                                  remediationHint: event.target.value,
                                }))
                              }
                              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                            />
                          </div>
                        </div>

                        <div>
                          <label
                            htmlFor={`item-tools-${item.uid}`}
                            className="block text-xs font-medium text-slate-700"
                          >
                            Suggested tools (one per line, optional)
                          </label>
                          <textarea
                            id={`item-tools-${item.uid}`}
                            rows={2}
                            value={item.toolsText}
                            onChange={(event) =>
                              updateItem(areaIdx, itemIdx, (curr) => ({
                                ...curr,
                                toolsText: event.target.value,
                              }))
                            }
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                        </div>

                        <div>
                          <label
                            htmlFor={`item-refs-${item.uid}`}
                            className="block text-xs font-medium text-slate-700"
                          >
                            References (one per line, optional)
                          </label>
                          <textarea
                            id={`item-refs-${item.uid}`}
                            rows={2}
                            value={item.referencesText}
                            onChange={(event) =>
                              updateItem(areaIdx, itemIdx, (curr) => ({
                                ...curr,
                                referencesText: event.target.value,
                              }))
                            }
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                        </div>

                        <div>
                          <label
                            htmlFor={`item-controls-${item.uid}`}
                            className="block text-xs font-medium text-slate-700"
                          >
                            Framework controls (framework/controlId per line)
                          </label>
                          <textarea
                            id={`item-controls-${item.uid}`}
                            rows={2}
                            value={item.controlsText}
                            onChange={(event) =>
                              updateItem(areaIdx, itemIdx, (curr) => ({
                                ...curr,
                                controlsText: event.target.value,
                              }))
                            }
                            placeholder="ISO27001-2022/A.8.8"
                            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                        </div>

                        <div className="sm:col-span-3">
                          <fieldset className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                            <legend className="px-1 text-xs font-medium text-slate-700">
                              Event triggers (optional — leave empty unless event-driven)
                            </legend>
                            <div className="flex flex-wrap gap-2">
                              {EventTriggerValues.map((trigger) => (
                                <label
                                  key={trigger}
                                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-xs text-slate-800"
                                >
                                  <input
                                    type="checkbox"
                                    checked={item.triggers.includes(trigger)}
                                    onChange={() =>
                                      updateItem(areaIdx, itemIdx, (curr) => ({
                                        ...curr,
                                        triggers: curr.triggers.includes(trigger)
                                          ? curr.triggers.filter((t) => t !== trigger)
                                          : [...curr.triggers, trigger],
                                      }))
                                    }
                                  />
                                  <span>{EVENT_TRIGGER_LABELS[trigger]}</span>
                                </label>
                              ))}
                            </div>
                          </fieldset>
                        </div>
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </section>
    </form>
  );
}
