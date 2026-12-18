'use client';

import { type FormEvent, useEffect, useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type OverrideAuditControlResponse,
} from '@auditdeck/api-client';
import {
  ControlStatusValues,
  isAuditChecklistEditable,
  type AuditStatus,
  type ComputedAuditControlMappedItem,
  type ComputedAuditControlRow,
  type ComputedAuditFrameworkControls,
  type ControlCoverageSummary,
  type ControlStatus,
} from '@auditdeck/core';

import { CONTROL_STATUS_META, ITEM_RESULT_META } from './workspace-labels';

export interface ControlsWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly frameworks: readonly ComputedAuditFrameworkControls[];
  readonly overallCoverage: ControlCoverageSummary;
  readonly loading?: boolean | undefined;
  readonly loadError?: string | null | undefined;
  readonly canOverrideControls: boolean;
  readonly onOverrideSaved: (response: OverrideAuditControlResponse) => void;
  readonly onJumpToChecklistItem?: ((item: ComputedAuditControlMappedItem) => void) | undefined;
  readonly onReturnToChecklist: () => void;
}

type StatusFilter = 'ALL' | ControlStatus;

function CoverageSvgBar({ percent }: { readonly percent: number }) {
  const clamped = Math.max(0, Math.min(100, percent));
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 100 6"
      preserveAspectRatio="none"
      className="h-2.5 w-full overflow-hidden rounded-full bg-slate-200"
    >
      <rect
        x="0"
        y="0"
        width={clamped}
        height="6"
        className={clamped === 100 ? 'fill-emerald-700' : 'fill-slate-900'}
      />
    </svg>
  );
}

export function ControlsWorkspacePanel({
  auditId,
  auditStatus,
  frameworks,
  overallCoverage,
  loading = false,
  loadError = null,
  canOverrideControls,
  onOverrideSaved,
  onJumpToChecklistItem,
  onReturnToChecklist,
}: ControlsWorkspacePanelProps) {
  const [selectedFrameworkKey, setSelectedFrameworkKey] = useState<string>(
    () => frameworks[0]?.key ?? '',
  );
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  // Inline override editor state
  const [editingControlRef, setEditingControlRef] = useState<string | null>(null);
  const [draftOverrideStatus, setDraftOverrideStatus] = useState<ControlStatus>('MET');
  const [draftJustification, setDraftJustification] = useState('');
  const [savingControlRef, setSavingControlRef] = useState<string | null>(null);
  const [overrideError, setOverrideError] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  useEffect(() => {
    if (frameworks.length === 0) {
      return;
    }
    if (!frameworks.some((fw) => fw.key === selectedFrameworkKey)) {
      setSelectedFrameworkKey(frameworks[0]!.key);
    }
  }, [frameworks, selectedFrameworkKey]);

  const activeFramework = useMemo(
    () => frameworks.find((fw) => fw.key === selectedFrameworkKey) ?? frameworks[0] ?? null,
    [frameworks, selectedFrameworkKey],
  );

  const isEditable = isAuditChecklistEditable(auditStatus);
  const canEditOverrides = canOverrideControls && isEditable;

  const filteredControls = useMemo(() => {
    if (!activeFramework) {
      return [];
    }
    const q = searchQuery.trim().toLowerCase();
    return activeFramework.controls.filter((ctrl) => {
      if (statusFilter !== 'ALL' && ctrl.effectiveStatus !== statusFilter) {
        return false;
      }
      if (q.length > 0) {
        const matchesId = ctrl.controlId.toLowerCase().includes(q);
        const matchesRef = ctrl.controlRef.toLowerCase().includes(q);
        const matchesTitle = ctrl.title.toLowerCase().includes(q);
        const matchesItem = ctrl.mappedItems.some((item) => item.itemKey.toLowerCase().includes(q));
        return matchesId || matchesRef || matchesTitle || matchesItem;
      }
      return true;
    });
  }, [activeFramework, statusFilter, searchQuery]);

  function openOverrideEditor(control: ComputedAuditControlRow) {
    setOverrideError(null);
    setStatusBanner(null);
    setEditingControlRef(control.controlRef);
    setDraftOverrideStatus(control.overrideStatus ?? control.derivedStatus);
    setDraftJustification(control.overrideJustification ?? '');
  }

  async function handleSaveOverride(
    event: FormEvent<HTMLFormElement>,
    control: ComputedAuditControlRow,
  ) {
    event.preventDefault();
    if (!canEditOverrides) {
      return;
    }
    const targetId = control.controlStatusId ?? control.frameworkControlId;
    setOverrideError(null);
    setStatusBanner(null);
    setSavingControlRef(control.controlRef);

    try {
      const response = await apiClient.audits.overrideControl(auditId, targetId, {
        overrideStatus: draftOverrideStatus,
        overrideJustification: draftJustification,
      });
      onOverrideSaved(response);
      setEditingControlRef(null);
      setStatusBanner(
        `Saved manual override (${CONTROL_STATUS_META[draftOverrideStatus].label}) on ${control.controlRef}.`,
      );
    } catch (err) {
      if (err instanceof ApiClientError) {
        setOverrideError(err.fields?.['overrideJustification'] ?? err.message);
      } else {
        setOverrideError('Unable to save control status override right now.');
      }
    } finally {
      setSavingControlRef(null);
    }
  }

  async function handleClearOverride(control: ComputedAuditControlRow) {
    if (!canEditOverrides) {
      return;
    }
    const targetId = control.controlStatusId ?? control.frameworkControlId;
    setOverrideError(null);
    setStatusBanner(null);
    setSavingControlRef(control.controlRef);

    try {
      const response = await apiClient.audits.overrideControl(auditId, targetId, {
        overrideStatus: null,
      });
      onOverrideSaved(response);
      setEditingControlRef(null);
      setStatusBanner(
        `Cleared manual override on ${control.controlRef}; reverted to derived status (${CONTROL_STATUS_META[control.derivedStatus].label}).`,
      );
    } catch (err) {
      setOverrideError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to clear control status override right now.',
      );
    } finally {
      setSavingControlRef(null);
    }
  }

  return (
    <section
      aria-label="Compliance control mapping and coverage"
      data-testid="workspace-module-panel-control_mapping"
      className="space-y-5 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Compliance controls &amp; framework coverage
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Control statuses derive automatically from mapped checklist item results. Lead Auditors
            and Owners can record justified manual overrides.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-900">
            Overall coverage:{' '}
            <span data-testid="controls-overall-coverage-percent">{overallCoverage.percent}%</span>{' '}
            <span className="font-normal text-slate-700">
              ({overallCoverage.assessed}/{overallCoverage.total} assessed)
            </span>
          </div>

          <button
            type="button"
            onClick={onReturnToChecklist}
            className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            ← Return to checklist
          </button>
        </div>
      </div>

      {!canOverrideControls && isEditable ? (
        <p
          data-testid="controls-override-readonly-hint"
          className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs text-slate-700"
        >
          Only Lead Auditors or Organization Owners can override derived control statuses. Update
          mapped checklist items to change derived control statuses.
        </p>
      ) : null}

      {statusBanner ? (
        <div
          role="status"
          data-testid="controls-override-status-banner"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2 text-xs font-medium text-emerald-950"
        >
          {statusBanner}
        </div>
      ) : null}

      {loadError ? (
        <div
          role="alert"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-950"
        >
          {loadError}
        </div>
      ) : null}

      {loading && frameworks.length === 0 ? (
        <p className="py-6 text-center text-sm text-slate-700">Loading compliance frameworks…</p>
      ) : frameworks.length === 0 ? (
        <div
          data-testid="controls-empty-frameworks"
          className="rounded-xl border border-slate-200 bg-slate-50 p-6 text-center text-sm text-slate-700"
        >
          No compliance frameworks are currently attached to this audit.
        </div>
      ) : (
        <>
          {/* Per-framework tabs */}
          <div className="space-y-2">
            <p className="text-xs font-semibold text-slate-700">
              In-scope frameworks ({frameworks.length})
            </p>
            <div
              role="tablist"
              aria-label="In-scope compliance frameworks"
              className="flex flex-wrap items-center gap-2"
            >
              {frameworks.map((fw) => {
                const isSelected = activeFramework?.key === fw.key;
                return (
                  <button
                    key={fw.id}
                    type="button"
                    role="tab"
                    aria-selected={isSelected}
                    data-testid={`controls-framework-tab-${fw.key}`}
                    onClick={() => {
                      setSelectedFrameworkKey(fw.key);
                      setEditingControlRef(null);
                      setOverrideError(null);
                    }}
                    className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                      isSelected
                        ? 'border-slate-900 bg-slate-900 text-white'
                        : 'border-slate-300 bg-slate-50 text-slate-900 hover:bg-slate-100'
                    }`}
                  >
                    <span>{fw.name}</span>
                    <span
                      data-testid={`controls-framework-tab-coverage-${fw.key}`}
                      className={`rounded-full px-2 py-0.5 text-xs font-semibold ${
                        isSelected
                          ? 'bg-slate-700 text-white'
                          : 'border border-slate-300 bg-white text-slate-800'
                      }`}
                    >
                      {fw.coverage.percent}%
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {activeFramework ? (
            <div
              data-testid={`controls-active-framework-${activeFramework.key}`}
              className="space-y-4"
            >
              {/* Active framework coverage card */}
              <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-base font-semibold text-slate-900">
                        {activeFramework.name}
                      </h3>
                      <span className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-xs font-medium text-slate-800">
                        {activeFramework.key} (v{activeFramework.version})
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-slate-700">
                      {activeFramework.coverage.assessed} of {activeFramework.coverage.total}{' '}
                      in-scope controls assessed
                    </p>
                  </div>

                  <div className="text-right">
                    <span
                      data-testid="controls-active-framework-coverage"
                      className="text-xl font-bold text-slate-900"
                    >
                      {activeFramework.coverage.percent}%
                    </span>
                    <p className="text-xs text-slate-700">Coverage</p>
                  </div>
                </div>

                <CoverageSvgBar percent={activeFramework.coverage.percent} />

                {/* Status filter pills + search */}
                <div className="flex flex-wrap items-end justify-between gap-3 pt-1">
                  <div
                    role="group"
                    aria-label="Filter controls by effective status"
                    className="flex flex-wrap items-center gap-1.5"
                  >
                    <button
                      type="button"
                      data-testid="controls-filter-ALL"
                      aria-pressed={statusFilter === 'ALL'}
                      onClick={() => setStatusFilter('ALL')}
                      className={`rounded-full border px-3 py-1 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                        statusFilter === 'ALL'
                          ? 'border-slate-900 bg-slate-900 text-white'
                          : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-100'
                      }`}
                    >
                      All ({activeFramework.controls.length})
                    </button>
                    {ControlStatusValues.map((st) => {
                      const meta = CONTROL_STATUS_META[st];
                      const count = activeFramework.coverage.byStatus[st];
                      const isPressed = statusFilter === st;
                      return (
                        <button
                          key={st}
                          type="button"
                          data-testid={`controls-filter-${st}`}
                          aria-pressed={isPressed}
                          onClick={() => setStatusFilter(st)}
                          className={`inline-flex items-center gap-1 rounded-full border px-3 py-1 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                            isPressed
                              ? 'border-slate-900 bg-slate-900 text-white'
                              : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-100'
                          }`}
                        >
                          {meta.icon ? <span aria-hidden="true">{meta.icon}</span> : null}
                          <span>
                            {meta.shortLabel} ({count})
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  <div className="w-full sm:w-64">
                    <label
                      htmlFor="controls-search-input"
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Search controls or items
                    </label>
                    <input
                      id="controls-search-input"
                      type="search"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="e.g. A.5.1, policy, GOV-01"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>
                </div>
              </div>

              {/* Controls list */}
              {filteredControls.length === 0 ? (
                <p className="rounded-xl border border-slate-200 bg-slate-50 p-6 text-center text-sm text-slate-700">
                  No controls match the active status or search filter.
                </p>
              ) : (
                <div
                  role="region"
                  aria-label={`${activeFramework.name} controls`}
                  tabIndex={0}
                  className="overflow-x-auto rounded-xl border border-slate-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                    <thead className="bg-slate-50 text-slate-800">
                      <tr>
                        <th scope="col" className="px-4 py-3 font-semibold">
                          Control
                        </th>
                        <th scope="col" className="px-4 py-3 font-semibold">
                          Mapped checklist items
                        </th>
                        <th scope="col" className="px-4 py-3 font-semibold">
                          Derived status
                        </th>
                        <th scope="col" className="px-4 py-3 font-semibold">
                          Effective status
                        </th>
                        {canEditOverrides ? (
                          <th scope="col" className="px-4 py-3 text-right font-semibold">
                            Override
                          </th>
                        ) : null}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 bg-white">
                      {filteredControls.map((ctrl) => {
                        const derivedMeta = CONTROL_STATUS_META[ctrl.derivedStatus];
                        const effectiveMeta = CONTROL_STATUS_META[ctrl.effectiveStatus];
                        const isEditing = editingControlRef === ctrl.controlRef;
                        const isSaving = savingControlRef === ctrl.controlRef;
                        const safeIdSuffix = ctrl.controlRef.replace(/[^a-zA-Z0-9_-]/g, '_');

                        return (
                          <tr
                            key={ctrl.frameworkControlId}
                            data-testid={`control-row-${ctrl.controlRef}`}
                            className="align-top"
                          >
                            <td className="px-4 py-3">
                              <p className="font-mono text-xs font-bold text-slate-900">
                                {ctrl.controlId}
                              </p>
                              <p className="mt-0.5 text-xs font-medium text-slate-900">
                                {ctrl.title}
                              </p>
                              <p className="mt-0.5 font-mono text-[11px] text-slate-600">
                                {ctrl.controlRef}
                              </p>
                            </td>

                            <td className="px-4 py-3">
                              {ctrl.mappedItems.length === 0 ? (
                                <span className="text-xs text-slate-600">
                                  No mapped items in this audit
                                </span>
                              ) : (
                                <div className="flex flex-wrap gap-1.5">
                                  {ctrl.mappedItems.map((item) => {
                                    const itemMeta = ITEM_RESULT_META[item.result];
                                    return (
                                      <button
                                        key={item.id}
                                        type="button"
                                        data-testid={`control-mapped-item-${ctrl.controlRef}-${item.itemKey}`}
                                        onClick={() => onJumpToChecklistItem?.(item)}
                                        title={`${item.itemKey}: ${item.title} (${itemMeta.label})`}
                                        className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${itemMeta.chipClassName}`}
                                      >
                                        {itemMeta.icon ? (
                                          <span aria-hidden="true">{itemMeta.icon}</span>
                                        ) : null}
                                        <span>{item.itemKey}</span>
                                        <span className="font-normal">· {itemMeta.label}</span>
                                      </button>
                                    );
                                  })}
                                </div>
                              )}
                            </td>

                            <td className="px-4 py-3">
                              <span
                                data-testid={`control-derived-status-${ctrl.controlRef}`}
                                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${derivedMeta.className}`}
                              >
                                {derivedMeta.icon ? (
                                  <span aria-hidden="true">{derivedMeta.icon}</span>
                                ) : null}
                                <span>{derivedMeta.label}</span>
                              </span>
                            </td>

                            <td className="px-4 py-3">
                              <div className="space-y-1.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span
                                    data-testid={`control-effective-status-${ctrl.controlRef}`}
                                    className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${effectiveMeta.className}`}
                                  >
                                    {effectiveMeta.icon ? (
                                      <span aria-hidden="true">{effectiveMeta.icon}</span>
                                    ) : null}
                                    <span>{effectiveMeta.label}</span>
                                  </span>
                                  {ctrl.overrideStatus !== null ? (
                                    <span
                                      data-testid={`control-override-badge-${ctrl.controlRef}`}
                                      className="rounded border border-indigo-300 bg-indigo-50 px-1.5 py-0.5 text-[11px] font-semibold text-indigo-950"
                                    >
                                      Manual override
                                    </span>
                                  ) : null}
                                </div>

                                {ctrl.overrideStatus !== null && ctrl.overrideJustification ? (
                                  <div
                                    data-testid={`control-override-justification-${ctrl.controlRef}`}
                                    className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-800"
                                  >
                                    <p className="font-medium text-slate-900">
                                      Justification: {ctrl.overrideJustification}
                                    </p>
                                    {ctrl.overriddenBy ? (
                                      <p className="mt-0.5 text-[11px] text-slate-600">
                                        Overridden by {ctrl.overriddenBy.name}
                                      </p>
                                    ) : null}
                                  </div>
                                ) : null}

                                {isEditing && canEditOverrides ? (
                                  <form
                                    data-testid={`control-override-form-${ctrl.controlRef}`}
                                    onSubmit={(e) => void handleSaveOverride(e, ctrl)}
                                    className="mt-2 space-y-2.5 rounded-xl border border-slate-300 bg-slate-50 p-3"
                                  >
                                    {overrideError ? (
                                      <p
                                        role="alert"
                                        data-testid={`control-override-error-${ctrl.controlRef}`}
                                        className="rounded-lg border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs font-medium text-rose-950"
                                      >
                                        {overrideError}
                                      </p>
                                    ) : null}

                                    <div>
                                      <label
                                        htmlFor={`override-status-${safeIdSuffix}`}
                                        className="block text-xs font-semibold text-slate-800"
                                      >
                                        Override status
                                      </label>
                                      <select
                                        id={`override-status-${safeIdSuffix}`}
                                        data-testid={`control-override-status-select-${ctrl.controlRef}`}
                                        value={draftOverrideStatus}
                                        onChange={(e) =>
                                          setDraftOverrideStatus(e.target.value as ControlStatus)
                                        }
                                        className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                      >
                                        {ControlStatusValues.map((st) => (
                                          <option key={st} value={st}>
                                            {CONTROL_STATUS_META[st].label}
                                          </option>
                                        ))}
                                      </select>
                                    </div>

                                    <div>
                                      <label
                                        htmlFor={`override-justification-${safeIdSuffix}`}
                                        className="block text-xs font-semibold text-slate-800"
                                      >
                                        Written justification *
                                      </label>
                                      <textarea
                                        id={`override-justification-${safeIdSuffix}`}
                                        rows={2}
                                        data-testid={`control-override-justification-input-${ctrl.controlRef}`}
                                        value={draftJustification}
                                        onChange={(e) => setDraftJustification(e.target.value)}
                                        placeholder="Document compensating controls, external evidence, or scope rationale…"
                                        className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                      />
                                    </div>

                                    <div className="flex flex-wrap items-center justify-end gap-2">
                                      {ctrl.overrideStatus !== null ? (
                                        <button
                                          type="button"
                                          disabled={isSaving}
                                          data-testid={`control-clear-override-btn-${ctrl.controlRef}`}
                                          onClick={() => void handleClearOverride(ctrl)}
                                          className="rounded-lg border border-rose-300 bg-white px-2.5 py-1 text-xs font-semibold text-rose-900 hover:bg-rose-50 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                        >
                                          Clear override
                                        </button>
                                      ) : null}
                                      <button
                                        type="button"
                                        disabled={isSaving}
                                        onClick={() => {
                                          setEditingControlRef(null);
                                          setOverrideError(null);
                                        }}
                                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                      >
                                        Cancel
                                      </button>
                                      <button
                                        type="submit"
                                        disabled={isSaving}
                                        data-testid={`control-save-override-btn-${ctrl.controlRef}`}
                                        className="rounded-lg bg-brand px-3 py-1 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                      >
                                        {isSaving ? 'Saving…' : 'Save override'}
                                      </button>
                                    </div>
                                  </form>
                                ) : null}
                              </div>
                            </td>

                            {canEditOverrides ? (
                              <td className="px-4 py-3 text-right">
                                <button
                                  type="button"
                                  data-testid={`control-override-btn-${ctrl.controlRef}`}
                                  aria-expanded={isEditing}
                                  onClick={() => {
                                    if (isEditing) {
                                      setEditingControlRef(null);
                                      setOverrideError(null);
                                    } else {
                                      openOverrideEditor(ctrl);
                                    }
                                  }}
                                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                >
                                  {isEditing
                                    ? 'Close'
                                    : ctrl.overrideStatus !== null
                                      ? 'Edit override'
                                      : 'Override'}
                                </button>
                              </td>
                            ) : null}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}
