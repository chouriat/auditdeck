'use client';

import { type FrameworkCatalogSummaryResponse } from '@auditdeck/api-client';
import { type EventTrigger, type ResolvedProfileField, type ScanKind } from '@auditdeck/core';

import { EVENT_TRIGGER_LABELS } from '../templates/template-labels';
import {
  appendSourceIpLine,
  AutomatedScanningFields,
  EMPTY_AUTOMATED_SCANNING_DRAFT,
  type AutomatedScanningFormDraft,
} from './AutomatedScanningFields';

export interface RulesOfEngagementFormDraft {
  readonly allowedTechniquesText: string;
  readonly forbiddenTechniquesText: string;
  readonly testingWindows: string;
  readonly sourceIpsText: string;
  readonly emergencyStopContact: string;
  readonly dataHandling: string;
  readonly thirdPartyPermission: string;
  readonly stopConditions: string;
  readonly signedBy: string;
  readonly signedDate: string;
  readonly automatedScanning?: AutomatedScanningFormDraft | undefined;
}

export const EMPTY_ROE_DRAFT: RulesOfEngagementFormDraft = Object.freeze({
  allowedTechniquesText: '',
  forbiddenTechniquesText: '',
  testingWindows: '',
  sourceIpsText: '',
  emergencyStopContact: '',
  dataHandling: '',
  thirdPartyPermission: '',
  stopConditions: '',
  signedBy: '',
  signedDate: '',
  automatedScanning: EMPTY_AUTOMATED_SCANNING_DRAFT,
});

export function splitNonEmptyLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export function getProfileFieldPath(field: ResolvedProfileField): string {
  return field.source.kind === 'party'
    ? `partyDetails.${field.key}`
    : `objectiveDetails.${field.source.objective}.${field.key}`;
}

export interface ProfileDetailsFieldsProps {
  readonly fields: readonly ResolvedProfileField[];
  readonly required: boolean;
  readonly deferrableInDraftKeys?: ReadonlySet<string> | undefined;
  readonly valuesByPath: Readonly<Record<string, unknown>>;
  readonly selectedAuditeeName: string | null;
  readonly availableFrameworks: readonly FrameworkCatalogSummaryResponse[];
  readonly fieldErrors: Readonly<Record<string, string>>;
  readonly onChangeField: (path: string, value: unknown) => void;
  readonly scanSourceIp?: string | null | undefined;
  readonly availableScanKinds?: readonly ScanKind[] | undefined;
}

function formatEnumOptionLabel(option: string): string {
  return option
    .split('_')
    .map((part) => (part.length > 0 ? part[0]! + part.slice(1).toLowerCase() : ''))
    .join(' ');
}

export function ProfileDetailsFields({
  fields,
  required,
  deferrableInDraftKeys,
  valuesByPath,
  selectedAuditeeName,
  availableFrameworks,
  fieldErrors,
  onChangeField,
  scanSourceIp,
  availableScanKinds,
}: ProfileDetailsFieldsProps) {
  if (fields.length === 0) {
    return null;
  }

  return (
    <div className="space-y-4">
      {fields.map((field) => {
        const path = getProfileFieldPath(field);
        const inputId = `profile-field-${path.replace(/\./g, '-')}`;
        const rawValue = Object.hasOwn(valuesByPath, path) ? valuesByPath[path] : undefined;
        const errorMsg = fieldErrors[field.key] ?? fieldErrors[path] ?? null;

        return (
          <div
            key={path}
            data-testid={`profile-field-block-${field.key}`}
            className="rounded-lg border border-slate-200 bg-slate-50 p-4"
          >
            {field.type === 'auditee' ? (
              <div>
                <p className="text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </p>
                <p className="mt-1 text-sm text-slate-900">
                  {selectedAuditeeName ? (
                    <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800">
                      <span aria-hidden="true">◆</span>
                      <span>{selectedAuditeeName} (selected in Step 2)</span>
                    </span>
                  ) : (
                    <span className="text-xs text-amber-900">
                      Select an auditee in Step 2 first.
                    </span>
                  )}
                </p>
              </div>
            ) : null}

            {field.type === 'text' ? (
              <div>
                <label htmlFor={inputId} className="block text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </label>
                {field.help ? <p className="mt-0.5 text-xs text-slate-500">{field.help}</p> : null}
                {deferrableInDraftKeys?.has(field.key) ? (
                  <p className="mt-0.5 text-xs text-slate-700">
                    Required before starting the audit; may be deferred while creating the draft
                    engagement.
                  </p>
                ) : null}
                <textarea
                  id={inputId}
                  rows={2}
                  value={typeof rawValue === 'string' ? rawValue : ''}
                  onChange={(event) => onChangeField(path, event.target.value)}
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
            ) : null}

            {field.type === 'enum' || field.type === 'trigger' ? (
              <div>
                <label htmlFor={inputId} className="block text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </label>
                {field.help ? <p className="mt-0.5 text-xs text-slate-500">{field.help}</p> : null}
                <select
                  id={inputId}
                  value={typeof rawValue === 'string' ? rawValue : ''}
                  onChange={(event) =>
                    onChangeField(
                      path,
                      event.target.value.length > 0 ? event.target.value : undefined,
                    )
                  }
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  <option value="">Select {field.label.toLowerCase()}…</option>
                  {(field.options ?? []).map((opt) => (
                    <option key={opt} value={opt}>
                      {field.type === 'trigger' && Object.hasOwn(EVENT_TRIGGER_LABELS, opt)
                        ? `${EVENT_TRIGGER_LABELS[opt as EventTrigger]} (${opt})`
                        : `${formatEnumOptionLabel(opt)} (${opt})`}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

            {field.type === 'list' ? (
              <div>
                <label htmlFor={inputId} className="block text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </label>
                <p className="mt-0.5 text-xs text-slate-500">
                  {field.help ? `${field.help} · ` : ''}Enter one entry per line.
                </p>
                <textarea
                  id={inputId}
                  rows={3}
                  value={
                    typeof rawValue === 'string'
                      ? rawValue
                      : Array.isArray(rawValue)
                        ? rawValue.join('\n')
                        : ''
                  }
                  onChange={(event) => onChangeField(path, event.target.value)}
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
            ) : null}

            {field.type === 'number' ? (
              <div>
                <label htmlFor={inputId} className="block text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </label>
                {field.help ? <p className="mt-0.5 text-xs text-slate-500">{field.help}</p> : null}
                <input
                  id={inputId}
                  type="number"
                  value={
                    typeof rawValue === 'number'
                      ? String(rawValue)
                      : typeof rawValue === 'string'
                        ? rawValue
                        : ''
                  }
                  onChange={(event) => {
                    const text = event.target.value;
                    if (text.trim().length === 0) {
                      onChangeField(path, undefined);
                    } else {
                      const num = Number(text);
                      onChangeField(path, Number.isFinite(num) ? num : text);
                    }
                  }}
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 sm:max-w-xs focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
            ) : null}

            {field.type === 'date' ? (
              <div>
                <label htmlFor={inputId} className="block text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </label>
                {field.help ? <p className="mt-0.5 text-xs text-slate-500">{field.help}</p> : null}
                <input
                  id={inputId}
                  type="date"
                  value={typeof rawValue === 'string' ? rawValue : ''}
                  onChange={(event) =>
                    onChangeField(
                      path,
                      event.target.value.length > 0 ? event.target.value : undefined,
                    )
                  }
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 sm:max-w-xs focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
            ) : null}

            {field.type === 'dateRange' ? (
              <fieldset>
                <legend className="text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </legend>
                {field.help ? <p className="mt-0.5 text-xs text-slate-500">{field.help}</p> : null}
                <div className="mt-2 grid gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor={`${inputId}-start`}
                      className="block text-xs font-medium text-slate-700"
                    >
                      {field.label} start date
                    </label>
                    <input
                      id={`${inputId}-start`}
                      type="date"
                      value={
                        typeof rawValue === 'object' &&
                        rawValue !== null &&
                        'start' in rawValue &&
                        typeof (rawValue as { start?: unknown }).start === 'string'
                          ? (rawValue as { start: string }).start
                          : ''
                      }
                      onChange={(event) => {
                        const curr =
                          typeof rawValue === 'object' && rawValue !== null
                            ? (rawValue as { start?: string; end?: string })
                            : {};
                        onChangeField(path, {
                          ...curr,
                          start: event.target.value,
                        });
                      }}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor={`${inputId}-end`}
                      className="block text-xs font-medium text-slate-700"
                    >
                      {field.label} end date
                    </label>
                    <input
                      id={`${inputId}-end`}
                      type="date"
                      value={
                        typeof rawValue === 'object' &&
                        rawValue !== null &&
                        'end' in rawValue &&
                        typeof (rawValue as { end?: unknown }).end === 'string'
                          ? (rawValue as { end: string }).end
                          : ''
                      }
                      onChange={(event) => {
                        const curr =
                          typeof rawValue === 'object' && rawValue !== null
                            ? (rawValue as { start?: string; end?: string })
                            : {};
                        onChangeField(path, {
                          ...curr,
                          end: event.target.value,
                        });
                      }}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>
                </div>
              </fieldset>
            ) : null}

            {field.type === 'frameworkList' ? (
              <fieldset>
                <legend className="text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </legend>
                {field.help ? <p className="mt-0.5 text-xs text-slate-500">{field.help}</p> : null}
                <div className="mt-2 grid gap-2 sm:grid-cols-2">
                  {availableFrameworks.map((fw) => {
                    const selectedList = Array.isArray(rawValue)
                      ? rawValue.filter((v): v is string => typeof v === 'string')
                      : [];
                    const checked = selectedList.includes(fw.key);
                    return (
                      <label
                        key={fw.id}
                        className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-2.5 text-xs ${
                          checked
                            ? 'border-slate-900 bg-white text-slate-900'
                            : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            const next = checked
                              ? selectedList.filter((item) => item !== fw.key)
                              : [...selectedList, fw.key];
                            onChangeField(path, next);
                          }}
                          className="mt-0.5"
                        />
                        <div>
                          <p className="font-semibold text-slate-900">{fw.name}</p>
                          <p className="font-mono text-slate-500">
                            {fw.key} · {fw.controlCount} controls
                          </p>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </fieldset>
            ) : null}

            {field.type === 'rulesOfEngagement' ? (
              <fieldset className="space-y-3">
                <legend className="text-sm font-medium text-slate-800">
                  {field.label}
                  {required ? <span className="ml-1 text-rose-700">*</span> : null}
                </legend>
                <p className="text-xs text-slate-600">
                  {deferrableInDraftKeys?.has(field.key)
                    ? 'Required before starting the audit; may be deferred while creating the draft engagement so the signed document can be uploaded in the Rules of engagement tab.'
                    : 'A signed rules of engagement document can be attached via Evidence before starting the audit.'}
                </p>
                {(() => {
                  const roe =
                    typeof rawValue === 'object' && rawValue !== null
                      ? (rawValue as Partial<RulesOfEngagementFormDraft>)
                      : EMPTY_ROE_DRAFT;
                  const updateRoe = (patch: Partial<RulesOfEngagementFormDraft>) =>
                    onChangeField(path, { ...EMPTY_ROE_DRAFT, ...roe, ...patch });

                  return (
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label
                          htmlFor={`${inputId}-allowed`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Allowed techniques (one per line)
                        </label>
                        <textarea
                          id={`${inputId}-allowed`}
                          rows={2}
                          value={roe.allowedTechniquesText ?? ''}
                          onChange={(event) =>
                            updateRoe({ allowedTechniquesText: event.target.value })
                          }
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor={`${inputId}-forbidden`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Forbidden techniques (one per line, optional)
                        </label>
                        <textarea
                          id={`${inputId}-forbidden`}
                          rows={2}
                          value={roe.forbiddenTechniquesText ?? ''}
                          onChange={(event) =>
                            updateRoe({ forbiddenTechniquesText: event.target.value })
                          }
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor={`${inputId}-stop`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Emergency stop contact
                        </label>
                        <input
                          id={`${inputId}-stop`}
                          type="text"
                          value={roe.emergencyStopContact ?? ''}
                          onChange={(event) =>
                            updateRoe({ emergencyStopContact: event.target.value })
                          }
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor={`${inputId}-windows`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Testing windows (optional)
                        </label>
                        <input
                          id={`${inputId}-windows`}
                          type="text"
                          value={roe.testingWindows ?? ''}
                          onChange={(event) => updateRoe({ testingWindows: event.target.value })}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor={`${inputId}-ips`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Source IPs (one per line, optional)
                        </label>
                        <textarea
                          id={`${inputId}-ips`}
                          rows={2}
                          value={roe.sourceIpsText ?? ''}
                          onChange={(event) => updateRoe({ sourceIpsText: event.target.value })}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor={`${inputId}-data`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Data handling rules
                        </label>
                        <textarea
                          id={`${inputId}-data`}
                          rows={2}
                          value={roe.dataHandling ?? ''}
                          onChange={(event) => updateRoe({ dataHandling: event.target.value })}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor={`${inputId}-third-party`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Third-party permission (optional)
                        </label>
                        <textarea
                          id={`${inputId}-third-party`}
                          rows={2}
                          value={roe.thirdPartyPermission ?? ''}
                          onChange={(event) =>
                            updateRoe({ thirdPartyPermission: event.target.value })
                          }
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor={`${inputId}-stop-conditions`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Stop conditions (optional)
                        </label>
                        <textarea
                          id={`${inputId}-stop-conditions`}
                          rows={2}
                          value={roe.stopConditions ?? ''}
                          onChange={(event) => updateRoe({ stopConditions: event.target.value })}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <AutomatedScanningFields
                          idPrefix={`${inputId}-scanning`}
                          draft={roe.automatedScanning ?? EMPTY_AUTOMATED_SCANNING_DRAFT}
                          onChange={(nextScanning) =>
                            updateRoe({ automatedScanning: nextScanning })
                          }
                          sourceIpsText={roe.sourceIpsText ?? ''}
                          onAddSourceIp={(ip) =>
                            updateRoe({
                              sourceIpsText: appendSourceIpLine(roe.sourceIpsText ?? '', ip),
                            })
                          }
                          scanSourceIp={scanSourceIp}
                          availableScanKinds={availableScanKinds}
                        />
                      </div>
                    </div>
                  );
                })()}
              </fieldset>
            ) : null}

            {errorMsg ? (
              <p
                role="alert"
                data-testid={`field-error-${field.key}`}
                className="mt-2 text-xs font-medium text-rose-800"
              >
                {errorMsg}
              </p>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}
