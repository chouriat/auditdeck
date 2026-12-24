'use client';

import { useId, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type ScannerImportEntryResponse,
  type ScannerImportResponse,
} from '@auditdeck/api-client';

import { AutomationCard, buttonPrimary, buttonSecondary } from './automation-ui';

import type { ScannerFormat, ScannerSeverity } from '@auditdeck/core';

export interface ScannerImportPanelProps {
  readonly auditId: string;
  readonly canImport: boolean;
  readonly editable: boolean;
}

const MAX_FILE_BYTES = 5_000_000;

const FORMAT_OPTIONS: readonly { value: ScannerFormat | ''; label: string }[] = [
  { value: '', label: 'Detect from the file' },
  { value: 'zap_json', label: 'OWASP ZAP, JSON report' },
  { value: 'zap_xml', label: 'OWASP ZAP, XML report' },
  { value: 'nuclei_jsonl', label: 'nuclei, JSON lines' },
  { value: 'trivy_json', label: 'Trivy, JSON report' },
  { value: 'naabu_jsonl', label: 'naabu, JSON lines' },
];

const SEVERITY_META: Readonly<Record<ScannerSeverity, { label: string; className: string }>> = {
  critical: { label: 'Critical', className: 'border-rose-300 bg-rose-50 text-rose-950' },
  high: { label: 'High', className: 'border-orange-300 bg-orange-50 text-orange-950' },
  medium: { label: 'Medium', className: 'border-amber-300 bg-amber-50 text-amber-950' },
  low: { label: 'Low', className: 'border-sky-300 bg-sky-50 text-sky-950' },
  info: { label: 'Informational', className: 'border-slate-300 bg-slate-50 text-slate-900' },
};

function skipLabel(entry: ScannerImportEntryResponse): string | null {
  switch (entry.skip) {
    case 'already_imported':
      return `Already imported as ${entry.duplicateOf ?? 'a finding'}`;
    case 'same_title':
      return `Same title as ${entry.duplicateOf ?? 'a finding'}`;
    case 'informational':
      return 'Informational, not imported';
    case 'limit':
      return 'Over the 300 findings limit';
    case 'not_selected':
      return 'Not selected';
    default:
      return null;
  }
}

export function ScannerImportPanel({ auditId, canImport, editable }: ScannerImportPanelProps) {
  const fileInputId = useId();
  const formatId = useId();
  const [file, setFile] = useState<{ name: string; content: string } | null>(null);
  const [format, setFormat] = useState<ScannerFormat | ''>('');
  const [includeInformational, setIncludeInformational] = useState(false);
  const [preview, setPreview] = useState<ScannerImportResponse | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [result, setResult] = useState<ScannerImportResponse | null>(null);
  const [busy, setBusy] = useState<'preview' | 'import' | null>(null);
  const [error, setError] = useState<string | null>(null);

  const disabled = !canImport || !editable;

  async function onFileChange(list: FileList | null) {
    setPreview(null);
    setResult(null);
    setError(null);
    const chosen = list?.[0];
    if (!chosen) {
      setFile(null);
      return;
    }
    if (chosen.size > MAX_FILE_BYTES) {
      setFile(null);
      setError('The file is larger than 5 MB. Export only the alerts you need.');
      return;
    }
    setFile({ name: chosen.name, content: await chosen.text() });
  }

  function requestBody(dryRun: boolean) {
    return {
      fileName: file!.name,
      content: file!.content,
      dryRun,
      includeInformational,
      ...(format ? { format } : {}),
      ...(dryRun ? {} : { fingerprints: [...selected] }),
    };
  }

  async function onPreview() {
    if (!file) {
      return;
    }
    setBusy('preview');
    setError(null);
    setResult(null);
    try {
      const response = await apiClient.automation.importScannerOutput(auditId, requestBody(true));
      setPreview(response.import);
      setSelected(
        new Set(response.import.entries.filter((e) => e.skip === null).map((e) => e.fingerprint)),
      );
    } catch (err) {
      setPreview(null);
      setError(err instanceof ApiClientError ? err.message : 'The file could not be read.');
    } finally {
      setBusy(null);
    }
  }

  async function onImport() {
    if (!file || selected.size === 0) {
      return;
    }
    setBusy('import');
    setError(null);
    try {
      const response = await apiClient.automation.importScannerOutput(auditId, requestBody(false));
      setResult(response.import);
      setPreview(null);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'The import failed.');
    } finally {
      setBusy(null);
    }
  }

  function toggle(fingerprint: string) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(fingerprint)) {
        next.delete(fingerprint);
      } else {
        next.add(fingerprint);
      }
      return next;
    });
  }

  const created = result?.entries.filter((e) => e.createdFindingCode !== null) ?? [];

  return (
    <AutomationCard
      testId="scanner-import-panel"
      title="Scanner import"
      description="Turn OWASP ZAP, nuclei, Trivy or naabu output into draft findings. Drafts are internal only and unverified until an auditor reviews them. Issues already on this audit are skipped."
    >
      <div className="grid gap-4 sm:grid-cols-[1fr_16rem]">
        <div className="space-y-1.5">
          <label htmlFor={fileInputId} className="block text-sm font-semibold text-slate-900">
            Scanner file
          </label>
          <input
            id={fileInputId}
            type="file"
            accept=".json,.jsonl,.xml,application/json,application/xml,text/xml"
            disabled={disabled}
            onChange={(event) => void onFileChange(event.target.files)}
            className="block w-full text-sm text-slate-800 file:mr-3 file:rounded-lg file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-sm file:font-semibold file:text-slate-900 hover:file:bg-slate-100"
          />
          <p className="text-xs text-slate-700">JSON, JSON lines or ZAP XML, up to 5 MB.</p>
        </div>
        <div className="space-y-1.5">
          <label htmlFor={formatId} className="block text-sm font-semibold text-slate-900">
            Format
          </label>
          <select
            id={formatId}
            value={format}
            disabled={disabled}
            onChange={(event) => setFormat(event.target.value as ScannerFormat | '')}
            className="block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
          >
            {FORMAT_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <label className="inline-flex items-center gap-2 text-sm text-slate-800">
          <input
            type="checkbox"
            checked={includeInformational}
            disabled={disabled}
            onChange={(event) => setIncludeInformational(event.target.checked)}
            className="h-4 w-4 rounded border-slate-400"
          />
          Import informational alerts as Low findings
        </label>
        <button
          type="button"
          className={buttonSecondary}
          disabled={disabled || !file || busy !== null}
          onClick={onPreview}
        >
          {busy === 'preview' ? 'Reading the file…' : 'Preview findings'}
        </button>
      </div>

      {!canImport ? (
        <p className="rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-800">
          Only the lead or an auditor assigned to this audit can import findings.
        </p>
      ) : !editable ? (
        <p className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-950">
          Findings cannot be added after the audit is published.
        </p>
      ) : null}
      {error ? (
        <p
          role="alert"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-950"
        >
          {error}
        </p>
      ) : null}

      {preview ? (
        <div className="space-y-3" data-testid="scanner-import-preview">
          <p className="text-sm text-slate-800">
            {preview.scanner}: {preview.entries.length} distinct{' '}
            {preview.entries.length === 1 ? 'issue' : 'issues'}, {preview.skippedCount} skipped.
          </p>
          <ul className="divide-y divide-slate-200 overflow-hidden rounded-lg border border-slate-200">
            {preview.entries.map((entry) => {
              const reason = skipLabel(entry);
              const importable = entry.skip === null;
              const meta = SEVERITY_META[entry.severity];
              return (
                <li key={entry.fingerprint} className="flex items-start gap-3 px-4 py-3">
                  <input
                    type="checkbox"
                    aria-label={`Import ${entry.title}`}
                    checked={importable && selected.has(entry.fingerprint)}
                    disabled={!importable}
                    onChange={() => toggle(entry.fingerprint)}
                    className="mt-0.5 h-4 w-4 rounded border-slate-400"
                  />
                  <div className="min-w-0 flex-1 space-y-1">
                    <p
                      className={`text-sm font-medium ${importable ? 'text-slate-900' : 'text-slate-700'}`}
                    >
                      {entry.title}
                    </p>
                    <p className="text-xs text-slate-700">
                      <span className="font-mono">{entry.ruleId}</span>
                      {' · '}
                      {entry.instanceCount} {entry.instanceCount === 1 ? 'location' : 'locations'}
                      {entry.areaKey ? ` · area ${entry.areaKey}` : ''}
                      {reason ? ` · ${reason}` : ''}
                    </p>
                  </div>
                  <span
                    className={`shrink-0 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${meta.className}`}
                  >
                    {meta.label}
                  </span>
                </li>
              );
            })}
          </ul>
          <div className="flex justify-end">
            <button
              type="button"
              className={buttonPrimary}
              disabled={selected.size === 0 || busy !== null}
              onClick={onImport}
            >
              {busy === 'import'
                ? 'Creating findings…'
                : `Create ${selected.size} draft ${selected.size === 1 ? 'finding' : 'findings'}`}
            </button>
          </div>
        </div>
      ) : null}

      {result ? (
        <div
          role="status"
          data-testid="scanner-import-result"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-950"
        >
          <p className="font-semibold">
            {result.createdCount} draft {result.createdCount === 1 ? 'finding' : 'findings'} created
            {created.length > 0 ? `: ${created.map((e) => e.createdFindingCode).join(', ')}` : ''}.
          </p>
          <p className="mt-0.5">
            They are internal only. Review each one, verify it, then share it with the client. The
            original file is kept as internal evidence.
          </p>
        </div>
      ) : null}
    </AutomationCard>
  );
}
