'use client';

import {
  AutomatedScanningSchema,
  AVAILABLE_SCAN_KINDS,
  DEFAULT_SCAN_REQUESTS_PER_SECOND,
  isValidIanaTimeZone,
  MAX_SCAN_REQUESTS_PER_SECOND,
  MIN_SCAN_REQUESTS_PER_SECOND,
  orderScanDays,
  orderScanKinds,
  SCAN_DAY_LABELS,
  SCAN_KIND_META,
  SCAN_TIME_HH_MM_REGEX,
  ScanDayValues,
  ScanKindValues,
  type AutomatedScanning,
  type ScanDay,
  type ScanKind,
} from '@auditdeck/core';

export const DEFAULT_WEEKDAY_SCAN_DAYS: readonly ScanDay[] = Object.freeze([
  'MON',
  'TUE',
  'WED',
  'THU',
  'FRI',
]);

export interface AutomatedScanningFormDraft {
  readonly enabled: boolean;
  readonly kinds: readonly ScanKind[];
  readonly maxRequestsPerSecond: string;
  readonly hoursEnabled: boolean;
  readonly timeZone: string;
  readonly days: readonly ScanDay[];
  readonly from: string;
  readonly to: string;
}

export const EMPTY_AUTOMATED_SCANNING_DRAFT: AutomatedScanningFormDraft = Object.freeze({
  enabled: false,
  kinds: Object.freeze([]),
  maxRequestsPerSecond: String(DEFAULT_SCAN_REQUESTS_PER_SECOND),
  hoursEnabled: false,
  timeZone: 'UTC',
  days: DEFAULT_WEEKDAY_SCAN_DAYS,
  from: '09:00',
  to: '17:00',
});

const KNOWN_SCAN_KINDS = new Set<string>(ScanKindValues);
const KNOWN_SCAN_DAYS = new Set<string>(ScanDayValues);

export function areAutomatedScanningDraftsEqual(
  a: AutomatedScanningFormDraft,
  b: AutomatedScanningFormDraft,
): boolean {
  if (
    a.enabled !== b.enabled ||
    a.maxRequestsPerSecond !== b.maxRequestsPerSecond ||
    a.hoursEnabled !== b.hoursEnabled ||
    a.timeZone !== b.timeZone ||
    a.from !== b.from ||
    a.to !== b.to ||
    a.kinds.length !== b.kinds.length ||
    a.days.length !== b.days.length
  ) {
    return false;
  }
  for (let i = 0; i < a.kinds.length; i += 1) {
    if (a.kinds[i] !== b.kinds[i]) {
      return false;
    }
  }
  for (let i = 0; i < a.days.length; i += 1) {
    if (a.days[i] !== b.days[i]) {
      return false;
    }
  }
  return true;
}

export function toAutomatedScanningFormDraft(raw: unknown): AutomatedScanningFormDraft {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return EMPTY_AUTOMATED_SCANNING_DRAFT;
  }
  const rec = raw as Record<string, unknown>;

  // Already a form draft object
  if (typeof rec['enabled'] === 'boolean') {
    const rawKinds = Array.isArray(rec['kinds'])
      ? rec['kinds'].filter(
          (item): item is ScanKind => typeof item === 'string' && KNOWN_SCAN_KINDS.has(item),
        )
      : [];
    const rawDays = Array.isArray(rec['days'])
      ? rec['days'].filter(
          (item): item is ScanDay => typeof item === 'string' && KNOWN_SCAN_DAYS.has(item),
        )
      : [...DEFAULT_WEEKDAY_SCAN_DAYS];
    return {
      enabled: rec['enabled'],
      kinds: orderScanKinds(rawKinds),
      maxRequestsPerSecond:
        typeof rec['maxRequestsPerSecond'] === 'string'
          ? rec['maxRequestsPerSecond']
          : typeof rec['maxRequestsPerSecond'] === 'number' &&
              Number.isFinite(rec['maxRequestsPerSecond'])
            ? String(rec['maxRequestsPerSecond'])
            : String(DEFAULT_SCAN_REQUESTS_PER_SECOND),
      hoursEnabled: rec['hoursEnabled'] === true,
      timeZone: typeof rec['timeZone'] === 'string' ? rec['timeZone'] : 'UTC',
      days: rawDays.length > 0 ? orderScanDays(rawDays) : DEFAULT_WEEKDAY_SCAN_DAYS,
      from: typeof rec['from'] === 'string' ? rec['from'] : '09:00',
      to: typeof rec['to'] === 'string' ? rec['to'] : '17:00',
    };
  }

  // Domain AutomatedScanning object
  const rawKinds = Array.isArray(rec['kinds'])
    ? rec['kinds'].filter(
        (item): item is ScanKind => typeof item === 'string' && KNOWN_SCAN_KINDS.has(item),
      )
    : [];
  if (rawKinds.length === 0) {
    return EMPTY_AUTOMATED_SCANNING_DRAFT;
  }

  const rate =
    typeof rec['maxRequestsPerSecond'] === 'number' && Number.isFinite(rec['maxRequestsPerSecond'])
      ? String(rec['maxRequestsPerSecond'])
      : String(DEFAULT_SCAN_REQUESTS_PER_SECOND);

  const rawHours =
    typeof rec['hours'] === 'object' && rec['hours'] !== null && !Array.isArray(rec['hours'])
      ? (rec['hours'] as Record<string, unknown>)
      : null;

  const hoursDays =
    rawHours && Array.isArray(rawHours['days'])
      ? rawHours['days'].filter(
          (item): item is ScanDay => typeof item === 'string' && KNOWN_SCAN_DAYS.has(item),
        )
      : [];

  return {
    enabled: true,
    kinds: orderScanKinds(rawKinds),
    maxRequestsPerSecond: rate,
    hoursEnabled: rawHours !== null,
    timeZone: rawHours && typeof rawHours['timeZone'] === 'string' ? rawHours['timeZone'] : 'UTC',
    days: hoursDays.length > 0 ? orderScanDays(hoursDays) : DEFAULT_WEEKDAY_SCAN_DAYS,
    from: rawHours && typeof rawHours['from'] === 'string' ? rawHours['from'] : '09:00',
    to: rawHours && typeof rawHours['to'] === 'string' ? rawHours['to'] : '17:00',
  };
}

export function validateAutomatedScanningDraft(draft: AutomatedScanningFormDraft): string | null {
  if (!draft.enabled) {
    return null;
  }
  if (draft.kinds.length === 0) {
    return 'Select at least one kind of automated scan.';
  }
  if (
    draft.kinds.includes('SIGNED_IN') &&
    !draft.kinds.includes('WEBSITE_PASSIVE') &&
    !draft.kinds.includes('WEBSITE_ACTIVE')
  ) {
    return 'Signed-in pages require either website crawl (passive) or website active scan.';
  }

  const rateTrimmed = draft.maxRequestsPerSecond.trim();
  const rateNum = Number(rateTrimmed);
  if (
    rateTrimmed.length === 0 ||
    !/^\d+$/.test(rateTrimmed) ||
    !Number.isInteger(rateNum) ||
    rateNum < MIN_SCAN_REQUESTS_PER_SECOND ||
    rateNum > MAX_SCAN_REQUESTS_PER_SECOND
  ) {
    return `Maximum requests per second must be a whole number from ${MIN_SCAN_REQUESTS_PER_SECOND} to ${MAX_SCAN_REQUESTS_PER_SECOND}.`;
  }

  if (draft.hoursEnabled) {
    if (draft.days.length === 0) {
      return 'Select at least one permitted day for automated scanning.';
    }
    const cleanFrom = draft.from.trim();
    const cleanTo = draft.to.trim();
    if (!SCAN_TIME_HH_MM_REGEX.test(cleanFrom) || !SCAN_TIME_HH_MM_REGEX.test(cleanTo)) {
      return 'Automated scanning start and end times must use 24-hour HH:mm format.';
    }
    if (cleanFrom === cleanTo) {
      return 'Automated scanning end time must differ from start time.';
    }
    if (!isValidIanaTimeZone(draft.timeZone.trim())) {
      return 'Enter a valid time zone name (for example, Europe/Paris or UTC).';
    }
  }

  const candidate = toProposedAutomatedScanningInput(draft);
  const parsed = AutomatedScanningSchema.safeParse(candidate);
  if (!parsed.success) {
    return parsed.error.issues[0]?.message ?? 'Automated scanning settings are invalid.';
  }

  return null;
}

export function toProposedAutomatedScanningInput(
  draft: AutomatedScanningFormDraft,
): AutomatedScanning | undefined {
  if (!draft.enabled || draft.kinds.length === 0) {
    return undefined;
  }
  const rateTrimmed = draft.maxRequestsPerSecond.trim();
  const parsedRate = Number(rateTrimmed);
  const maxRequestsPerSecond =
    rateTrimmed.length > 0 && Number.isInteger(parsedRate)
      ? parsedRate
      : DEFAULT_SCAN_REQUESTS_PER_SECOND;

  return {
    kinds: [...orderScanKinds(draft.kinds)],
    maxRequestsPerSecond,
    ...(draft.hoursEnabled
      ? {
          hours: {
            timeZone: draft.timeZone.trim(),
            days: [...orderScanDays(draft.days)],
            from: draft.from.trim(),
            to: draft.to.trim(),
          },
        }
      : {}),
  };
}

export function toPatchAutomatedScanningPayload(
  draft: AutomatedScanningFormDraft,
  currentScanning: AutomatedScanning | null | undefined,
): Record<string, unknown> | null | undefined {
  if (!draft.enabled) {
    return currentScanning !== undefined && currentScanning !== null ? null : undefined;
  }

  const proposed = toProposedAutomatedScanningInput(draft);
  if (!proposed) {
    return currentScanning !== undefined && currentScanning !== null ? null : undefined;
  }

  return {
    kinds: proposed.kinds,
    maxRequestsPerSecond: proposed.maxRequestsPerSecond,
    ...(proposed.hours !== undefined
      ? { hours: proposed.hours }
      : currentScanning?.hours !== undefined
        ? { hours: null }
        : {}),
  };
}

export function isSourceIpAlreadyListed(sourceIpsText: string, scanSourceIp: string): boolean {
  const cleanIp = scanSourceIp.trim();
  if (cleanIp.length === 0) {
    return true;
  }
  const cidr32 = `${cleanIp}/32`;
  const lines = sourceIpsText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  return lines.some((line) => line === cleanIp || line === cidr32);
}

export function appendSourceIpLine(sourceIpsText: string, scanSourceIp: string): string {
  const cleanIp = scanSourceIp.trim();
  if (cleanIp.length === 0 || isSourceIpAlreadyListed(sourceIpsText, cleanIp)) {
    return sourceIpsText;
  }
  const trimmedExisting = sourceIpsText.trimEnd();
  return trimmedExisting.length === 0 ? cleanIp : `${trimmedExisting}\n${cleanIp}`;
}

export interface AutomatedScanningFieldsProps {
  readonly idPrefix: string;
  readonly draft: AutomatedScanningFormDraft;
  readonly onChange: (next: AutomatedScanningFormDraft) => void;
  readonly sourceIpsText: string;
  readonly onAddSourceIp: (ip: string) => void;
  readonly scanSourceIp?: string | null | undefined;
  readonly availableScanKinds?: readonly ScanKind[] | undefined;
  readonly disabled?: boolean | undefined;
}

export function AutomatedScanningFields({
  idPrefix,
  draft,
  onChange,
  sourceIpsText,
  onAddSourceIp,
  scanSourceIp,
  availableScanKinds = AVAILABLE_SCAN_KINDS,
  disabled = false,
}: AutomatedScanningFieldsProps) {
  const visibleKinds = orderScanKinds([...availableScanKinds, ...draft.kinds]);

  // While AVAILABLE_SCAN_KINDS is empty (and no scan terms are already stored), keep the group hidden.
  if (visibleKinds.length === 0 && !draft.enabled) {
    return null;
  }

  const cleanScanSourceIp = typeof scanSourceIp === 'string' ? scanSourceIp.trim() : '';
  const showSourceIpOffer =
    draft.enabled &&
    cleanScanSourceIp.length > 0 &&
    !isSourceIpAlreadyListed(sourceIpsText, cleanScanSourceIp);

  function handleToggleKind(kind: ScanKind) {
    const exists = draft.kinds.includes(kind);
    const nextKinds = exists
      ? draft.kinds.filter((item) => item !== kind)
      : orderScanKinds([...draft.kinds, kind]);
    onChange({
      ...draft,
      kinds: nextKinds,
    });
  }

  function handleToggleDay(day: ScanDay) {
    const exists = draft.days.includes(day);
    const nextDays = exists
      ? draft.days.filter((item) => item !== day)
      : orderScanDays([...draft.days, day]);
    onChange({
      ...draft,
      days: nextDays,
    });
  }

  return (
    <fieldset
      data-testid={`${idPrefix}-automated-scanning-group`}
      className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
    >
      <legend className="px-1 text-xs font-semibold text-slate-900">Automated scanning</legend>

      <label
        htmlFor={`${idPrefix}-automated-scanning-enabled`}
        className="flex cursor-pointer items-start gap-2.5 text-xs text-slate-900"
      >
        <input
          id={`${idPrefix}-automated-scanning-enabled`}
          data-testid={`${idPrefix}-automated-scanning-toggle`}
          type="checkbox"
          disabled={disabled}
          checked={draft.enabled}
          onChange={(event) =>
            onChange({
              ...draft,
              enabled: event.target.checked,
            })
          }
          className="mt-0.5 rounded border-slate-300 text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        />
        <div>
          <span className="font-semibold text-slate-900">Allow automated scanning</span>
          <p className="mt-0.5 text-slate-700">
            Include explicit client authorization for built-in automated scans, request rate limits,
            and permitted daily hours in the signed rules of engagement.
          </p>
        </div>
      </label>

      {draft.enabled ? (
        <div className="space-y-4 border-t border-slate-200 pt-4">
          {showSourceIpOffer ? (
            <div
              role="region"
              aria-label="Scan server source IP suggestion"
              data-testid={`${idPrefix}-scan-source-ip-offer`}
              className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950"
            >
              <p className="font-medium">
                Built-in scans connect from{' '}
                <code className="rounded bg-white px-1.5 py-0.5 font-mono text-amber-950">
                  {cleanScanSourceIp}
                </code>
                . Add this address to source IPs so the client can allow or recognize it.
              </p>
              <button
                type="button"
                disabled={disabled}
                data-testid={`${idPrefix}-add-scan-source-ip-btn`}
                onClick={() => onAddSourceIp(cleanScanSourceIp)}
                className="min-h-7 shrink-0 rounded-lg border border-amber-400 bg-white px-3 py-1 text-xs font-semibold text-amber-950 hover:bg-amber-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Add {cleanScanSourceIp} to source IPs
              </button>
            </div>
          ) : null}

          <fieldset className="space-y-2">
            <legend className="text-xs font-semibold text-slate-800">
              Permitted automated scans <span className="text-rose-700">*</span>
            </legend>
            <div className="space-y-2">
              {visibleKinds.map((kind) => {
                const meta = SCAN_KIND_META[kind];
                const checked = draft.kinds.includes(kind);
                const checkboxId = `${idPrefix}-scan-kind-${kind.toLowerCase()}`;
                return (
                  <label
                    key={kind}
                    htmlFor={checkboxId}
                    className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-xs ${
                      checked
                        ? 'border-slate-900 bg-white text-slate-900'
                        : 'border-slate-200 bg-white text-slate-800 hover:border-slate-300'
                    }`}
                  >
                    <input
                      id={checkboxId}
                      data-testid={`${idPrefix}-scan-kind-${kind.toLowerCase()}`}
                      type="checkbox"
                      disabled={disabled}
                      checked={checked}
                      onChange={() => handleToggleKind(kind)}
                      className="mt-0.5 rounded border-slate-300 text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                    <div>
                      <span className="font-semibold text-slate-900">{meta.label}</span>
                      <p className="mt-0.5 text-slate-700">{meta.description}</p>
                    </div>
                  </label>
                );
              })}
            </div>
          </fieldset>

          <div>
            <label
              htmlFor={`${idPrefix}-max-rps`}
              className="block text-xs font-semibold text-slate-800"
            >
              Maximum requests per second ({MIN_SCAN_REQUESTS_PER_SECOND} to{' '}
              {MAX_SCAN_REQUESTS_PER_SECOND}) <span className="text-rose-700">*</span>
            </label>
            <input
              id={`${idPrefix}-max-rps`}
              data-testid={`${idPrefix}-max-rps-input`}
              type="number"
              min={MIN_SCAN_REQUESTS_PER_SECOND}
              max={MAX_SCAN_REQUESTS_PER_SECOND}
              step={1}
              disabled={disabled}
              value={draft.maxRequestsPerSecond}
              onChange={(event) =>
                onChange({
                  ...draft,
                  maxRequestsPerSecond: event.target.value,
                })
              }
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 sm:max-w-xs disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div className="space-y-3 border-t border-slate-200 pt-3">
            <label
              htmlFor={`${idPrefix}-hours-enabled`}
              className="flex cursor-pointer items-center gap-2 text-xs font-semibold text-slate-800"
            >
              <input
                id={`${idPrefix}-hours-enabled`}
                data-testid={`${idPrefix}-hours-toggle`}
                type="checkbox"
                disabled={disabled}
                checked={draft.hoursEnabled}
                onChange={(event) =>
                  onChange({
                    ...draft,
                    hoursEnabled: event.target.checked,
                  })
                }
                className="rounded border-slate-300 text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
              <span>Limit automated scanning to specific days and hours</span>
            </label>

            {draft.hoursEnabled ? (
              <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-3">
                <fieldset>
                  <legend className="text-xs font-semibold text-slate-800">
                    Permitted days <span className="text-rose-700">*</span>
                  </legend>
                  <div className="mt-1.5 flex flex-wrap gap-2">
                    {ScanDayValues.map((day) => {
                      const checked = draft.days.includes(day);
                      const dayId = `${idPrefix}-scan-day-${day.toLowerCase()}`;
                      return (
                        <label
                          key={day}
                          htmlFor={dayId}
                          className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium ${
                            checked
                              ? 'border-slate-900 bg-slate-100 text-slate-900'
                              : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300'
                          }`}
                        >
                          <input
                            id={dayId}
                            data-testid={`${idPrefix}-scan-day-${day.toLowerCase()}`}
                            type="checkbox"
                            disabled={disabled}
                            checked={checked}
                            onChange={() => handleToggleDay(day)}
                            className="rounded border-slate-300 text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          />
                          <span>{SCAN_DAY_LABELS[day]}</span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>

                <div className="grid gap-3 sm:grid-cols-3">
                  <div>
                    <label
                      htmlFor={`${idPrefix}-hours-from`}
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Start time (24-hour HH:mm) <span className="text-rose-700">*</span>
                    </label>
                    <input
                      id={`${idPrefix}-hours-from`}
                      data-testid={`${idPrefix}-hours-from-input`}
                      type="time"
                      step={60}
                      disabled={disabled}
                      value={draft.from}
                      onChange={(event) =>
                        onChange({
                          ...draft,
                          from: event.target.value,
                        })
                      }
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor={`${idPrefix}-hours-to`}
                      className="block text-xs font-semibold text-slate-800"
                    >
                      End time (24-hour HH:mm) <span className="text-rose-700">*</span>
                    </label>
                    <input
                      id={`${idPrefix}-hours-to`}
                      data-testid={`${idPrefix}-hours-to-input`}
                      type="time"
                      step={60}
                      disabled={disabled}
                      value={draft.to}
                      onChange={(event) =>
                        onChange({
                          ...draft,
                          to: event.target.value,
                        })
                      }
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor={`${idPrefix}-hours-tz`}
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Time zone <span className="text-rose-700">*</span>
                    </label>
                    <input
                      id={`${idPrefix}-hours-tz`}
                      data-testid={`${idPrefix}-hours-tz-input`}
                      type="text"
                      disabled={disabled}
                      value={draft.timeZone}
                      onChange={(event) =>
                        onChange({
                          ...draft,
                          timeZone: event.target.value,
                        })
                      }
                      placeholder="e.g. Europe/Paris or UTC"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>
                </div>
                <p className="text-xs text-slate-600">
                  Set end time earlier than start time for an overnight window (an overnight window
                  belongs to the day it starts).
                </p>
              </div>
            ) : null}
          </div>
        </div>
      ) : null}
    </fieldset>
  );
}
