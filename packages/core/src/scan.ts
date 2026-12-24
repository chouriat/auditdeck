/**
 * Built-in scanning rules and permission terms (FR-120 / SCANNING-SPEC 11.1):
 * - Declarative `AutomatedScanningSchema` on signed Rules of Engagement
 * - Plain-language client wording per `ScanKind`
 * - `AVAILABLE_SCAN_KINDS`: the kinds a scanner exists for
 * - Pure `evaluateScanHours(hours, now)` using `Intl.DateTimeFormat` with fail-closed behaviour
 */
import { z } from 'zod';

import {
  ScanDaySchema,
  ScanDayValues,
  ScanKindSchema,
  ScanKindValues,
  type ScanDay,
  type ScanKind,
} from './enums.js';

export const MIN_SCAN_REQUESTS_PER_SECOND = 1;
export const MAX_SCAN_REQUESTS_PER_SECOND = 50;
export const DEFAULT_SCAN_REQUESTS_PER_SECOND = 10;
export const MAX_SCAN_ENUM_LIST_ITEMS = 100;

/**
 * Scan kinds already built and available to offer in the UI (`FR-120`, `SCANNING-SPEC 11.1`).
 * Each scanner adds its own kinds.
 */
export const AVAILABLE_SCAN_KINDS: readonly ScanKind[] = Object.freeze<ScanKind[]>([
  'KNOWN_VULNERABILITIES',
  'WEBSITE_PASSIVE',
  'WEBSITE_ACTIVE',
  'OPEN_PORTS',
  'SIGNED_IN',
]);

export interface ScanKindMeta {
  readonly label: string;
  /** Client-facing plain words explaining what the scan does to the site. */
  readonly description: string;
}

export const SCAN_KIND_META: Readonly<Record<ScanKind, ScanKindMeta>> = Object.freeze({
  KNOWN_VULNERABILITIES: Object.freeze({
    label: 'Known vulnerabilities',
    description:
      'Checks web and TLS endpoints for known security flaws and exposed configuration files, without submitting forms.',
  }),
  WEBSITE_PASSIVE: Object.freeze({
    label: 'Website crawl (passive)',
    description:
      'Follows links across the site and inspects responses, headers and cookies without submitting forms or sending attack requests.',
  }),
  WEBSITE_ACTIVE: Object.freeze({
    label: 'Website active scan',
    description:
      'Sends attack-like requests and submits forms. This can create test records, send emails and slow the site down.',
  }),
  OPEN_PORTS: Object.freeze({
    label: 'Open ports',
    description:
      'Connects to common TCP ports on the server to see which network services are reachable from the internet.',
  }),
  SIGNED_IN: Object.freeze({
    label: 'Signed-in pages',
    description:
      'Includes pages behind a login, using a test account you provide, in the permitted website scan.',
  }),
});

export const SCAN_DAY_LABELS: Readonly<Record<ScanDay, string>> = Object.freeze({
  MON: 'Monday',
  TUE: 'Tuesday',
  WED: 'Wednesday',
  THU: 'Thursday',
  FRI: 'Friday',
  SAT: 'Saturday',
  SUN: 'Sunday',
});

export const SCAN_TIME_HH_MM_REGEX = /^(?:[01]\d|2[0-3]):[0-5]\d$/;

/** Returns `true` when `timeZone` is a valid IANA time zone identifier accepted by `Intl.DateTimeFormat`. */
export function isValidIanaTimeZone(timeZone: string): boolean {
  if (typeof timeZone !== 'string') {
    return false;
  }
  const clean = timeZone.trim();
  if (clean.length === 0 || clean.length > 100 || /[\r\n]/.test(clean) || /^[+-]\d/.test(clean)) {
    return false;
  }
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: clean });
    return true;
  } catch {
    return false;
  }
}

export const AutomatedScanningHoursBaseSchema = z.strictObject({
  timeZone: z
    .string()
    .trim()
    .min(1, 'Time zone is required')
    .max(100, 'Time zone must be at most 100 characters')
    .refine(isValidIanaTimeZone, 'Time zone must be a valid IANA time zone (e.g. Europe/Paris)'),
  days: z.array(ScanDaySchema).min(1, 'Select at least one day').max(MAX_SCAN_ENUM_LIST_ITEMS),
  from: z.string().trim().regex(SCAN_TIME_HH_MM_REGEX, 'Start time must use 24-hour HH:mm format'),
  to: z.string().trim().regex(SCAN_TIME_HH_MM_REGEX, 'End time must use 24-hour HH:mm format'),
});

export function refineAutomatedScanningHours(
  hours: {
    readonly from?: string | undefined;
    readonly to?: string | undefined;
  },
  ctx: z.RefinementCtx,
): void {
  if (hours.from !== undefined && hours.to !== undefined && hours.from === hours.to) {
    ctx.addIssue({
      code: 'custom',
      path: ['to'],
      message: 'End time must differ from start time',
    });
  }
}

export const AutomatedScanningHoursSchema = AutomatedScanningHoursBaseSchema.superRefine(
  refineAutomatedScanningHours,
);
export const AutomatedScanningHours = AutomatedScanningHoursSchema;
export type AutomatedScanningHours = z.infer<typeof AutomatedScanningHoursSchema>;

export const AutomatedScanningBaseSchema = z.strictObject({
  kinds: z
    .array(ScanKindSchema)
    .min(1, 'Select at least one automated scan kind')
    .max(MAX_SCAN_ENUM_LIST_ITEMS),
  maxRequestsPerSecond: z
    .number()
    .int('maxRequestsPerSecond must be an integer')
    .min(MIN_SCAN_REQUESTS_PER_SECOND, 'maxRequestsPerSecond must be at least 1')
    .max(MAX_SCAN_REQUESTS_PER_SECOND, 'maxRequestsPerSecond must be at most 50')
    .default(DEFAULT_SCAN_REQUESTS_PER_SECOND),
  hours: AutomatedScanningHoursSchema.optional(),
});

export function refineAutomatedScanning(
  scanning: {
    readonly kinds?: readonly ScanKind[] | undefined;
  },
  ctx: z.RefinementCtx,
): void {
  if (scanning.kinds && scanning.kinds.includes('SIGNED_IN')) {
    const hasWebsiteKind =
      scanning.kinds.includes('WEBSITE_PASSIVE') || scanning.kinds.includes('WEBSITE_ACTIVE');
    if (!hasWebsiteKind) {
      ctx.addIssue({
        code: 'custom',
        path: ['kinds'],
        message: 'SIGNED_IN requires WEBSITE_PASSIVE or WEBSITE_ACTIVE',
      });
    }
  }
}

export const AutomatedScanningSchema =
  AutomatedScanningBaseSchema.superRefine(refineAutomatedScanning);
export const AutomatedScanning = AutomatedScanningSchema;
export type AutomatedScanning = z.infer<typeof AutomatedScanningSchema>;
export type AutomatedScanningInput = z.input<typeof AutomatedScanningSchema>;

/** De-duplicates `kinds` and orders them in canonical `ScanKindValues` order. */
export function orderScanKinds(kinds: readonly ScanKind[]): readonly ScanKind[] {
  const present = new Set(kinds);
  return ScanKindValues.filter((kind) => present.has(kind));
}

/** De-duplicates `days` and orders them in canonical `MON`..`SUN` order. */
export function orderScanDays(days: readonly ScanDay[]): readonly ScanDay[] {
  const present = new Set(days);
  return ScanDayValues.filter((day) => present.has(day));
}

export function formatAutomatedScanningRate(maxRequestsPerSecond: number): string {
  return `Up to ${maxRequestsPerSecond} ${maxRequestsPerSecond === 1 ? 'request' : 'requests'} per second`;
}

export function formatAutomatedScanningDays(days: readonly ScanDay[]): string {
  const ordered = orderScanDays(days);
  if (ordered.length === ScanDayValues.length) {
    return 'Every day';
  }
  return ordered.map((day) => SCAN_DAY_LABELS[day]).join(', ');
}

export interface AutomatedScanningHoursLike {
  readonly timeZone: string;
  readonly days: readonly ScanDay[];
  readonly from: string;
  readonly to: string;
}

export function formatAutomatedScanningHours(
  hours: AutomatedScanningHoursLike | null | undefined,
): string {
  if (!hours) {
    return 'Any time during the agreed testing dates (no daily hour restriction)';
  }
  const daysText = formatAutomatedScanningDays(hours.days);
  const overnight = hours.to < hours.from;
  const rangeText = overnight
    ? `${hours.from} to ${hours.to} next day`
    : `${hours.from} to ${hours.to}`;
  return `${daysText}, ${rangeText} (${hours.timeZone})`;
}

// ---------------------------------------------------------------- evaluateScanHours

export type ScanHoursVerdict =
  | { readonly open: true; readonly closesAt: Date | null }
  | {
      readonly open: false;
      readonly closesAt: null;
      readonly reason: 'outside_hours' | 'invalid_hours';
    };

interface LocalWallParts {
  readonly year: number;
  readonly month: number;
  readonly day: number;
  readonly weekday: ScanDay;
  readonly hour: number;
  readonly minute: number;
}

const UTC_DAY_INDEX_TO_SCAN_DAY: readonly ScanDay[] = [
  'SUN',
  'MON',
  'TUE',
  'WED',
  'THU',
  'FRI',
  'SAT',
];

function parseHhMmToMinutes(hhMm: string): number | null {
  const clean = hhMm.trim();
  if (!SCAN_TIME_HH_MM_REGEX.test(clean)) {
    return null;
  }
  const [hStr, mStr] = clean.split(':');
  const hours = Number(hStr);
  const minutes = Number(mStr);
  if (!Number.isInteger(hours) || !Number.isInteger(minutes)) {
    return null;
  }
  return hours * 60 + minutes;
}

function addCalendarDays(
  year: number,
  month: number,
  day: number,
  deltaDays: number,
): {
  readonly year: number;
  readonly month: number;
  readonly day: number;
  readonly weekday: ScanDay;
} {
  const utc = new Date(Date.UTC(year, month - 1, day + deltaDays));
  return {
    year: utc.getUTCFullYear(),
    month: utc.getUTCMonth() + 1,
    day: utc.getUTCDate(),
    weekday: UTC_DAY_INDEX_TO_SCAN_DAY[utc.getUTCDay()]!,
  };
}

function getLocalWallParts(dtf: Intl.DateTimeFormat, epochMs: number): LocalWallParts | null {
  const parts = dtf.formatToParts(new Date(epochMs));
  let year = NaN;
  let month = NaN;
  let day = NaN;
  let hour = NaN;
  let minute = NaN;

  for (const part of parts) {
    switch (part.type) {
      case 'year':
        year = Number(part.value);
        break;
      case 'month':
        month = Number(part.value);
        break;
      case 'day':
        day = Number(part.value);
        break;
      case 'hour':
        hour = Number(part.value) % 24;
        break;
      case 'minute':
        minute = Number(part.value);
        break;
      default:
        break;
    }
  }

  if (
    !Number.isInteger(year) ||
    !Number.isInteger(month) ||
    !Number.isInteger(day) ||
    !Number.isInteger(hour) ||
    !Number.isInteger(minute)
  ) {
    return null;
  }

  const weekday = addCalendarDays(year, month, day, 0).weekday;
  return { year, month, day, weekday, hour, minute };
}

function civilEpochMinutes(parts: LocalWallParts): number {
  return Math.trunc(
    Date.UTC(parts.year, parts.month - 1, parts.day, parts.hour, parts.minute) / 60_000,
  );
}

/**
 * Evaluates whether automated scanning is open at `now` under optional `hours` (`FR-120`):
 * - Missing / `null` `hours` means no daily hour restriction (`{ open: true, closesAt: null }`).
 * - An overnight window (`to < from`) belongs to the calendar day it starts.
 * - Uses `Intl.DateTimeFormat` directly with no external timezone dependency, resolving exact
 *   closing instants across both spring-forward (skipped hour) and fall-back (repeated hour) DST
 *   transitions.
 * - Fails closed (`{ open: false, closesAt: null, reason: 'invalid_hours' }`) on any invalid input.
 */
export function evaluateScanHours(
  hours: AutomatedScanningHoursLike | null | undefined,
  now: Date,
): ScanHoursVerdict {
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
    return { open: false, closesAt: null, reason: 'invalid_hours' };
  }
  if (hours === undefined || hours === null) {
    return { open: true, closesAt: null };
  }

  const parsedHours = AutomatedScanningHoursSchema.safeParse(hours);
  if (!parsedHours.success) {
    return { open: false, closesAt: null, reason: 'invalid_hours' };
  }

  const valid = parsedHours.data;
  const fromMinutes = parseHhMmToMinutes(valid.from);
  const toMinutes = parseHhMmToMinutes(valid.to);
  if (fromMinutes === null || toMinutes === null || fromMinutes === toMinutes) {
    return { open: false, closesAt: null, reason: 'invalid_hours' };
  }

  let dtf: Intl.DateTimeFormat;
  try {
    dtf = new Intl.DateTimeFormat('en-US', {
      timeZone: valid.timeZone,
      hourCycle: 'h23',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return { open: false, closesAt: null, reason: 'invalid_hours' };
  }

  const nowMs = now.getTime();
  const nowParts = getLocalWallParts(dtf, nowMs);
  if (!nowParts) {
    return { open: false, closesAt: null, reason: 'invalid_hours' };
  }

  const allowedDays = new Set<ScanDay>(valid.days);
  const nowMinutes = nowParts.hour * 60 + nowParts.minute;
  const toHour = Math.trunc(toMinutes / 60);
  const toMinute = toMinutes % 60;

  let closingDate: { readonly year: number; readonly month: number; readonly day: number } | null =
    null;

  if (fromMinutes < toMinutes) {
    // Same-day window: [fromMinutes, toMinutes) on `nowParts.weekday`
    if (allowedDays.has(nowParts.weekday) && nowMinutes >= fromMinutes && nowMinutes < toMinutes) {
      closingDate = nowParts;
    }
  } else {
    // Overnight window (`toMinutes < fromMinutes`): belongs to the day it starts
    if (nowMinutes >= fromMinutes) {
      if (allowedDays.has(nowParts.weekday)) {
        closingDate = addCalendarDays(nowParts.year, nowParts.month, nowParts.day, 1);
      }
    } else if (nowMinutes < toMinutes) {
      const startDay = addCalendarDays(nowParts.year, nowParts.month, nowParts.day, -1);
      if (allowedDays.has(startDay.weekday)) {
        closingDate = nowParts;
      }
    }
  }

  if (!closingDate) {
    return { open: false, closesAt: null, reason: 'outside_hours' };
  }

  const targetCivilMin = Math.trunc(
    Date.UTC(closingDate.year, closingDate.month - 1, closingDate.day, toHour, toMinute) / 60_000,
  );

  // Locate the earliest UTC minute > floor(nowMs / 60_000) where civil wall-clock reaches targetCivilMin.
  // Jumping 60 minutes when UTC offset stays constant resolves normal intervals in O(1); stepping
  // single minutes across any offset-transition hour handles spring-forward gaps and fall-back folds accurately.
  let currentUtcMin = Math.floor(nowMs / 60_000);
  let currentParts = getLocalWallParts(dtf, currentUtcMin * 60_000);
  if (!currentParts) {
    return { open: false, closesAt: null, reason: 'invalid_hours' };
  }
  const maxUtcMin = currentUtcMin + 26 * 60;

  while (currentUtcMin < maxUtcMin) {
    const nextUtcMin = Math.min(currentUtcMin + 60, maxUtcMin);
    const nextParts = getLocalWallParts(dtf, nextUtcMin * 60_000);
    if (!nextParts) {
      return { open: false, closesAt: null, reason: 'invalid_hours' };
    }

    const currentCivil = civilEpochMinutes(currentParts);
    const nextCivil = civilEpochMinutes(nextParts);
    const currentOffset = currentCivil - currentUtcMin;
    const nextOffset = nextCivil - nextUtcMin;

    if (currentOffset === nextOffset) {
      if (nextCivil >= targetCivilMin) {
        const deltaMin = targetCivilMin - currentCivil;
        const resolvedMin = currentUtcMin + deltaMin;
        if (resolvedMin > Math.floor(nowMs / 60_000)) {
          return { open: true, closesAt: new Date(resolvedMin * 60_000) };
        }
      } else {
        currentUtcMin = nextUtcMin;
        currentParts = nextParts;
        continue;
      }
    }

    // Offset changed inside (currentUtcMin, nextUtcMin] (or linear boundary hit currentUtcMin): scan 1-min steps.
    for (let probeMin = currentUtcMin + 1; probeMin <= nextUtcMin; probeMin += 1) {
      const probeParts = getLocalWallParts(dtf, probeMin * 60_000);
      if (!probeParts) {
        return { open: false, closesAt: null, reason: 'invalid_hours' };
      }
      if (civilEpochMinutes(probeParts) >= targetCivilMin) {
        return { open: true, closesAt: new Date(probeMin * 60_000) };
      }
    }

    currentUtcMin = nextUtcMin;
    currentParts = nextParts;
  }

  return { open: false, closesAt: null, reason: 'invalid_hours' };
}
