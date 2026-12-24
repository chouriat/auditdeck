import {
  formatAutomatedScanningRate,
  SCAN_DAY_LABELS,
  SCAN_KIND_META,
  ScanDayValues,
  ScanKindValues,
  type ActionStatus,
  type AuditObjective,
  type AuditOpinion,
  type AuditParty,
  type CapDecision,
  type ControlStatus,
  type Cvss4Severity,
  type DeadlineStatus,
  type EventTrigger,
  type EvidenceRequestStatus,
  type FindingClassification,
  type FindingStatus,
  type ItemResult,
  type RetestOutcome,
  type RiskLevel,
  type RiskStatus,
  type RiskTreatment,
  type ScanDay,
  type ScanKind,
  type ScheduledAuditKind,
  type SeCampaignType,
  type TargetType,
} from '@auditdeck/core';

export const PARTY_LABELS: Readonly<Record<AuditParty, string>> = Object.freeze({
  INTERNAL: 'Internal (First-Party)',
  SECOND_PARTY: 'Second-Party (Supplier / Partner)',
  EXTERNAL: 'External (Third-Party Independent Assessor)',
});

export const OBJECTIVE_LABELS: Readonly<Record<AuditObjective, string>> = Object.freeze({
  COMPLIANCE: 'Compliance',
  VULNERABILITY_CONFIGURATION: 'Vulnerability & Configuration',
  PENETRATION_SOCIAL_ENGINEERING: 'Penetration Testing & Social Engineering',
  RISK_ASSESSMENT: 'Risk Assessment',
  EVENT_DRIVEN: 'Event-Driven Review',
});

export const TARGET_TYPE_LABELS: Readonly<Record<TargetType, string>> = Object.freeze({
  WEBSITE: 'Website',
  WEB_API: 'Web API',
  MOBILE_IOS: 'Mobile App (iOS)',
  MOBILE_ANDROID: 'Mobile App (Android)',
  INFRASTRUCTURE: 'Infrastructure',
  ORGANIZATION: 'Organization',
  OTHER: 'Other',
});

export const OPINION_LABELS: Readonly<Record<AuditOpinion, string>> = Object.freeze({
  CONFORMS: 'Conforms',
  CONFORMS_WITH_EXCEPTIONS: 'Conforms with Exceptions',
  DOES_NOT_CONFORM: 'Does Not Conform',
  NO_OPINION: 'No Opinion (Disclaimer)',
});

export const CLASSIFICATION_LABELS: Readonly<Record<FindingClassification, string>> = Object.freeze(
  {
    MAJOR_NONCONFORMITY: 'Major Nonconformity',
    MINOR_NONCONFORMITY: 'Minor Nonconformity',
    OBSERVATION: 'Observation',
    OPPORTUNITY_FOR_IMPROVEMENT: 'Opportunity for Improvement',
  },
);

export const CONTROL_STATUS_LABELS: Readonly<Record<ControlStatus, string>> = Object.freeze({
  MET: 'Met',
  PARTIALLY_MET: 'Partially Met',
  NOT_MET: 'Not Met',
  NOT_ASSESSED: 'Not Assessed',
  NOT_COVERED: 'Not Covered by This Audit',
});

export const RISK_LEVEL_LABELS: Readonly<Record<RiskLevel, string>> = Object.freeze({
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
});

export const FINDING_STATUS_LABELS: Readonly<Record<FindingStatus, string>> = Object.freeze({
  OPEN: 'Open',
  IN_REMEDIATION: 'In Remediation',
  FIXED: 'Fixed',
  VERIFIED: 'Verified',
  ACCEPTED_RISK: 'Accepted Risk',
  FALSE_POSITIVE: 'False Positive',
});

export const ACTION_STATUS_LABELS: Readonly<Record<ActionStatus, string>> = Object.freeze({
  TODO: 'To Do',
  IN_PROGRESS: 'In Progress',
  DONE: 'Done',
  BLOCKED: 'Blocked',
});

export const SCHEDULED_AUDIT_KIND_LABELS: Readonly<Record<ScheduledAuditKind, string>> =
  Object.freeze({
    RETEST: 'Remediation Re-Test',
    PERIODIC: 'Periodic Full Re-Audit',
  });

export const TRIGGER_LABELS: Readonly<Record<EventTrigger, string>> = Object.freeze({
  SECURITY_INCIDENT: 'Security Incident',
  DATA_BREACH: 'Data Breach',
  MAJOR_CHANGE_OR_RELEASE: 'Major Change or Release',
  MERGER_OR_ACQUISITION: 'Merger or Acquisition',
  NEW_REGULATION: 'New Regulation',
  NEW_CRITICAL_VENDOR: 'New Critical Vendor',
  REGULATOR_OR_CUSTOMER_REQUEST: 'Regulator or Customer Request',
  OTHER: 'Other Trigger',
});

export const DEADLINE_STATUS_LABELS: Readonly<Record<DeadlineStatus, string>> = Object.freeze({
  ON_TRACK: 'On Track',
  DUE_SOON: 'Due Soon (<= 3 days)',
  OVERDUE: 'Overdue',
});

export const EVIDENCE_REQUEST_STATUS_LABELS: Readonly<Record<EvidenceRequestStatus, string>> =
  Object.freeze({
    REQUESTED: 'Requested',
    PROVIDED: 'Provided',
    ACCEPTED: 'Accepted',
    REJECTED: 'Rejected',
  });

export const CAP_DECISION_LABELS: Readonly<Record<CapDecision, string>> = Object.freeze({
  PENDING: 'Pending Review',
  ACCEPTED: 'Accepted',
  REJECTED: 'Rejected',
});

export const SE_CAMPAIGN_TYPE_LABELS: Readonly<Record<SeCampaignType, string>> = Object.freeze({
  PHISHING: 'Phishing (Email)',
  VISHING: 'Vishing (Voice)',
  SMISHING: 'Smishing (SMS)',
  PHYSICAL: 'Physical Tailgating / Intrusion',
  PRETEXTING: 'Pretexting',
});

export const RISK_TREATMENT_LABELS: Readonly<Record<RiskTreatment, string>> = Object.freeze({
  MITIGATE: 'Mitigate',
  TRANSFER: 'Transfer',
  AVOID: 'Avoid',
  ACCEPT: 'Accept',
});

export const RISK_STATUS_LABELS: Readonly<Record<RiskStatus, string>> = Object.freeze({
  OPEN: 'Open',
  TREATING: 'Treating',
  CLOSED: 'Closed',
});

export const RETEST_OUTCOME_LABELS: Readonly<Record<RetestOutcome, string>> = Object.freeze({
  FIXED: 'Fixed',
  PARTIALLY_FIXED: 'Partially Fixed',
  NOT_FIXED: 'Not Fixed',
  NOT_TESTED: 'Not Tested',
  PENDING: 'Pending',
});

export const CVSS_SEVERITY_LABELS: Readonly<Record<Cvss4Severity, string>> = Object.freeze({
  NONE: 'None',
  LOW: 'Low',
  MEDIUM: 'Medium',
  HIGH: 'High',
  CRITICAL: 'Critical',
});

export const TEST_APPROACH_LABELS: Readonly<Record<string, string>> = Object.freeze({
  BLACK_BOX: 'Black-box',
  GREY_BOX: 'Grey-box',
  WHITE_BOX: 'White-box',
});

export const ITEM_RESULT_LABELS: Readonly<Record<ItemResult, string>> = Object.freeze({
  PASS: 'Pass',
  FAIL: 'Fail',
  PARTIAL: 'Partial',
  NA: 'N/A',
  NEEDS_REVIEW: 'Needs review',
  NOT_STARTED: 'Not started',
});

export const AUDIT_PURPOSE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  ROUTINE_CONTROL_CHECK: 'Routine control check',
  READINESS_FOR_EXTERNAL_AUDIT: 'Readiness for external audit',
  MANAGEMENT_REQUEST: 'Management request',
  OTHER: 'Other',
});

export const ACCREDITATION_LABELS: Readonly<Record<string, string>> = Object.freeze({
  CPA_FIRM_AICPA: 'CPA firm (AICPA)',
  ISO_CERTIFICATION_BODY: 'ISO certification body',
  PCI_QSA: 'PCI Qualified Security Assessor (QSA)',
  OTHER_ACCREDITED: 'Other accredited assessor',
  NONE: 'None',
});

export const ENGAGEMENT_TYPE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  SOC2_TYPE1: 'SOC 2 Type I',
  SOC2_TYPE2: 'SOC 2 Type II',
  ISO27001_STAGE1: 'ISO/IEC 27001 Stage 1',
  ISO27001_STAGE2: 'ISO/IEC 27001 Stage 2',
  ISO27001_SURVEILLANCE: 'ISO/IEC 27001 surveillance audit',
  ISO27001_RECERTIFICATION: 'ISO/IEC 27001 recertification audit',
  PCI_DSS_ROC: 'PCI DSS Report on Compliance (ROC)',
  REGULATORY_ASSESSMENT: 'Regulatory assessment',
  INDEPENDENT_PENTEST: 'Independent penetration test',
  OTHER: 'Other',
});

export const RISK_METHODOLOGY_LABELS: Readonly<Record<string, string>> = Object.freeze({
  ISO_27005: 'ISO/IEC 27005',
  NIST_SP_800_30: 'NIST SP 800-30',
  FAIR: 'FAIR (Factor Analysis of Information Risk)',
  CUSTOM: 'Custom methodology',
});

/**
 * Looks up a human-readable label in `map`, returning `value` as-is (without error) when unknown.
 */
export function lookupLabel(
  map: Readonly<Record<string, string>>,
  value: string | null | undefined,
): string {
  if (typeof value !== 'string') {
    return '';
  }
  const clean = value.trim();
  if (clean.length === 0) {
    return value;
  }
  return Object.hasOwn(map, clean) ? (map[clean] ?? value) : value;
}

export function formatItemResultLabel(value: string): string {
  return lookupLabel(ITEM_RESULT_LABELS, value);
}

export function formatAuditPurposeLabel(value: string): string {
  return lookupLabel(AUDIT_PURPOSE_LABELS, value);
}

export function formatAccreditationLabel(value: string): string {
  return lookupLabel(ACCREDITATION_LABELS, value);
}

export function formatEngagementTypeLabel(value: string): string {
  return lookupLabel(ENGAGEMENT_TYPE_LABELS, value);
}

export function formatRiskMethodologyLabel(value: string): string {
  return lookupLabel(RISK_METHODOLOGY_LABELS, value);
}

/**
 * Formats report titles for client display, replacing raw `EventTrigger` enum tokens in
 * `"Event-Driven Security Review: {TRIGGER} at ..."` on both current models and stored snapshots.
 */
export function formatDisplayReportTitle(title: string): string {
  return title.replace(
    /^(Event-Driven Security Review:\s*)([A-Z][A-Z0-9_]+)(\s+at\s+)/,
    (full, prefix: string, rawTrigger: string, suffix: string) =>
      Object.hasOwn(TRIGGER_LABELS, rawTrigger)
        ? `${prefix}${TRIGGER_LABELS[rawTrigger as EventTrigger]}${suffix}`
        : full,
  );
}

export function formatTestApproachLabel(value: string | null | undefined): string {
  if (!value) {
    return 'Not specified';
  }
  const clean = value.trim();
  if (clean.length === 0) {
    return 'Not specified';
  }
  return Object.hasOwn(TEST_APPROACH_LABELS, clean)
    ? (TEST_APPROACH_LABELS[clean] ?? clean)
    : clean;
}

export function formatNotRepeatedChecksLabel(count: number): string {
  return `${count} ${count === 1 ? 'check' : 'checks'} not repeated in this re-test`;
}

const MONTH_NAMES = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
] as const;

/**
 * Formats ISO dates (`YYYY-MM-DD` -> `"12 December 2026"`) and ISO timestamps
 * (`2026-12-12T09:30:00.000Z` -> `"12 December 2026, 09:30 UTC"`) for client-facing report sections.
 */
export function formatHumanDateOrDateTime(value: string | null | undefined): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return null;
  }

  const dateOnlyMatch = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
  if (dateOnlyMatch) {
    const year = Number(dateOnlyMatch[1]);
    const monthIdx = Number(dateOnlyMatch[2]) - 1;
    const day = Number(dateOnlyMatch[3]);
    const parsedUtc = new Date(Date.UTC(year, monthIdx, day));
    if (
      !Number.isNaN(parsedUtc.getTime()) &&
      parsedUtc.getUTCFullYear() === year &&
      parsedUtc.getUTCMonth() === monthIdx &&
      parsedUtc.getUTCDate() === day
    ) {
      return `${day} ${MONTH_NAMES[monthIdx]!} ${year}`;
    }
  }

  if (/^\d{4}-\d{2}-\d{2}[Tt ]/.test(trimmed)) {
    const parsed = new Date(trimmed);
    if (!Number.isNaN(parsed.getTime())) {
      const day = parsed.getUTCDate();
      const monthName = MONTH_NAMES[parsed.getUTCMonth()]!;
      const year = parsed.getUTCFullYear();
      const hours = String(parsed.getUTCHours()).padStart(2, '0');
      const minutes = String(parsed.getUTCMinutes()).padStart(2, '0');
      return `${day} ${monthName} ${year}, ${hours}:${minutes} UTC`;
    }
  }

  return trimmed;
}

/**
 * Splits multi-line report prose into paragraphs on blank lines while keeping single line breaks
 * inside each paragraph intact (`FR-114`).
 */
export function splitRichParagraphs(value: string | null | undefined): readonly string[] {
  if (typeof value !== 'string') {
    return [];
  }
  return value
    .replace(/\r\n?/g, '\n')
    .split(/\n[ \t]*\n+/)
    .map((paragraph) =>
      paragraph
        .split('\n')
        .map((line) => line.trimEnd())
        .join('\n')
        .trim(),
    )
    .filter((paragraph) => paragraph.length > 0);
}

/**
 * Resolves public evidence file names for an attack narrative step, falling back to the appendix
 * evidence index (or stored IDs) when rendering older `ReportSnapshot` JSON records.
 */
export function resolveAttackStepEvidenceLabels(
  step: {
    readonly evidenceIds?: readonly string[] | undefined;
    readonly evidenceFileNames?: readonly string[] | undefined;
  },
  evidenceFileNameById?: ReadonlyMap<string, string>,
): readonly string[] {
  if (Array.isArray(step.evidenceFileNames)) {
    return step.evidenceFileNames;
  }
  const ids = step.evidenceIds ?? [];
  if (!evidenceFileNameById) {
    return ids;
  }
  return ids.map((id) => evidenceFileNameById.get(id) ?? id);
}

/**
 * Resolves the finding codes for a `Key Recommendations` entry, falling back to matching
 * `summary.findings` by remediation text on older `ReportSnapshot` JSON records.
 */
export function resolveKeyRecommendationFindingCodes(
  summary: {
    readonly keyRecommendationFindingCodes?: readonly (readonly string[])[] | undefined;
    readonly findings?:
      | readonly {
          readonly code: string;
          readonly remediation: string | null;
        }[]
      | undefined;
  },
  index: number,
  recommendation: string,
): readonly string[] {
  const stored = summary.keyRecommendationFindingCodes?.[index];
  if (Array.isArray(stored) && stored.length > 0) {
    return stored;
  }
  const derived: string[] = [];
  for (const finding of summary.findings ?? []) {
    if (finding.remediation === recommendation && !derived.includes(finding.code)) {
      derived.push(finding.code);
    }
  }
  return derived;
}

/**
 * Resolves target display labels for a follow-up schedule row, falling back to `targetIds`
 * on older stored `ReportSnapshot` records without `targetNames`.
 */
export function resolveFollowUpTargetLabels(followUp: {
  readonly targetIds?: readonly string[] | undefined;
  readonly targetNames?: readonly string[] | undefined;
}): readonly string[] {
  if (Array.isArray(followUp.targetNames) && followUp.targetNames.length > 0) {
    return followUp.targetNames;
  }
  return followUp.targetIds ?? [];
}

export const LIKELIHOOD_AXIS_LABELS: Readonly<Record<number, string>> = Object.freeze({
  5: '5 — Almost certain',
  4: '4 — Likely',
  3: '3 — Possible',
  2: '2 — Unlikely',
  1: '1 — Rare',
});

export const IMPACT_AXIS_LABELS: Readonly<Record<number, string>> = Object.freeze({
  1: '1 — Negligible',
  2: '2 — Minor',
  3: '3 — Moderate',
  4: '4 — Major',
  5: '5 — Critical',
});

export function formatRatePercent(value: number | null): string {
  if (value === null || !Number.isFinite(value)) {
    return 'N/A';
  }
  return `${value.toFixed(1)}%`;
}

export function formatByteCount(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) {
    return `${Math.max(0, Math.trunc(bytes))} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const AUTOMATED_SCANNING_NOT_PERMITTED_TEXT = 'Automated scanning is not permitted.';

export interface AutomatedScanningDisplayKind {
  readonly label: string;
  readonly description: string;
}

export interface AutomatedScanningDisplay {
  readonly kinds: readonly AutomatedScanningDisplayKind[];
  readonly rateText: string;
  readonly hoursText: string;
}

export function describeAutomatedScanning(
  scanning:
    | {
        readonly kinds: readonly string[];
        readonly maxRequestsPerSecond: number;
        readonly hours?:
          | {
              readonly timeZone: string;
              readonly days: readonly string[];
              readonly from: string;
              readonly to: string;
            }
          | null
          | undefined;
      }
    | null
    | undefined,
): AutomatedScanningDisplay | null {
  if (!scanning || !Array.isArray(scanning.kinds) || scanning.kinds.length === 0) {
    return null;
  }

  const knownKindSet = new Set<string>(ScanKindValues);
  const presentKinds = new Set<string>(scanning.kinds.map((k) => String(k).trim()).filter(Boolean));
  const orderedKinds: AutomatedScanningDisplayKind[] = [];

  for (const kind of ScanKindValues) {
    if (presentKinds.has(kind)) {
      const meta = SCAN_KIND_META[kind as ScanKind];
      orderedKinds.push({ label: meta.label, description: meta.description });
    }
  }
  for (const raw of presentKinds) {
    if (!knownKindSet.has(raw)) {
      orderedKinds.push({ label: raw, description: '' });
    }
  }

  if (orderedKinds.length === 0) {
    return null;
  }

  let hoursText = 'Any time during the agreed testing dates (no daily hour restriction)';
  if (scanning.hours) {
    const knownDaySet = new Set<string>(ScanDayValues);
    const presentDays = new Set<string>(
      scanning.hours.days.map((d) => String(d).trim()).filter(Boolean),
    );
    const orderedDayLabels: string[] = [];
    let knownDaysCount = 0;
    for (const day of ScanDayValues) {
      if (presentDays.has(day)) {
        orderedDayLabels.push(SCAN_DAY_LABELS[day as ScanDay]);
        knownDaysCount += 1;
      }
    }
    for (const raw of presentDays) {
      if (!knownDaySet.has(raw)) {
        orderedDayLabels.push(raw);
      }
    }
    const daysText =
      knownDaysCount === ScanDayValues.length && orderedDayLabels.length === ScanDayValues.length
        ? 'Every day'
        : orderedDayLabels.join(', ');
    const overnight = scanning.hours.to < scanning.hours.from;
    const rangeText = overnight
      ? `${scanning.hours.from} to ${scanning.hours.to} next day`
      : `${scanning.hours.from} to ${scanning.hours.to}`;
    hoursText = `${daysText}, ${rangeText} (${scanning.hours.timeZone})`;
  }

  return {
    kinds: orderedKinds,
    rateText: formatAutomatedScanningRate(scanning.maxRequestsPerSecond),
    hoursText,
  };
}
