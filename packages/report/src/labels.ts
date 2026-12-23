import {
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
  type RetestOutcome,
  type RiskLevel,
  type RiskStatus,
  type RiskTreatment,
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
