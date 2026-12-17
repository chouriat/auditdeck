import {
  type ActionStatus,
  type AuditOpinion,
  type AuditStatus,
  type CapDecision,
  type ControlStatus,
  type DeadlineStatus,
  type EvidenceRequestStatus,
  type FindingClassification,
  type FindingStatus,
  type ItemResult,
  type ModuleKey,
  type WorkspaceItemFilter,
} from '@auditdeck/core';

export interface ItemResultBadgeMeta {
  readonly icon: string;
  readonly label: string;
  readonly shortcut: 'P' | 'F' | 'R' | 'N' | null;
  readonly chipClassName: string;
  readonly activeButtonClassName: string;
}

export const ITEM_RESULT_META: Readonly<Record<ItemResult, ItemResultBadgeMeta>> = Object.freeze({
  PASS: {
    icon: '✓',
    label: 'Pass',
    shortcut: 'P',
    chipClassName: 'border-emerald-300 bg-emerald-50 text-emerald-950',
    activeButtonClassName: 'border-emerald-800 bg-emerald-800 text-white',
  },
  FAIL: {
    icon: '✕',
    label: 'Fail',
    shortcut: 'F',
    chipClassName: 'border-rose-300 bg-rose-50 text-rose-950',
    activeButtonClassName: 'border-rose-800 bg-rose-800 text-white',
  },
  PARTIAL: {
    icon: '◐',
    label: 'Partial',
    shortcut: 'R',
    chipClassName: 'border-amber-300 bg-amber-50 text-amber-950',
    activeButtonClassName: 'border-amber-800 bg-amber-800 text-white',
  },
  NA: {
    icon: '—',
    label: 'N/A',
    shortcut: 'N',
    chipClassName: 'border-slate-300 bg-slate-100 text-slate-800',
    activeButtonClassName: 'border-slate-800 bg-slate-800 text-white',
  },
  NEEDS_REVIEW: {
    icon: '?',
    label: 'Needs review',
    shortcut: null,
    chipClassName: 'border-indigo-300 bg-indigo-50 text-indigo-950',
    activeButtonClassName: 'border-indigo-800 bg-indigo-800 text-white',
  },
  NOT_STARTED: {
    icon: '○',
    label: 'Not started',
    shortcut: null,
    chipClassName: 'border-slate-300 bg-white text-slate-700',
    activeButtonClassName: 'border-slate-800 bg-slate-800 text-white',
  },
});

export const PRIMARY_RESULT_SHORTCUT_BUTTONS: readonly ItemResult[] = Object.freeze([
  'PASS',
  'FAIL',
  'PARTIAL',
  'NA',
]);

export const AUDIT_STATUS_META: Readonly<
  Record<
    AuditStatus,
    {
      readonly icon: string;
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  DRAFT: {
    icon: '◇',
    label: 'DRAFT',
    className: 'border-slate-300 bg-slate-100 text-slate-800',
  },
  IN_PROGRESS: {
    icon: '▶',
    label: 'IN_PROGRESS',
    className: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  },
  IN_REVIEW: {
    icon: '◉',
    label: 'IN_REVIEW',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  PUBLISHED: {
    icon: '✓',
    label: 'PUBLISHED',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  CLOSED: {
    icon: '■',
    label: 'CLOSED',
    className: 'border-slate-300 bg-slate-200 text-slate-900',
  },
  ARCHIVED: {
    icon: '▣',
    label: 'ARCHIVED',
    className: 'border-slate-300 bg-slate-100 text-slate-700',
  },
});

export function getAuditTransitionButtonLabel(
  fromStatus: AuditStatus,
  toStatus: AuditStatus,
): string {
  if (fromStatus === 'DRAFT' && toStatus === 'IN_PROGRESS') {
    return 'Start audit';
  }
  if (fromStatus === 'IN_PROGRESS' && toStatus === 'IN_REVIEW') {
    return 'Submit for review';
  }
  if (fromStatus === 'IN_REVIEW' && toStatus === 'IN_PROGRESS') {
    return 'Return to in progress';
  }
  if (fromStatus === 'IN_REVIEW' && toStatus === 'PUBLISHED') {
    return 'Publish audit';
  }
  if (fromStatus === 'PUBLISHED' && toStatus === 'CLOSED') {
    return 'Close audit';
  }
  if (fromStatus === 'CLOSED' && toStatus === 'ARCHIVED') {
    return 'Archive audit';
  }
  return `Move to ${toStatus}`;
}

export const DEADLINE_STATUS_META: Readonly<
  Record<
    DeadlineStatus,
    {
      readonly icon: string;
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  ON_TRACK: {
    icon: '✓',
    label: 'On track',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  DUE_SOON: {
    icon: '⏱',
    label: 'Due soon',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  OVERDUE: {
    icon: '⚠',
    label: 'Overdue',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
});

export const FINDING_STATUS_META: Readonly<
  Record<
    FindingStatus,
    {
      readonly icon: string;
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  OPEN: {
    icon: '●',
    label: 'Open',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  IN_REMEDIATION: {
    icon: '⟳',
    label: 'In remediation',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  FIXED: {
    icon: '◐',
    label: 'Fixed',
    className: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  },
  VERIFIED: {
    icon: '✓',
    label: 'Verified',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  ACCEPTED_RISK: {
    icon: '◆',
    label: 'Accepted risk',
    className: 'border-slate-300 bg-slate-100 text-slate-900',
  },
  FALSE_POSITIVE: {
    icon: '—',
    label: 'False positive',
    className: 'border-slate-300 bg-slate-100 text-slate-800',
  },
});

export const ACTION_STATUS_META: Readonly<
  Record<
    ActionStatus,
    {
      readonly icon: string;
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  TODO: {
    icon: '○',
    label: 'To do',
    className: 'border-slate-300 bg-slate-100 text-slate-900',
  },
  IN_PROGRESS: {
    icon: '⟳',
    label: 'In progress',
    className: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  },
  DONE: {
    icon: '✓',
    label: 'Done',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  BLOCKED: {
    icon: '⚠',
    label: 'Blocked',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
});

export const LIKELIHOOD_SCALE_OPTIONS: ReadonlyArray<{
  readonly value: number;
  readonly label: string;
}> = Object.freeze([
  { value: 1, label: '1 — Rare' },
  { value: 2, label: '2 — Unlikely' },
  { value: 3, label: '3 — Possible' },
  { value: 4, label: '4 — Likely' },
  { value: 5, label: '5 — Almost certain' },
]);

export const IMPACT_SCALE_OPTIONS: ReadonlyArray<{
  readonly value: number;
  readonly label: string;
}> = Object.freeze([
  { value: 1, label: '1 — Negligible' },
  { value: 2, label: '2 — Minor' },
  { value: 3, label: '3 — Moderate' },
  { value: 4, label: '4 — Major' },
  { value: 5, label: '5 — Critical' },
]);

export const WORKSPACE_FILTER_OPTIONS: ReadonlyArray<{
  readonly key: WorkspaceItemFilter;
  readonly label: string;
}> = Object.freeze([
  { key: 'ALL', label: 'All' },
  { key: 'NOT_STARTED', label: 'Not started' },
  { key: 'FAILED', label: 'Failed' },
  { key: 'NEEDS_REVIEW', label: 'Needs review' },
  { key: 'ASSIGNED_TO_ME', label: 'Assigned to me' },
]);

export interface ModuleTabDescriptor {
  readonly key: ModuleKey;
  readonly label: string;
  readonly summary: string;
}

export const MODULE_KEY_DESCRIPTORS: Readonly<Record<ModuleKey, ModuleTabDescriptor>> =
  Object.freeze({
    control_mapping: {
      key: 'control_mapping',
      label: 'Controls',
      summary: 'Derived framework control statuses, manual overrides, and coverage percentage.',
    },
    evidence_requests: {
      key: 'evidence_requests',
      label: 'Evidence requests',
      summary: 'Client and responder evidence request tracking and review.',
    },
    auditee_responses: {
      key: 'auditee_responses',
      label: 'Corrective action plans',
      summary: 'Shared supplier findings and corrective action plan decisions.',
    },
    scanner_import: {
      key: 'scanner_import',
      label: 'Scanner import',
      summary: 'Passive scan coverage and external scanner finding imports (Phase 2).',
    },
    configuration_baselines: {
      key: 'configuration_baselines',
      label: 'Baselines',
      summary: 'Hardening benchmarks and configuration baselines recorded for this audit.',
    },
    rules_of_engagement: {
      key: 'rules_of_engagement',
      label: 'Rules of engagement',
      summary: 'Authorized testing techniques, emergency stop contact, and signed RoE record.',
    },
    attack_narrative: {
      key: 'attack_narrative',
      label: 'Attack narrative',
      summary: 'Ordered penetration testing attack steps linked to findings and evidence.',
    },
    social_engineering_campaigns: {
      key: 'social_engineering_campaigns',
      label: 'SE campaigns',
      summary: 'Aggregate social engineering campaign approvals, metrics, and computed rates.',
    },
    asset_register: {
      key: 'asset_register',
      label: 'Assets',
      summary: 'Auditee asset inventory with confidentiality, integrity, and availability ratings.',
    },
    risk_register: {
      key: 'risk_register',
      label: 'Risk register',
      summary: 'Inherent vs. residual risk entries, appetite thresholds, and treatment plans.',
    },
    trigger_event: {
      key: 'trigger_event',
      label: 'Trigger & root cause',
      summary:
        'Trigger event summary, completion deadline status, root cause, and lessons learned.',
    },
    timeline: {
      key: 'timeline',
      label: 'Timeline',
      summary: 'Chronological event and incident timeline entries linked to evidence.',
    },
  });

export const FINDING_CLASSIFICATION_META: Readonly<
  Record<
    FindingClassification,
    {
      readonly icon: string;
      readonly label: string;
      readonly help: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  MAJOR_NONCONFORMITY: {
    icon: '▲',
    label: 'Major nonconformity',
    help: 'A requirement is not met at all, or a failure that puts the certification or attestation at risk.',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  MINOR_NONCONFORMITY: {
    icon: '◆',
    label: 'Minor nonconformity',
    help: 'A single or isolated lapse in meeting a requirement.',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  OBSERVATION: {
    icon: '●',
    label: 'Observation',
    help: 'Not a nonconformity, but could become one.',
    className: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  },
  OPPORTUNITY_FOR_IMPROVEMENT: {
    icon: '◇',
    label: 'Opportunity for improvement',
    help: 'A suggestion; no requirement is breached.',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
});

export const AUDIT_OPINION_META: Readonly<
  Record<
    AuditOpinion,
    {
      readonly icon: string;
      readonly label: string;
      readonly summary: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  CONFORMS: {
    icon: '✓',
    label: 'Conforms',
    summary: 'Controls and requirements conform in all material respects.',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  CONFORMS_WITH_EXCEPTIONS: {
    icon: '◐',
    label: 'Conforms with exceptions',
    summary: 'Conforms except for the noted nonconformities.',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  DOES_NOT_CONFORM: {
    icon: '✕',
    label: 'Does not conform',
    summary: 'Material nonconformities prevent expressing an unqualified conformity opinion.',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  NO_OPINION: {
    icon: '—',
    label: 'Disclaimer / No opinion',
    summary: 'A scope limitation prevents expressing an opinion.',
    className: 'border-slate-300 bg-slate-100 text-slate-800',
  },
});

export const CONTROL_STATUS_META: Readonly<
  Record<
    ControlStatus,
    {
      readonly icon: string;
      readonly label: string;
      readonly shortLabel: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  MET: {
    icon: '✓',
    label: 'Met',
    shortLabel: 'Met',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  PARTIALLY_MET: {
    icon: '◐',
    label: 'Partially met',
    shortLabel: 'Partially met',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  NOT_MET: {
    icon: '✕',
    label: 'Not met',
    shortLabel: 'Not met',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  NOT_ASSESSED: {
    icon: '○',
    label: 'Not assessed',
    shortLabel: 'Not assessed',
    className: 'border-slate-300 bg-white text-slate-800',
  },
  NOT_COVERED: {
    icon: '—',
    label: 'Not covered by this audit',
    shortLabel: 'Not covered',
    className: 'border-slate-300 bg-slate-100 text-slate-700',
  },
});

export const EVIDENCE_REQUEST_STATUS_META: Readonly<
  Record<
    EvidenceRequestStatus,
    {
      readonly icon: string;
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  REQUESTED: {
    icon: '○',
    label: 'Requested',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  PROVIDED: {
    icon: '◉',
    label: 'Provided',
    className: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  },
  ACCEPTED: {
    icon: '✓',
    label: 'Accepted',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  REJECTED: {
    icon: '✕',
    label: 'Rejected',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
});

export const CAP_DECISION_META: Readonly<
  Record<
    CapDecision,
    {
      readonly icon: string;
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  PENDING: {
    icon: '⏳',
    label: 'Pending review',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  ACCEPTED: {
    icon: '✓',
    label: 'Accepted',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
  REJECTED: {
    icon: '✕',
    label: 'Rejected',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
});
