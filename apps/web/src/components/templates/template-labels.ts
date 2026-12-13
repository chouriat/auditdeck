import {
  type AuditObjective,
  type AuditParty,
  type EventTrigger,
  type RiskLevel,
} from '@auditdeck/core';

export const AUDIT_OBJECTIVE_LABELS: Readonly<Record<AuditObjective, string>> = Object.freeze({
  COMPLIANCE: 'Compliance',
  VULNERABILITY_CONFIGURATION: 'Vulnerability & configuration',
  PENETRATION_SOCIAL_ENGINEERING: 'Penetration testing & social engineering',
  RISK_ASSESSMENT: 'Risk assessment',
  EVENT_DRIVEN: 'Event-driven',
});

export const AUDIT_PARTY_LABELS: Readonly<Record<AuditParty, string>> = Object.freeze({
  INTERNAL: 'Internal (1st-party)',
  SECOND_PARTY: 'Second-party',
  EXTERNAL: 'External (3rd-party)',
});

export const EVENT_TRIGGER_LABELS: Readonly<Record<EventTrigger, string>> = Object.freeze({
  SECURITY_INCIDENT: 'Security incident',
  DATA_BREACH: 'Data breach',
  MAJOR_CHANGE_OR_RELEASE: 'Major change / release',
  MERGER_OR_ACQUISITION: 'Merger / acquisition',
  NEW_REGULATION: 'New regulation',
  NEW_CRITICAL_VENDOR: 'New critical vendor',
  REGULATOR_OR_CUSTOMER_REQUEST: 'Regulator / customer request',
  OTHER: 'Other event',
});

export const SEVERITY_BADGE_META: Readonly<
  Record<
    RiskLevel,
    {
      readonly icon: string;
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  CRITICAL: {
    icon: '▲',
    label: 'Critical',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  HIGH: {
    icon: '◆',
    label: 'High',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  MEDIUM: {
    icon: '●',
    label: 'Medium',
    className: 'border-yellow-300 bg-yellow-50 text-yellow-950',
  },
  LOW: {
    icon: '▽',
    label: 'Low',
    className: 'border-slate-300 bg-slate-100 text-slate-800',
  },
});

export function suggestAvailableCloneKey(
  baseKey: string,
  existingKeys: ReadonlySet<string>,
): string {
  const cleanBase = baseKey.replace(/-custom(?:-\d+)?$/, '');
  const firstCandidate = `${cleanBase}-custom`;
  if (!existingKeys.has(firstCandidate)) {
    return firstCandidate;
  }

  let suffix = 2;
  let candidate = `${cleanBase}-custom-${suffix}`;
  while (existingKeys.has(candidate)) {
    suffix += 1;
    candidate = `${cleanBase}-custom-${suffix}`;
  }
  return candidate;
}
