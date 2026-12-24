import { planScan, type ScanJob, type ScanKind, type ScanRunKind } from '@auditdeck/core';

export const SOURCE_IP = '203.0.113.42';

/** A job as AuditDeck would hand it out, for the given addresses. */
export function makeJob(options: {
  readonly kind?: ScanRunKind;
  readonly urls: readonly string[];
  readonly inScope: readonly string[];
  readonly requestsPerSecond?: number;
  readonly runId?: string;
  readonly signedIn?: ScanJob['signedIn'];
}): ScanJob {
  const now = new Date();
  const kind = options.kind ?? 'KNOWN_VULNERABILITIES';
  const kinds: ScanKind[] = options.signedIn ? [kind, 'SIGNED_IN'] : [kind];
  const day = (offset: number) =>
    new Date(now.getTime() + offset * 86_400_000).toISOString().slice(0, 10);
  const terms: ScanJob['terms'] = {
    automatedScanning: { kinds, maxRequestsPerSecond: options.requestsPerSecond ?? 10 },
    scope: {
      inScope: [...options.inScope],
      outOfScope: [],
      windowStart: day(-2),
      windowEnd: day(5),
    },
    sourceIps: [SOURCE_IP],
    target: { type: 'WEBSITE', urls: [...options.urls] },
  };
  const plan = planScan(
    {
      access: null,
      signedTermsRequired: true,
      termsSigned: true,
      auditStatus: 'IN_PROGRESS',
      ...terms,
      scanSourceIp: SOURCE_IP,
      kind,
      signedIn: options.signedIn != null,
      startedAt: now,
    },
    now,
  );
  if (!plan.ready) {
    throw new Error(plan.message);
  }
  return {
    runId: options.runId ?? `run-${Math.random().toString(36).slice(2, 10)}`,
    lease: 'l'.repeat(43),
    kind,
    startedAt: now.toISOString(),
    plan: {
      hosts: plan.hosts.map((host) => ({ ...host })),
      requestsPerSecond: plan.requestsPerSecond,
      deadline: plan.deadline.toISOString(),
    },
    terms,
    signedIn: options.signedIn ?? null,
  };
}
