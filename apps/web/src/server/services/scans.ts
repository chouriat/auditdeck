import 'server-only';

import { createHash, randomBytes } from 'node:crypto';

import {
  ActivityAction,
  ActivityEntityType,
  AVAILABLE_SCAN_KINDS,
  can,
  changedEngagementTerms,
  countScanResults,
  describeScanCounts,
  extractRulesOfEngagementFromDetails,
  isAddressInSourceIps,
  isReadableScopeLine,
  isRulesOfEngagementSigned,
  isUrlInScanPlan,
  isWebsiteScanKind,
  listOpenPorts,
  parseScannerOutput,
  planScan,
  planScannerImport,
  resolveProfile,
  SCAN_END_REASON_META,
  SCAN_KIND_FORMATS,
  SCAN_KIND_RESULT_NOTES,
  SCAN_LIMITS,
  SCAN_TIME_BLOCKERS,
  scanEndMessage,
  ScanEndReasonSchema,
  SCANNER_LABELS,
  ScannerParseError,
  ScanPlanHostSchema,
  ScanRunKindSchema,
  ScopeInputSchema,
  SealedScanHeaderSchema,
  sealedScanHeaderContext,
  TargetIdentifiersSchema,
  type PermissionContext,
  type Role,
  type RulesOfEngagement,
  type ScanBlockerCode,
  type ScanEndReason,
  type ScanHeartbeatInput,
  type ScanHeartbeatResponse,
  type ScanHostRefusal,
  type ScanJob,
  type ScanPlan,
  type ScanPlanHost,
  type ScanResultCounts,
  type ScanResultInput,
  type ScanRunKind,
  type ScanRunStatus,
  type ScanSignedInPlan,
  type ScannerIssue,
  type ScannerName,
  type ScopeInput,
  type StartScanInput,
  type TargetType,
} from '@auditdeck/core';
import {
  claimNextScanRun,
  findScanRunScopeByLease,
  getAuditProfiles,
  getRepositories,
  listStaleScanRuns,
  NotFoundError,
  type ScanRunRecord,
  type ScanRunScope,
} from '@auditdeck/db';

import { env } from '../../env';
import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { scanServerPublicKey, sealScanHeader } from '../scan-header';
import { deleteStoredObjectBestEffort } from '../storage/s3';
import { logGeneratedEvidence, uploadGeneratedJsonEvidence } from './evidence';
import { auditAreaKeys, FORMAT_SCANNER, logDraftFinding, toDraftFinding } from './scanner-drafts';

type AuditRow = Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>;

/** What was agreed when the run was queued. Compared with the live audit at every heartbeat. */
interface ScanTermsSnapshot {
  readonly rulesOfEngagement: Omit<
    RulesOfEngagement,
    'emergencyStopContact' | 'signedBy' | 'signedDate'
  >;
  readonly scope: ScopeInput;
}

interface StoredScanPlan {
  readonly hosts: readonly ScanPlanHost[];
  readonly requestsPerSecond: number;
  readonly deadline: string;
  readonly deadlineReason: 'time_limit' | 'window_closed';
  readonly terms: ScanTermsSnapshot;
  /** The free-text terms the person read and confirmed. */
  readonly confirmed: ScanFreeTextTermsDto;
  /** For a scan behind a login. The header's value is not here (`ScanRun.sealedHeader`). */
  readonly signedIn?: ScanSignedInPlan;
}

export interface ScanFreeTextTermsDto {
  readonly forbiddenTechniques: readonly string[];
  readonly testingWindows: string | null;
  readonly stopConditions: string | null;
  readonly thirdPartyPermission: string | null;
  readonly unreadableScopeLines: readonly string[];
}

export interface ScanOptionDto {
  readonly kind: ScanRunKind;
  readonly ready: boolean;
  readonly blocker: ScanBlockerCode | null;
  readonly message: string | null;
  readonly hosts: readonly ScanPlanHost[];
  readonly refusedHosts: readonly ScanHostRefusal[];
  readonly requestsPerSecond: number | null;
  readonly deadline: string | null;
  /** Whether this scan can also run behind a login. Null when that was not agreed. */
  readonly signedIn: { readonly ready: boolean; readonly message: string | null } | null;
}

export interface ScanTargetOptionsDto {
  readonly id: string;
  readonly name: string;
  readonly environment: string;
  readonly options: readonly ScanOptionDto[];
}

export interface ScanRunDto {
  readonly id: string;
  readonly kind: ScanRunKind;
  readonly status: ScanRunStatus;
  readonly endReason: ScanEndReason | null;
  readonly endMessage: string | null;
  readonly partial: boolean;
  /** True for a scan behind a login. */
  readonly signedIn: boolean;
  readonly target: { readonly id: string; readonly name: string; readonly environment: string };
  readonly startedBy: { readonly id: string; readonly name: string } | null;
  readonly stopRequestedBy: { readonly id: string; readonly name: string } | null;
  readonly hosts: readonly ScanPlanHost[];
  readonly requestsPerSecond: number;
  readonly deadline: string;
  readonly requestCount: number | null;
  readonly toolVersions: Readonly<Record<string, string>>;
  readonly resolvedAddresses: Readonly<Record<string, readonly string[]>>;
  /** The raw scanner output, stored as internal evidence. */
  readonly evidenceId: string | null;
  /** Which findings to look at after this run. */
  readonly scanner: ScannerName;
  readonly counts: ScanResultCounts | null;
  readonly countsMessage: string | null;
  readonly queuedAt: string;
  readonly startedAt: string | null;
  readonly endedAt: string | null;
}

export interface AuditScansDto {
  readonly auditId: string;
  /** False when this server or organization has no scanning; the page then shows nothing. */
  readonly enabled: boolean;
  readonly canStart: boolean;
  readonly canStop: boolean;
  /** Why nothing can be started now, or null when at least one scan can. */
  readonly blocker: { readonly code: ScanBlockerCode; readonly message: string } | null;
  readonly terms:
    | (ScanFreeTextTermsDto & {
        readonly signedBy: string | null;
        readonly signedDate: string | null;
        readonly documentEvidenceId: string | null;
      })
    | null;
  readonly targets: readonly ScanTargetOptionsDto[];
  readonly runs: readonly ScanRunDto[];
}

function conflict(message: string): ApiError {
  return new ApiError({ code: 'CONFLICT', status: 409, message: message.replace(/\.$/, '') });
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

// ---------------------------------------------------------------- the decision, from live rows

function scanAccess(orgId: string) {
  return {
    configured:
      env.SCAN_WORKER_TOKEN !== undefined &&
      env.SCAN_SOURCE_IP !== undefined &&
      env.SCAN_ORG_IDS.length > 0,
    organizationAllowed: env.SCAN_ORG_IDS.includes(orgId),
  };
}

function targetUrls(target: { readonly type: TargetType; readonly identifiers: unknown }) {
  const parsed = TargetIdentifiersSchema.safeParse(target.identifiers);
  if (!parsed.success) {
    return [];
  }
  const { urls, domains, apiBaseUrls } = parsed.data;
  return [...urls, ...apiBaseUrls, ...domains];
}

function auditTerms(audit: AuditRow): {
  readonly roe: RulesOfEngagement | null;
  readonly scope: ScopeInput | null;
} {
  const scope = ScopeInputSchema.safeParse(audit.scope);
  return {
    roe: extractRulesOfEngagementFromDetails(audit.objectiveDetails),
    scope: scope.success ? scope.data : null,
  };
}

function planForAudit(
  audit: AuditRow,
  request: {
    readonly targetId: string;
    readonly kind: ScanRunKind;
    readonly signedIn?: boolean;
    readonly startedAt?: Date | undefined;
  },
  now: Date,
): ScanPlan {
  const { roe, scope } = auditTerms(audit);
  const target = audit.targets.map((entry) => entry.target).find((t) => t.id === request.targetId);
  const profile = resolveProfile(getAuditProfiles(), audit.party, audit.objectives);
  return planScan(
    {
      access: scanAccess(audit.orgId),
      signedTermsRequired: profile.publishGates.includes('rules_of_engagement_signed'),
      termsSigned: isRulesOfEngagementSigned(audit.objectiveDetails),
      auditStatus: audit.status,
      automatedScanning: roe?.automatedScanning,
      scope,
      sourceIps: roe?.sourceIps ?? [],
      scanSourceIp: env.SCAN_SOURCE_IP,
      target: target ? { type: target.type, urls: targetUrls(target) } : null,
      kind: request.kind,
      signedIn: request.signedIn === true,
      ...(request.startedAt ? { startedAt: request.startedAt } : {}),
    },
    now,
  );
}

function freeTextTerms(
  roe: RulesOfEngagement,
  unreadableScopeLines: readonly string[],
): ScanFreeTextTermsDto {
  return {
    forbiddenTechniques: roe.forbiddenTechniques ?? [],
    testingWindows: roe.testingWindows ?? null,
    stopConditions: roe.stopConditions ?? null,
    thirdPartyPermission: roe.thirdPartyPermission ?? null,
    unreadableScopeLines,
  };
}

/** The snapshot leaves out people: names and contact details are not needed to compare terms. */
function snapshotTerms(roe: RulesOfEngagement, scope: ScopeInput): ScanTermsSnapshot {
  const rulesOfEngagement: Partial<RulesOfEngagement> = { ...roe };
  delete rulesOfEngagement.emergencyStopContact;
  delete rulesOfEngagement.signedBy;
  delete rulesOfEngagement.signedDate;
  return {
    rulesOfEngagement: rulesOfEngagement as ScanTermsSnapshot['rulesOfEngagement'],
    scope,
  };
}

function storedPlan(run: { readonly plan: unknown }): StoredScanPlan {
  return run.plan as StoredScanPlan;
}

function buildStoredPlan(
  plan: Extract<ScanPlan, { ready: true }>,
  terms: ScanTermsSnapshot,
  confirmed: ScanFreeTextTermsDto,
  signedIn?: ScanSignedInPlan,
): StoredScanPlan {
  return {
    hosts: plan.hosts,
    requestsPerSecond: plan.requestsPerSecond,
    deadline: plan.deadline.toISOString(),
    deadlineReason: plan.deadlineReason,
    terms,
    confirmed,
    ...(signedIn ? { signedIn } : {}),
  };
}

type RunVerdict =
  | { readonly ok: true; readonly plan: Extract<ScanPlan, { ready: true }> }
  | { readonly ok: false; readonly reason: 'terms_changed' | 'window_closed' | 'time_limit' };

/**
 * Repeats the whole decision against the live audit. Anything that differs from what the person
 * confirmed ends the run, also when the new terms would allow the scan.
 */
function checkRunAgainstAudit(run: ScanRunRecord, audit: AuditRow, now: Date): RunVerdict {
  const stored = storedPlan(run);
  const { roe, scope } = auditTerms(audit);
  if (
    !roe ||
    !scope ||
    roe.documentEvidenceId !== stored.terms.rulesOfEngagement.documentEvidenceId ||
    changedEngagementTerms(
      { rulesOfEngagement: stored.terms.rulesOfEngagement, scope: stored.terms.scope },
      { rulesOfEngagement: roe, scope },
    ).length > 0
  ) {
    return { ok: false, reason: 'terms_changed' };
  }
  const plan = planForAudit(
    audit,
    {
      targetId: run.targetId,
      kind: ScanRunKindSchema.parse(run.kind),
      signedIn: stored.signedIn !== undefined,
      startedAt: run.startedAt ?? undefined,
    },
    now,
  );
  if (!plan.ready) {
    return {
      ok: false,
      reason: SCAN_TIME_BLOCKERS.includes(plan.blocker) ? 'window_closed' : 'terms_changed',
    };
  }
  if (
    JSON.stringify(plan.hosts) !== JSON.stringify(ScanPlanHostSchema.array().parse(stored.hosts)) ||
    plan.requestsPerSecond !== stored.requestsPerSecond
  ) {
    return { ok: false, reason: 'terms_changed' };
  }
  if (now.getTime() >= plan.deadline.getTime()) {
    return { ok: false, reason: plan.deadlineReason };
  }
  return { ok: true, plan };
}

/** Null when the audit was deleted. */
async function loadAuditOrNull(orgId: string, auditId: string): Promise<AuditRow | null> {
  try {
    return await getRepositories().audits.getById(orgId, auditId);
  } catch (err) {
    if (err instanceof NotFoundError) {
      return null;
    }
    throw err;
  }
}

// ---------------------------------------------------------------- the log

type ScanLogAction =
  | typeof ActivityAction.SCAN_QUEUED
  | typeof ActivityAction.SCAN_STARTED
  | typeof ActivityAction.SCAN_STOP_REQUESTED
  | typeof ActivityAction.SCAN_ENDED;

async function logScan(
  action: ScanLogAction,
  run: ScanRunRecord,
  options: {
    readonly actorId: string | null;
    readonly clientIp?: string | null;
    readonly meta?: Readonly<Record<string, unknown>>;
  },
): Promise<void> {
  const plan = storedPlan(run);
  await recordOrgActivity({
    orgId: run.orgId,
    actorId: options.actorId,
    action,
    entityType: ActivityEntityType.SCAN_RUN,
    entityId: run.id,
    clientIp: options.clientIp ?? null,
    meta: {
      auditId: run.auditId,
      kind: run.kind,
      targetId: run.targetId,
      targetName: run.target.name,
      hosts: plan.hosts.map((h) => h.host),
      requestsPerSecond: plan.requestsPerSecond,
      startedById: run.startedById,
      ...(plan.signedIn ? { signedIn: true } : {}),
      ...options.meta,
    },
  });
}

/** Ends a run without results. `storeScanResults` ends a run that has them. */
async function endRun(
  run: ScanRunRecord,
  reason: ScanEndReason,
  now: Date,
  extra: {
    readonly leaseHash?: string;
    readonly neverStarted?: boolean;
    readonly result?: ScanResultInput;
  } = {},
): Promise<boolean> {
  const meta = SCAN_END_REASON_META[reason];
  const ended = await getRepositories().scans.end(run.orgId, run.id, {
    // A run that never started has no partial results to complete with.
    status: extra.neverStarted && meta.status === 'COMPLETED' ? 'STOPPED' : meta.status,
    partial: false,
    endReason: reason,
    now,
    ...(extra.neverStarted ? { neverStarted: true } : {}),
    ...(extra.leaseHash !== undefined ? { leaseHash: extra.leaseHash } : {}),
    ...(extra.result
      ? {
          requestCount: extra.result.requestCount,
          toolVersions: extra.result.toolVersions,
          resolvedAddresses: extra.result.resolvedAddresses,
        }
      : {}),
  });
  if (ended) {
    await logScan(ActivityAction.SCAN_ENDED, run, {
      actorId: reason === 'stopped_by_person' ? run.stopRequestedById : null,
      meta: { endReason: reason },
    });
  }
  return ended;
}

/** Ends runs whose scan server went silent, and runs nobody picked up. No timer is needed. */
async function settleStaleScanRuns(now: Date): Promise<void> {
  const repos = getRepositories();
  for (const { orgId, scanRunId } of await listStaleScanRuns(now)) {
    const reason = await repos.scans.settleStale(orgId, scanRunId, now);
    const run = reason ? await loadRunOrNull({ orgId, scanRunId }) : null;
    if (reason && run) {
      await logScan(ActivityAction.SCAN_ENDED, run, {
        actorId: null,
        meta: { endReason: reason },
      });
    }
  }
}

async function loadRunOrNull(scope: ScanRunScope): Promise<ScanRunRecord | null> {
  try {
    return await getRepositories().scans.getById(scope.orgId, scope.scanRunId);
  } catch (err) {
    if (err instanceof NotFoundError) {
      return null;
    }
    throw err;
  }
}

// ---------------------------------------------------------------- routes for people

function toScanRunDto(run: ScanRunRecord): ScanRunDto {
  const plan = storedPlan(run);
  const endReason = ScanEndReasonSchema.nullable().catch(null).parse(run.endReason);
  const kind = ScanRunKindSchema.parse(run.kind);
  const format = SCAN_KIND_FORMATS[kind];
  const counts = run.resultCounts as unknown as ScanResultCounts | null;
  return {
    id: run.id,
    kind,
    status: run.status,
    endReason,
    endMessage: endReason
      ? scanEndMessage(endReason, run.startedAt !== null, counts !== null)
      : null,
    partial: run.partial,
    signedIn: plan.signedIn !== undefined,
    target: { id: run.target.id, name: run.target.name, environment: run.target.environment },
    startedBy: run.startedBy,
    stopRequestedBy: run.stopRequestedBy,
    hosts: plan.hosts,
    requestsPerSecond: plan.requestsPerSecond,
    deadline: plan.deadline,
    requestCount: run.requestCount,
    toolVersions: (run.toolVersions ?? {}) as Record<string, string>,
    resolvedAddresses: (run.resolvedAddresses ?? {}) as Record<string, string[]>,
    evidenceId: run.evidenceId,
    scanner: FORMAT_SCANNER[format],
    counts,
    countsMessage: counts ? describeScanCounts(counts) : null,
    queuedAt: run.queuedAt.toISOString(),
    startedAt: run.startedAt?.toISOString() ?? null,
    endedAt: run.endedAt?.toISOString() ?? null,
  };
}

/** Null when the signed terms do not mention it: then there is nothing to offer or to explain. */
function signedInOption(
  audit: AuditRow,
  request: { readonly targetId: string; readonly kind: ScanRunKind },
  now: Date,
): ScanOptionDto['signedIn'] {
  const agreed = auditTerms(audit).roe?.automatedScanning?.kinds.includes('SIGNED_IN') ?? false;
  if (!agreed || !isWebsiteScanKind(request.kind)) {
    return null;
  }
  if (scanServerPublicKey() === null) {
    return { ready: false, message: SIGNED_IN_NOT_SET_UP };
  }
  const plan = planForAudit(audit, { ...request, signedIn: true }, now);
  return { ready: plan.ready, message: plan.ready ? null : plan.message };
}

const SIGNED_IN_NOT_SET_UP = 'Scans behind a login are not set up on this server.';

function toOptionDto(
  kind: ScanRunKind,
  plan: ScanPlan,
  signedIn: ScanOptionDto['signedIn'],
): ScanOptionDto {
  return {
    kind,
    ready: plan.ready,
    blocker: plan.ready ? null : plan.blocker,
    message: plan.ready ? null : plan.message,
    hosts: plan.ready ? plan.hosts : [],
    refusedHosts: plan.refused,
    requestsPerSecond: plan.ready ? plan.requestsPerSecond : null,
    deadline: plan.ready ? plan.deadline.toISOString() : null,
    signedIn: plan.ready ? signedIn : null,
  };
}

export async function getAuditScansForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly now?: Date;
}): Promise<AuditScansDto> {
  const now = options.now ?? new Date();
  await settleStaleScanRuns(now);
  const repos = getRepositories();
  const audit = await repos.audits.getById(options.orgId, options.auditId);
  const isAssignedToAudit = audit.assignees.some((a) => a.user.id === options.actorUserId);
  if (!can(options.actorRole, 'scan.view', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }
  const access = scanAccess(options.orgId);
  const enabled = access.configured && access.organizationAllowed;
  const runs = await repos.scans.listByAudit(options.orgId, audit.id);

  const kinds = ScanRunKindSchema.options.filter((kind) => AVAILABLE_SCAN_KINDS.includes(kind));
  const targets: ScanTargetOptionsDto[] = [];
  const unreadable = new Set<string>();
  if (enabled) {
    for (const { target } of audit.targets) {
      const planned = kinds.map((kind) => ({
        kind,
        plan: planForAudit(audit, { targetId: target.id, kind }, now),
      }));
      for (const { plan } of planned) {
        if (plan.ready) {
          plan.unreadableLines.forEach((line) => unreadable.add(line));
        }
      }
      targets.push({
        id: target.id,
        name: target.name,
        environment: target.environment,
        options: planned.map(({ kind, plan }) =>
          toOptionDto(kind, plan, signedInOption(audit, { targetId: target.id, kind }, now)),
        ),
      });
    }
  }
  const all = targets.flatMap((target) => target.options);
  const blockers = all.filter((option) => !option.ready);
  // The most useful reason: one that is not only about a kind nobody asked for.
  const first = blockers.find((o) => o.blocker !== 'kind_not_permitted') ?? blockers[0];
  const { roe } = auditTerms(audit);

  return {
    auditId: audit.id,
    enabled,
    canStart: enabled && can(options.actorRole, 'scan.start', { isAssignedToAudit }),
    canStop: can(options.actorRole, 'scan.stop', { isAssignedToAudit }),
    blocker:
      all.some((option) => option.ready) || !first
        ? null
        : { code: first.blocker!, message: first.message! },
    terms: roe
      ? {
          ...freeTextTerms(roe, [...unreadable]),
          signedBy: roe.signedBy ?? null,
          signedDate: roe.signedDate ?? null,
          documentEvidenceId: roe.documentEvidenceId ?? null,
        }
      : null,
    targets,
    runs: runs.map(toScanRunDto),
  };
}

export async function startScanForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: StartScanInput;
  readonly now?: Date;
}): Promise<{ readonly scan: ScanRunDto }> {
  const now = options.now ?? new Date();
  const repos = getRepositories();
  const audit = await repos.audits.getById(options.orgId, options.auditId);
  const { signedIn, targetId, kind } = options.input;
  const plan = planForAudit(audit, { targetId, kind, signedIn: signedIn !== undefined }, now);
  if (!plan.ready) {
    throw conflict(plan.message);
  }
  const publicKey = signedIn ? scanServerPublicKey() : null;
  if (signedIn && !publicKey) {
    throw conflict(SIGNED_IN_NOT_SET_UP);
  }
  if (signedIn && !isUrlInScanPlan(signedIn.checkUrl, plan.hosts)) {
    throw conflict('The page that shows the account is signed in is not on a site of this scan.');
  }
  const { roe, scope } = auditTerms(audit);
  if (!roe || !scope) {
    throw conflict('The rules of engagement are not signed yet.');
  }
  await settleStaleScanRuns(now);
  const run = await repos.scans.create(options.orgId, audit.id, {
    targetId: options.input.targetId,
    kind: options.input.kind,
    startedById: options.actorUserId,
    hosts: plan.hosts.map((h) => h.host),
    plan: buildStoredPlan(
      plan,
      snapshotTerms(roe, scope),
      freeTextTerms(roe, plan.unreadableLines),
      // Without the value, which exists only in its sealed form.
      signedIn
        ? {
            headerName: signedIn.headerName,
            checkUrl: signedIn.checkUrl,
            checkText: signedIn.checkText,
          }
        : undefined,
    ),
    ...(signedIn && publicKey
      ? {
          sealHeader: (runId: string) =>
            sealScanHeader(
              signedIn.headerValue,
              sealedScanHeaderContext({
                runId,
                headerName: signedIn.headerName,
                hosts: plan.hosts,
              }),
              publicKey,
            ),
        }
      : {}),
  });
  await logScan(ActivityAction.SCAN_QUEUED, run, {
    actorId: options.actorUserId,
    clientIp: options.clientIp,
    meta: {
      ...(options.input.confirmedFormSubmission ? { confirmedFormSubmission: true } : {}),
      ...(options.input.confirmedTestAccount ? { confirmedTestAccount: true } : {}),
    },
  });
  return { scan: toScanRunDto(run) };
}

/** Org-scoped load first, so another organization's run answers like one that does not exist. */
export async function resolveScanRunPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly scanRunId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  const run = await repos.scans.getById(options.orgId, options.scanRunId);
  const audit = await repos.audits.getById(options.orgId, run.auditId);
  if (
    options.actorRole === 'AUDITEE_RESPONDER' &&
    !audit.responders.some((entry) => entry.user.id === options.actorUserId)
  ) {
    throw new NotFoundError('Scan not found');
  }
  return {
    isAssignedToAudit: audit.assignees.some((entry) => entry.user.id === options.actorUserId),
  };
}

/** Works at any time. Stopping a run that already ended changes nothing. */
export async function stopScanForOrg(options: {
  readonly orgId: string;
  readonly scanRunId: string;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly now?: Date;
}): Promise<{ readonly scan: ScanRunDto }> {
  const repos = getRepositories();
  const outcome = await repos.scans.requestStop(
    options.orgId,
    options.scanRunId,
    options.actorUserId,
    options.now ?? new Date(),
  );
  const run = await repos.scans.getById(options.orgId, options.scanRunId);
  if (outcome) {
    const log = { actorId: options.actorUserId, clientIp: options.clientIp };
    await logScan(ActivityAction.SCAN_STOP_REQUESTED, run, log);
    if (outcome === 'stopped') {
      await logScan(ActivityAction.SCAN_ENDED, run, {
        ...log,
        meta: { endReason: 'stopped_by_person' },
      });
    }
  }
  return { scan: toScanRunDto(run) };
}

// ---------------------------------------------------------------- routes for the scan server

/** Gives the scan server the next job, checked again against the live audit. */
export async function claimScanJob(
  now: Date = new Date(),
): Promise<{ readonly job: ScanJob | null }> {
  await settleStaleScanRuns(now);
  const repos = getRepositories();
  for (;;) {
    const lease = randomBytes(32).toString('base64url');
    const leaseHash = sha256(lease);
    const scope = await claimNextScanRun({ leaseHash, now });
    if (!scope) {
      return { job: null };
    }
    const run = await loadRunOrNull(scope);
    if (!run) {
      // The audit was deleted while the run waited.
      await repos.scans.end(scope.orgId, scope.scanRunId, {
        status: 'STOPPED',
        endReason: 'terms_changed',
        now,
        neverStarted: true,
      });
      continue;
    }
    const audit = await repos.audits.getById(run.orgId, run.auditId);
    const verdict = checkRunAgainstAudit(run, audit, now);
    const { roe, scope: auditScope } = auditTerms(audit);
    const sourceIp = env.SCAN_SOURCE_IP;
    const target = audit.targets.find((entry) => entry.target.id === run.targetId)?.target;
    if (!verdict.ok || !roe?.automatedScanning || !auditScope || !sourceIp || !target) {
      await endRun(run, verdict.ok ? 'terms_changed' : verdict.reason, now, {
        neverStarted: true,
      });
      continue;
    }
    // The four hours count from the real start, not from when the run was queued.
    const { terms, confirmed, signedIn } = storedPlan(run);
    const sealed = SealedScanHeaderSchema.nullable()
      .catch(null)
      .parse(await repos.scans.takeSealedHeader(run.orgId, run.id, leaseHash));
    if (signedIn && !sealed) {
      await endRun(run, 'scanner_error', now, { neverStarted: true });
      continue;
    }
    const plan = buildStoredPlan(verdict.plan, terms, confirmed, signedIn);
    await repos.scans.setPlan(run.orgId, run.id, plan);
    await logScan(ActivityAction.SCAN_STARTED, run, { actorId: run.startedById });
    return {
      job: {
        runId: run.id,
        lease,
        kind: ScanRunKindSchema.parse(run.kind),
        startedAt: now.toISOString(),
        plan: {
          hosts: verdict.plan.hosts.map((host) => ({ ...host })),
          requestsPerSecond: plan.requestsPerSecond,
          deadline: plan.deadline,
        },
        // Only what the scan server needs to repeat the decision: free text can hold names.
        terms: {
          automatedScanning: roe.automatedScanning,
          scope: {
            inScope: auditScope.inScope.filter(isReadableScopeLine),
            outOfScope: (auditScope.outOfScope ?? []).filter(isReadableScopeLine),
            windowStart: auditScope.windowStart!,
            windowEnd: auditScope.windowEnd!,
          },
          sourceIps: (roe.sourceIps ?? []).filter((line) => isAddressInSourceIps(sourceIp, [line])),
          target: { type: target.type, urls: verdict.plan.hosts.flatMap((host) => host.urls) },
        },
        signedIn: signedIn && sealed ? { ...signedIn, sealedHeader: sealed } : null,
      },
    };
  }
}

/** The run behind a valid lease. A wrong, old or reused lease is a 404. */
export async function resolveScanLease(
  scanRunId: string,
  lease: string | null,
): Promise<{ readonly scope: ScanRunScope; readonly leaseHash: string }> {
  const leaseHash = sha256(lease ?? '');
  const scope = lease ? await findScanRunScopeByLease(scanRunId, leaseHash) : null;
  if (!scope) {
    throw new NotFoundError('Scan not found');
  }
  return { scope, leaseHash };
}

type LeasedRun = Awaited<ReturnType<typeof resolveScanLease>>;

async function verdictForLeasedRun(
  leased: LeasedRun,
  now: Date | 'start',
): Promise<{ readonly run: ScanRunRecord | null; readonly reason: ScanEndReason | null }> {
  const run = await loadRunOrNull(leased.scope);
  const audit = run ? await loadAuditOrNull(run.orgId, run.auditId) : null;
  if (!run || !audit) {
    return { run, reason: 'terms_changed' };
  }
  if (run.stopRequestedById !== null || run.stopRequestedBy !== null) {
    return { run, reason: 'stopped_by_person' };
  }
  const at = now === 'start' ? (run.startedAt ?? new Date()) : now;
  const verdict = checkRunAgainstAudit(run, audit, at);
  return { run, reason: verdict.ok ? null : verdict.reason };
}

export async function recordScanHeartbeat(
  leased: LeasedRun,
  input: ScanHeartbeatInput,
  now: Date = new Date(),
): Promise<ScanHeartbeatResponse> {
  const alive = await getRepositories().scans.heartbeat(
    leased.scope.orgId,
    leased.scope.scanRunId,
    {
      leaseHash: leased.leaseHash,
      now,
      ...(input.requestCount !== undefined ? { requestCount: input.requestCount } : {}),
    },
  );
  if (!alive) {
    throw new NotFoundError('Scan not found');
  }
  const { reason } = await verdictForLeasedRun(leased, now);
  return reason ? { action: 'stop', reason } : { action: 'continue' };
}

/**
 * Ends the run. The status comes from the reason, never from the scan server, and a stop request or
 * changed terms win over whatever it reports. `null` means the request was too large to read.
 */
export async function recordScanResult(
  leased: LeasedRun,
  input: ScanResultInput | null,
  now: Date = new Date(),
): Promise<{ readonly status: ScanRunStatus; readonly endReason: ScanEndReason }> {
  const repos = getRepositories();
  // Terms are judged as of the start: a window that has just closed does not discard the results.
  const { run, reason: override } = await verdictForLeasedRun(leased, 'start');
  if (!run) {
    await repos.scans.end(leased.scope.orgId, leased.scope.scanRunId, {
      status: 'STOPPED',
      endReason: 'terms_changed',
      now,
      leaseHash: leased.leaseHash,
    });
    return { status: 'STOPPED', endReason: 'terms_changed' };
  }
  let reason = override ?? (input === null ? 'result_too_large' : input.reason);
  if (input && SCAN_END_REASON_META[reason].keepsResults) {
    const stored = await storeScanResults(leased, run, input, reason, now);
    if (stored === 'ended') {
      return { status: SCAN_END_REASON_META[reason].status, endReason: reason };
    }
    if (stored === 'refused') {
      // A stop or a change arrived while the results were being stored: look again.
      const again = await verdictForLeasedRun(leased, 'start');
      reason = again.reason ?? 'terms_changed';
    } else if (stored) {
      reason = stored;
    }
  }
  const ended = await endRun(run, reason, now, {
    leaseHash: leased.leaseHash,
    ...(input ? { result: input } : {}),
  });
  if (!ended) {
    throw new NotFoundError('Scan not found');
  }
  return { status: SCAN_END_REASON_META[reason].status, endReason: reason };
}

/** The person who started the scan is the author; the audit's lead when that person has left. */
async function resultAuthor(run: ScanRunRecord, audit: AuditRow): Promise<string> {
  if (run.startedById === null) {
    return audit.leadId;
  }
  try {
    await getRepositories().members.getByUserId(run.orgId, run.startedById);
    return run.startedById;
  } catch (err) {
    if (err instanceof NotFoundError) {
      return audit.leadId;
    }
    throw err;
  }
}

/**
 * Stores the raw output as internal evidence and the new issues as draft findings, and ends the
 * run, all in one transaction. The output comes from the scanned site, so it is only ever parsed.
 *
 * Returns `ended` when that worked, `refused` when the run may no longer have results, another end
 * reason when the output cannot be used, and null when there is none.
 */
async function storeScanResults(
  leased: LeasedRun,
  run: ScanRunRecord,
  input: ScanResultInput,
  reason: ScanEndReason,
  now: Date,
): Promise<'ended' | 'refused' | 'scanner_error' | 'result_too_large' | null> {
  const kind = ScanRunKindSchema.parse(run.kind);
  const format = SCAN_KIND_FORMATS[kind];
  if (input.output === null) {
    return reason === 'finished' ? 'scanner_error' : null;
  }
  if (input.output.length > SCAN_LIMITS.maxOutputLength) {
    return 'result_too_large';
  }
  const { output } = input;
  const countResults: typeof countScanResults = (entries, created) => ({
    ...countScanResults(entries, created),
    ...(kind === 'OPEN_PORTS' ? { openPorts: listOpenPorts(output) } : {}),
  });
  let issues: readonly ScannerIssue[];
  try {
    issues = parseScannerOutput(format, input.output);
  } catch (err) {
    if (err instanceof ScannerParseError) {
      return 'scanner_error';
    }
    throw err;
  }

  const audit = await getRepositories().audits.getById(run.orgId, run.auditId);
  const authorId = await resultAuthor(run, audit);
  const areaKeys = auditAreaKeys(audit);
  const scanner = FORMAT_SCANNER[format];
  const plan = storedPlan(run);
  const meta = SCAN_END_REASON_META[reason];
  const upload = await uploadGeneratedJsonEvidence({
    orgId: run.orgId,
    auditId: run.auditId,
    fileName: `scan-${scanner}-${now.toISOString().slice(0, 10)}-${run.id.slice(-6)}.json`,
    bytes: new TextEncoder().encode(
      JSON.stringify({
        kind: 'auditdeck.scan-result',
        scanRunId: run.id,
        scan: kind,
        endReason: reason,
        partial: meta.partial,
        note: SCAN_KIND_RESULT_NOTES[kind] ?? null,
        startedAt: run.startedAt?.toISOString() ?? null,
        endedAt: now.toISOString(),
        toolVersions: input.toolVersions,
        resolvedAddresses: input.resolvedAddresses,
        hosts: plan.hosts,
        requestsPerSecond: plan.requestsPerSecond,
        format,
        output: input.output,
      }),
    ),
    internalOnly: true,
    uploadedById: authorId,
  });

  let stored;
  try {
    stored = await getRepositories().scans.endWithResults(
      run.orgId,
      run.id,
      {
        status: meta.status,
        partial: meta.partial,
        endReason: reason,
        now,
        leaseHash: leased.leaseHash,
        requestCount: input.requestCount,
        toolVersions: input.toolVersions,
        resolvedAddresses: input.resolvedAddresses,
      },
      {
        evidence: upload,
        toolsUsed: [
          [SCANNER_LABELS[scanner], input.toolVersions[scanner]].filter(Boolean).join(' '),
        ],
        planFindings: (existingFindings) => {
          const entries = planScannerImport({
            issues,
            existingFindings,
            availableAreaKeys: areaKeys,
          });
          return {
            plan: entries,
            findings: entries.flatMap(({ draft }) => (draft ? [toDraftFinding(draft)] : [])),
          };
        },
        resultCounts: countResults,
      },
    );
  } catch (err) {
    await deleteStoredObjectBestEffort(upload.storageKey);
    throw err;
  }
  if (!stored) {
    await deleteStoredObjectBestEffort(upload.storageKey);
    return 'refused';
  }

  await logGeneratedEvidence({
    orgId: run.orgId,
    auditId: run.auditId,
    actorId: authorId,
    clientIp: null,
    source: 'scan',
    evidence: stored.evidence,
  });
  for (const finding of stored.created) {
    await logDraftFinding({
      orgId: run.orgId,
      auditId: run.auditId,
      actorId: authorId,
      clientIp: null,
      finding,
      source: { source: 'scan', scanner, scanRunId: run.id },
    });
  }
  await logScan(ActivityAction.SCAN_ENDED, run, {
    actorId: null,
    meta: {
      endReason: reason,
      evidenceId: stored.evidence.id,
      ...countScanResults(stored.plan, stored.created.length),
    },
  });
  return 'ended';
}
