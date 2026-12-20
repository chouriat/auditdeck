import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  buildPassiveCheckEvidenceDocument,
  can,
  collectPassiveCheckHosts,
  evaluatePassiveHostObservation,
  evaluateScopeWindow,
  groupPassiveResultsByItem,
  isAuditChecklistEditable,
  isHostInScope,
  PASSIVE_CHECK_LIMITS,
  PASSIVE_CHECK_TARGET_TYPES,
  ScopeInputSchema,
  TargetIdentifiersSchema,
  type ItemResult,
  type PassiveCheckOutcome,
  type PassiveCheckResult,
  type PassiveHostRefusal,
  type Role,
  type RunPassiveChecksInput,
  type ScopeInput,
} from '@auditdeck/core';
import { getRepositories, NotFoundError } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError, RateLimitedError } from '../errors';
import { getPassiveCheckNetwork, PassiveCheckRefusedError } from '../passive-checks/network';
import { MemoryTokenBucketRateLimiter, type RateLimiter } from '../rate-limit';
import { storeGeneratedJsonEvidenceForOrg } from './evidence';

export interface PassiveCheckItemUpdateDto {
  readonly itemId: string;
  readonly itemKey: string;
  readonly previousResult: ItemResult;
  readonly result: ItemResult;
  readonly evidenceId: string;
  readonly counts: Readonly<Record<PassiveCheckOutcome, number>>;
}

export interface PassiveCheckRunDto {
  readonly ranAt: string;
  readonly hosts: readonly string[];
  readonly refusedHosts: readonly PassiveHostRefusal[];
  readonly results: readonly PassiveCheckResult[];
  readonly items: readonly PassiveCheckItemUpdateDto[];
  /** Item keys with results that are not in this audit's checklist. */
  readonly unmatchedItemKeys: readonly string[];
}

/** One run per audit per minute: each run sends about seven requests per host. */
let runLimiter: RateLimiter = new MemoryTokenBucketRateLimiter({
  capacity: 1,
  refillWindowMs: 60_000,
});

export function setPassiveCheckRateLimiterForTesting(limiter: RateLimiter | null): void {
  runLimiter = limiter ?? new MemoryTokenBucketRateLimiter({ capacity: 1, refillWindowMs: 60_000 });
}

function conflict(message: string): ApiError {
  return new ApiError({ code: 'CONFLICT', status: 409, message: message.replace(/\.$/, '') });
}

function slug(value: string): string {
  return value.replace(/[^a-z0-9.-]+/gi, '-').slice(0, 60);
}

type AuditRowForPlan = Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>;

export type PassiveCheckBlocker =
  | 'audit_locked'
  | 'authorization_missing'
  | 'scope_missing'
  | 'window_not_started'
  | 'window_ended'
  | 'no_web_target'
  | 'no_host_in_scope'
  | 'target_not_found';

export type PassiveCheckPlan =
  | {
      readonly ready: true;
      readonly scope: ScopeInput;
      readonly hosts: string[];
      readonly refusedHosts: PassiveHostRefusal[];
    }
  | {
      readonly ready: false;
      readonly blocker: PassiveCheckBlocker;
      readonly message: string;
      readonly hosts: string[];
      readonly refusedHosts: PassiveHostRefusal[];
    };

/**
 * The FR-80 gates, in order: editable audit, recorded authorization, recorded scope, open testing
 * window, at least one web target host inside the scope. Shared by the run and the page.
 */
export function planPassiveCheckRun(
  audit: AuditRowForPlan,
  now: Date,
  targetId?: string,
): PassiveCheckPlan {
  const blocked = (
    blocker: PassiveCheckBlocker,
    message: string,
    hosts: string[] = [],
    refusedHosts: PassiveHostRefusal[] = [],
  ): PassiveCheckPlan => ({ ready: false, blocker, message, hosts, refusedHosts });

  if (!isAuditChecklistEditable(audit.status)) {
    return blocked(
      'audit_locked',
      `Passive checks cannot run while the audit is ${audit.status.toLowerCase().replace('_', ' ')}.`,
    );
  }
  if (audit.authorization === null || audit.authorization === undefined) {
    return blocked(
      'authorization_missing',
      'Record the written authorization before running passive checks.',
    );
  }
  const scopeParse = ScopeInputSchema.safeParse(audit.scope);
  if (!scopeParse.success) {
    return blocked('scope_missing', 'Record the audit scope before running passive checks.');
  }
  const scope = scopeParse.data;
  const window = evaluateScopeWindow(scope, now);
  if (!window.open) {
    return window.reason === 'not_started'
      ? blocked('window_not_started', 'The testing window has not started yet.')
      : blocked('window_ended', 'The testing window has ended.');
  }

  let targets = audit.targets.map((entry) => entry.target);
  if (targetId !== undefined) {
    targets = targets.filter((t) => t.id === targetId);
    if (targets.length === 0) {
      return blocked('target_not_found', 'Target not found.');
    }
  }
  const webTargets = targets
    .filter((t) => PASSIVE_CHECK_TARGET_TYPES.includes(t.type))
    .map((t) => ({
      type: t.type,
      identifiers: TargetIdentifiersSchema.catch({
        urls: [],
        domains: [],
        bundleIds: [],
        apiBaseUrls: [],
        ipRanges: [],
        cloudAccounts: [],
      }).parse(t.identifiers),
    }));
  const candidateHosts = collectPassiveCheckHosts(webTargets);
  const refusedHosts: PassiveHostRefusal[] = [];
  const hosts: string[] = [];
  for (const host of candidateHosts) {
    if (!isHostInScope(host, scope)) {
      refusedHosts.push({ host, reason: 'not in the audit scope' });
    } else if (hosts.length >= PASSIVE_CHECK_LIMITS.maxHostsPerRun) {
      refusedHosts.push({ host, reason: 'host limit for one run reached' });
    } else {
      hosts.push(host);
    }
  }
  if (hosts.length === 0) {
    return candidateHosts.length === 0
      ? blocked(
          'no_web_target',
          'This audit has no website or web API target with a URL or domain.',
        )
      : blocked(
          'no_host_in_scope',
          'None of the target hosts is in the audit scope.',
          hosts,
          refusedHosts,
        );
  }
  return { ready: true, scope, hosts, refusedHosts };
}

export interface PassiveCheckReadinessDto {
  readonly canRun: boolean;
  readonly ready: boolean;
  readonly blocker: PassiveCheckBlocker | null;
  readonly message: string | null;
  readonly hosts: readonly string[];
  readonly refusedHosts: readonly PassiveHostRefusal[];
}

/** What the automation page shows before a run. Throws 404 for other orgs. */
export async function getPassiveCheckReadinessForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PassiveCheckReadinessDto> {
  const audit = await getRepositories().audits.getById(options.orgId, options.auditId);
  const isAssignedToAudit = audit.assignees.some((a) => a.user.id === options.actorUserId);
  const plan = planPassiveCheckRun(audit, new Date());
  return {
    canRun: can(options.actorRole, 'item.update', { isAssignedToAudit }),
    ready: plan.ready,
    blocker: plan.ready ? null : plan.blocker,
    message: plan.ready ? null : plan.message,
    hosts: plan.hosts,
    refusedHosts: plan.refusedHosts,
  };
}

/**
 * Runs the FR-80 passive checks for an audit's web targets and pre-fills matching checklist items
 * as `NEEDS_REVIEW` with one JSON evidence file each. Gates, in order: role and assignment
 * (`item.update`), editable audit, recorded authorization, open testing window, in-scope hosts.
 * Items an auditor already marked keep their result; only `NOT_STARTED` items change.
 */
export async function runPassiveChecksForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: RunPassiveChecksInput;
  readonly now?: Date;
}): Promise<{ readonly run: PassiveCheckRunDto }> {
  const repos = getRepositories();
  const audit = await repos.audits.getById(options.orgId, options.auditId);
  const isAssignedToAudit = audit.assignees.some((a) => a.user.id === options.actorUserId);
  if (!can(options.actorRole, 'item.update', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }
  const now = options.now ?? new Date();
  const plan = planPassiveCheckRun(audit, now, options.input.targetId);
  if (!plan.ready) {
    if (plan.blocker === 'target_not_found') {
      throw new NotFoundError('Target not found');
    }
    throw conflict(plan.message);
  }
  const { scope, hosts, refusedHosts } = plan;

  const decision = await runLimiter.consume(`${options.orgId}:${audit.id}`);
  if (!decision.allowed) {
    throw new RateLimitedError(
      decision.retryAfterSeconds,
      'Passive checks ran recently. Try again in a minute.',
    );
  }

  const network = getPassiveCheckNetwork();
  const results: PassiveCheckResult[] = [];
  for (const host of hosts) {
    try {
      const observation = await network.observeHost(host, scope);
      results.push(...evaluatePassiveHostObservation(observation, now));
    } catch (err) {
      refusedHosts.push({
        host,
        reason: err instanceof PassiveCheckRefusedError ? err.message : 'checks could not run',
      });
    }
  }

  const items = await repos.items.listByAudit(options.orgId, audit.id);
  const itemsByKey = new Map(items.map((item) => [item.itemKey, item]));
  const updates: PassiveCheckItemUpdateDto[] = [];
  const unmatchedItemKeys: string[] = [];

  for (const [itemKey, itemResults] of groupPassiveResultsByItem(results)) {
    const item = itemsByKey.get(itemKey);
    if (!item) {
      unmatchedItemKeys.push(itemKey);
      continue;
    }
    const document = buildPassiveCheckEvidenceDocument({
      itemKey,
      ranAt: now,
      results: itemResults,
      refusedHosts,
    });
    const evidence = await storeGeneratedJsonEvidenceForOrg({
      orgId: options.orgId,
      auditId: audit.id,
      auditItemId: item.id,
      fileName: `passive-checks-${slug(itemKey)}-${now.toISOString().slice(0, 10)}.json`,
      bytes: new TextEncoder().encode(JSON.stringify(document, null, 2)),
      internalOnly: true,
      uploadedById: options.actorUserId,
      clientIp: options.clientIp,
      source: 'passive_checks',
    });

    let result = item.result;
    if (item.result === 'NOT_STARTED') {
      // Never PASS automatically (FR-80): a person reviews the evidence and decides.
      const updated = await repos.items.updateResult(
        options.orgId,
        item.id,
        {
          auditId: audit.id,
          result: 'NEEDS_REVIEW',
          testedById: options.actorUserId,
          testedAt: now,
        },
        { requireEditableAudit: true },
      );
      result = updated.result;
      await recordOrgActivity({
        orgId: options.orgId,
        actorId: options.actorUserId,
        action: ActivityAction.ITEM_RESULT_UPDATED,
        entityType: ActivityEntityType.AUDIT_ITEM,
        entityId: item.id,
        clientIp: options.clientIp,
        meta: {
          auditId: audit.id,
          itemKey,
          areaKey: item.areaKey,
          updatedFields: ['result'],
          previousResult: item.result,
          result,
          source: 'passive_checks',
        },
      });
    }
    updates.push({
      itemId: item.id,
      itemKey,
      previousResult: item.result,
      result,
      evidenceId: evidence.id,
      counts: document.counts,
    });
  }

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.PASSIVE_CHECKS_RUN,
    entityType: ActivityEntityType.AUDIT,
    entityId: audit.id,
    clientIp: options.clientIp,
    meta: {
      auditId: audit.id,
      hosts,
      refusedHostCount: refusedHosts.length,
      resultCount: results.length,
      issueCount: results.filter((r) => r.outcome === 'issue').length,
      updatedItemKeys: updates.map((u) => u.itemKey),
    },
  });

  return {
    run: {
      ranAt: now.toISOString(),
      hosts,
      refusedHosts,
      results,
      items: updates,
      unmatchedItemKeys,
    },
  };
}
