import {
  disconnectSharedPrismaHandle,
  getSharedPrismaHandle,
  onSharedPrismaReset,
} from '../client.js';
import { type PrismaClient } from '../generated/prisma/client.js';
import { createActionsRepository, type ActionsRepository } from './actions.js';
import { createActivityRepository, type ActivityRepository } from './activity.js';
import { createAttackStepsRepository, type AttackStepsRepository } from './attack-steps.js';
import { createAuditsRepository, type AuditsRepository } from './audits.js';
import {
  createEvidenceRequestsRepository,
  type EvidenceRequestsRepository,
} from './evidence-requests.js';
import { createEvidenceRepository, type EvidenceRepository } from './evidence.js';
import { createFindingsRepository, type FindingsRepository } from './findings.js';
import { createItemsRepository, type ItemsRepository } from './items.js';
import { createMembersRepository, type MembersRepository } from './members.js';
import { createReportsRepository, type ReportsRepository } from './reports.js';
import { createRetestItemsRepository, type RetestItemsRepository } from './retest-items.js';
import { createRisksRepository, type RisksRepository } from './risks.js';
import { createScansRepository, type ScansRepository } from './scans.js';
import { createSeCampaignsRepository, type SeCampaignsRepository } from './se-campaigns.js';
import { createTargetsRepository, type TargetsRepository } from './targets.js';
import { createTemplatesRepository, type TemplatesRepository } from './templates.js';
import { createTimelineRepository, type TimelineRepository } from './timeline.js';

export interface Repositories {
  readonly targets: TargetsRepository;
  readonly templates: TemplatesRepository;
  readonly audits: AuditsRepository;
  readonly items: ItemsRepository;
  readonly findings: FindingsRepository;
  readonly actions: ActionsRepository;
  readonly evidence: EvidenceRepository;
  readonly evidenceRequests: EvidenceRequestsRepository;
  readonly attackSteps: AttackStepsRepository;
  readonly seCampaigns: SeCampaignsRepository;
  readonly retestItems: RetestItemsRepository;
  readonly risks: RisksRepository;
  readonly timeline: TimelineRepository;
  readonly reports: ReportsRepository;
  readonly members: MembersRepository;
  readonly activity: ActivityRepository;
  readonly scans: ScansRepository;
}

/**
 * Internal builder binding all 13 `orgId`-first aggregate repositories to a `PrismaClient`.
 * Internal builder binding all 12 `orgId`-first aggregate repositories to a `PrismaClient`.
 * Not re-exported from `packages/db/src/index.ts` so `PrismaClient` stays private to `@auditdeck/db`.
 */
export function createRepositories(db: PrismaClient): Repositories {
  return Object.freeze({
    targets: createTargetsRepository(db),
    templates: createTemplatesRepository(db),
    audits: createAuditsRepository(db),
    items: createItemsRepository(db),
    findings: createFindingsRepository(db),
    actions: createActionsRepository(db),
    evidence: createEvidenceRepository(db),
    evidenceRequests: createEvidenceRequestsRepository(db),
    attackSteps: createAttackStepsRepository(db),
    seCampaigns: createSeCampaignsRepository(db),
    retestItems: createRetestItemsRepository(db),
    risks: createRisksRepository(db),
    timeline: createTimelineRepository(db),
    reports: createReportsRepository(db),
    members: createMembersRepository(db),
    activity: createActivityRepository(db),
    scans: createScansRepository(db),
  });
}

let defaultRepositories: Repositories | null = null;

onSharedPrismaReset(() => {
  defaultRepositories = null;
});

/**
 * Returns the process-wide `orgId`-first repository collection backed by `process.env.DATABASE_URL`.
 * No unscoped query function or raw `PrismaClient` is ever returned (SPEC §7.2 / NFR-2).
 */
export function getRepositories(): Repositories {
  const handle = getSharedPrismaHandle();
  if (defaultRepositories !== null) {
    return defaultRepositories;
  }
  defaultRepositories = createRepositories(handle.prisma);
  return defaultRepositories;
}

export async function disconnectDatabase(): Promise<void> {
  defaultRepositories = null;
  await disconnectSharedPrismaHandle();
}

/**
 * Test-only helper that sets `ShareLink.expiresAt` (`TIMESTAMP(3)` UTC) to
 * `(now() AT TIME ZONE 'UTC') - interval '1 second'` directly in PostgreSQL for `(orgId, tokenHash)`
 * without relying on millisecond-level sleeps or the PostgreSQL server's local `TimeZone`.
 */
export async function expireShareLinkForTesting(orgId: string, tokenHash: string): Promise<void> {
  const cleanOrgId = orgId.trim();
  const cleanHash = tokenHash.trim().toLowerCase();
  if (cleanOrgId.length === 0 || cleanHash.length === 0) {
    throw new Error('orgId and tokenHash are required');
  }
  const handle = getSharedPrismaHandle();
  const result = await handle.pool.query(
    `UPDATE "ShareLink" SET "expiresAt" = (now() AT TIME ZONE 'UTC') - interval '1 second' WHERE "orgId" = $1 AND "tokenHash" = $2`,
    [cleanOrgId, cleanHash],
  );
  if (result.rowCount !== 1) {
    throw new Error(
      `Expected 1 ShareLink row updated in expireShareLinkForTesting, got ${result.rowCount ?? 0}`,
    );
  }
}

export type {
  ActionsRepository,
  ActivityRepository,
  AttackStepsRepository,
  AuditsRepository,
  EvidenceRepository,
  EvidenceRequestsRepository,
  FindingsRepository,
  ItemsRepository,
  MembersRepository,
  ReportsRepository,
  RetestItemsRepository,
  RisksRepository,
  ScansRepository,
  SeCampaignsRepository,
  TargetsRepository,
  TemplatesRepository,
  TimelineRepository,
};
export type {
  CreateActionRepoInput,
  ExternalActionOwner,
  UpdateActionRepoInput,
} from './actions.js';
export type {
  AttackStepLinkedEvidenceRecord,
  AttackStepLinkedFindingRecord,
  AttackStepMutationOptions,
  AttackStepRecord,
  CreateAttackStepRepoInput,
  UpdateAttackStepRepoInput,
} from './attack-steps.js';
export type {
  CreateSeCampaignRepoInput,
  SeCampaignApprovalEvidenceRecord,
  SeCampaignRecord,
  UpdateSeCampaignRepoInput,
  UpdateSeCampaignRepoOptions,
} from './se-campaigns.js';
export type { ListActivityFilter, RecordActivityInput } from './activity.js';
export type {
  CreateAuditRepoInput,
  CreateCommentInput,
  ListAuditsFilter,
  LoadDashboardRepoOptions,
  OverrideAuditControlRepoInput,
  UpdateAuditRepoInput,
} from './audits.js';
export type { PersistedAuditControlStatusRecord, SyncedAuditControlsState } from './_controls.js';
export type { CreateEvidenceRepoInput, UpdateEvidenceRepoInput } from './evidence.js';
export type {
  CreateEvidenceRequestRepoInput,
  EvidenceRequestAttachedEvidenceRecord,
  EvidenceRequestRecord,
  EvidenceRequestVisibilityOptions,
  ExistingEvidenceRequestSnapshot,
  UpdateEvidenceRequestRepoInput,
  UpdateEvidenceRequestRepoOptions,
} from './evidence-requests.js';
export type {
  CreateCapGuardOptions,
  CreateCapRepoInput,
  CreateFindingRepoInput,
  DecideCapGuardOptions,
  DecideCapRepoInput,
  ListCapGuardOptions,
  UpdateFindingRepoInput,
} from './findings.js';
export type { UpdateAuditItemResultInput } from './items.js';
export type { AddMemberInput, InviteAuditResponderRepoInput } from './members.js';
export type {
  CreateReportSnapshotInput,
  CreateScheduledAuditInput,
  CreateShareLinkInput,
  ListScheduledAuditsFilter,
  LoadedAuditReportSource,
  LoadedRetestItemInput,
  ReportSnapshotRecord,
  ScheduledAuditPrefillRecord,
  ScheduledAuditSummaryRecord,
  ShareLinkSummaryRecord,
  ShareLinkWithReportRecord,
} from './reports.js';
export type {
  RetestItemLinkedEvidenceRecord,
  RetestItemRecord,
  SourceFindingRetestSummaryRecord,
  UpdateRetestItemRepoInput,
} from './retest-items.js';
export type {
  CreateRiskEntryRepoInput,
  RiskEntryAssetSummaryRecord,
  RiskEntryFindingSummaryRecord,
  RiskEntryRecord,
  UpdateRiskEntryRepoInput,
} from './risks.js';
export type {
  CreateTimelineEntryRepoInput,
  TimelineEntryAttachedEvidenceRecord,
  TimelineEntryRecord,
  UpdateTimelineEntryRepoInput,
} from './timeline.js';
export type {
  CreateAssetInput,
  CreateAuditeeInput,
  CreateTargetRepoInput,
  UpdateAssetInput,
  UpdateAuditeeInput,
  UpdateTargetRepoInput,
} from './targets.js';
export type { ScanRunRecord } from './scans.js';
