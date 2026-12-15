import {
  disconnectSharedPrismaHandle,
  getSharedPrismaHandle,
  onSharedPrismaReset,
} from '../client.js';
import { type PrismaClient } from '../generated/prisma/client.js';
import { createActionsRepository, type ActionsRepository } from './actions.js';
import { createActivityRepository, type ActivityRepository } from './activity.js';
import { createAuditsRepository, type AuditsRepository } from './audits.js';
import { createEvidenceRepository, type EvidenceRepository } from './evidence.js';
import { createFindingsRepository, type FindingsRepository } from './findings.js';
import { createItemsRepository, type ItemsRepository } from './items.js';
import { createMembersRepository, type MembersRepository } from './members.js';
import { createReportsRepository, type ReportsRepository } from './reports.js';
import { createTargetsRepository, type TargetsRepository } from './targets.js';
import { createTemplatesRepository, type TemplatesRepository } from './templates.js';

export interface Repositories {
  readonly targets: TargetsRepository;
  readonly templates: TemplatesRepository;
  readonly audits: AuditsRepository;
  readonly items: ItemsRepository;
  readonly findings: FindingsRepository;
  readonly actions: ActionsRepository;
  readonly evidence: EvidenceRepository;
  readonly reports: ReportsRepository;
  readonly members: MembersRepository;
  readonly activity: ActivityRepository;
}

/**
 * Internal builder binding all 10 `orgId`-first aggregate repositories to a `PrismaClient`.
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
    reports: createReportsRepository(db),
    members: createMembersRepository(db),
    activity: createActivityRepository(db),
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

export type {
  ActionsRepository,
  ActivityRepository,
  AuditsRepository,
  EvidenceRepository,
  FindingsRepository,
  ItemsRepository,
  MembersRepository,
  ReportsRepository,
  TargetsRepository,
  TemplatesRepository,
};
export type {
  CreateActionRepoInput,
  ExternalActionOwner,
  UpdateActionRepoInput,
} from './actions.js';
export type { ListActivityFilter, RecordActivityInput } from './activity.js';
export type {
  CreateAuditRepoInput,
  CreateCommentInput,
  ListAuditsFilter,
  UpdateAuditRepoInput,
} from './audits.js';
export type { CreateEvidenceRepoInput, UpdateEvidenceRepoInput } from './evidence.js';
export type { CreateFindingRepoInput, UpdateFindingRepoInput } from './findings.js';
export type { UpdateAuditItemResultInput } from './items.js';
export type { AddMemberInput } from './members.js';
export type {
  CreateReportSnapshotInput,
  CreateScheduledAuditInput,
  CreateShareLinkInput,
  ListScheduledAuditsFilter,
  LoadedAuditReportSource,
  ReportSnapshotRecord,
  ScheduledAuditPrefillRecord,
  ScheduledAuditSummaryRecord,
  ShareLinkSummaryRecord,
  ShareLinkWithReportRecord,
} from './reports.js';
export type {
  CreateAssetInput,
  CreateAuditeeInput,
  CreateTargetRepoInput,
  UpdateAssetInput,
  UpdateAuditeeInput,
  UpdateTargetRepoInput,
} from './targets.js';
