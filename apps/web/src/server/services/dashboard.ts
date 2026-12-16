import 'server-only';

import {
  buildDashboardSummary,
  can,
  type DashboardQuery,
  type DashboardSummary,
  type Role,
} from '@auditdeck/core';
import { getAuditProfiles, getRepositories } from '@auditdeck/db';

import { ForbiddenError } from '../errors';
import { toScheduledAuditDto } from './follow-ups';

export async function getDashboardForOrg(options: {
  readonly orgId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly query?: DashboardQuery | undefined;
  readonly now?: Date | undefined;
}): Promise<DashboardSummary> {
  if (!can(options.actorRole, 'dashboard.view')) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  const assigneeScope =
    options.actorRole === 'AUDITOR' ? { assigneeUserId: options.actorUserId } : undefined;

  const [profilesConfig, dashboardRepoData, scheduledRows] = await Promise.all([
    Promise.resolve(getAuditProfiles()),
    repos.audits.loadDashboardData(options.orgId, assigneeScope),
    repos.reports.listScheduledAudits(options.orgId, {
      pendingOnly: true,
      ...(assigneeScope ?? {}),
    }),
  ]);

  const followUps = scheduledRows.map((row) => {
    const dto = toScheduledAuditDto(row);
    return {
      id: dto.id,
      kind: dto.kind,
      dueDate: dto.dueDate,
      target: dto.target,
      targets: dto.targets,
      sourceAudit: dto.sourceAudit
        ? {
            id: dto.sourceAudit.id,
            title: dto.sourceAudit.title,
            status: dto.sourceAudit.status,
            party: dto.sourceAudit.party,
            objectives: dto.sourceAudit.objectives,
          }
        : null,
      createdAuditId: dto.createdAuditId,
      isPending: dto.createdAudit === null,
    };
  });

  return buildDashboardSummary(
    {
      profilesConfig,
      audits: dashboardRepoData.audits.map((row) => ({
        id: row.id,
        title: row.title,
        status: row.status,
        party: row.party,
        objectives: row.objectives,
        partyDetails: row.partyDetails,
        objectiveDetails: row.objectiveDetails,
        auditee: {
          id: row.auditee.id,
          name: row.auditee.name,
          isSelf: row.auditee.isSelf,
        },
        lead: {
          id: row.lead.id,
          name: row.lead.name,
        },
        targets: row.targets.map((entry) => ({
          id: entry.target.id,
          name: entry.target.name,
          type: entry.target.type,
          environment: entry.target.environment,
        })),
        itemCount: row._count.items,
        createdAt: row.createdAt,
      })),
      findings: dashboardRepoData.findings,
      actions: dashboardRepoData.actions,
      followUps,
      correctiveActionPlans: dashboardRepoData.correctiveActionPlans,
    },
    {
      filter: options.query,
      now: options.now,
    },
  );
}
