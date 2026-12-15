import 'server-only';

import {
  can,
  toExternalViewerActions,
  type ActionStatus,
  type AuditParty,
  type AuditStatus,
  type ReportModel,
  type Role,
} from '@auditdeck/core';
import { getRepositories, NotFoundError } from '@auditdeck/db';

import { ForbiddenError } from '../errors';
import {
  extractStoredReportModel,
  toSnapshotSummaryDto,
  type ReportSnapshotSummaryDto,
} from './reports';

export interface ViewerPortalEvidenceDto {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly createdAt: string;
  readonly findingCode: string | null;
  readonly itemKey: string | null;
}

export interface ViewerPortalActionDto {
  readonly id: string;
  readonly auditId: string;
  readonly auditTitle: string;
  readonly title: string;
  readonly description: string | null;
  readonly ownerName: string | null;
  readonly dueDate: string;
  readonly resources: string | null;
  readonly status: ActionStatus;
  readonly linkedFindingCodes: readonly string[];
  readonly assignedToMe: boolean;
  readonly canUpdateStatus: boolean;
}

export interface ViewerPortalAuditSummaryDto {
  readonly auditId: string;
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly publishedAt: string | null;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly latestSnapshot: ReportSnapshotSummaryDto | null;
  readonly actionCount: number;
  readonly openActionCount: number;
  readonly assignedToMeCount: number;
}

export interface ViewerPortalOverviewDto {
  readonly sharedAudits: readonly ViewerPortalAuditSummaryDto[];
  readonly actions: readonly ViewerPortalActionDto[];
}

export interface ViewerPortalAuditDetailDto {
  readonly audit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
    readonly party: AuditParty;
    readonly publishedAt: string | null;
    readonly auditee: {
      readonly id: string;
      readonly name: string;
      readonly isSelf: boolean;
    };
  };
  readonly latestSnapshot: ReportSnapshotSummaryDto;
  readonly snapshots: readonly ReportSnapshotSummaryDto[];
  readonly model: ReportModel;
  readonly markdown: string;
  readonly actions: readonly ViewerPortalActionDto[];
  readonly publicEvidence: readonly ViewerPortalEvidenceDto[];
}

function assertPortalRoleAllowed(actorRole: Role): void {
  if (actorRole === 'AUDITEE_RESPONDER') {
    throw new ForbiddenError();
  }
}

/**
 * Loads the Client (`VIEWER`) Portal overview for `orgId` (`SPEC §2`, `§9.12`, `FR-62` & `PLAN 6.4`):
 * - For `VIEWER`: strictly returns only `PUBLISHED` / `CLOSED` audits explicitly shared with `actorUserId`.
 * - For internal audit team roles (`OWNER`, `LEAD_AUDITOR`, `AUDITOR`): returns `PUBLISHED` / `CLOSED`
 *   audits they have `report.view` access to so internal team members can also preview `/portal`.
 */
export async function getViewerPortalOverviewForOrg(options: {
  readonly orgId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<ViewerPortalOverviewDto> {
  assertPortalRoleAllowed(options.actorRole);
  const repos = getRepositories();

  const candidateAudits =
    options.actorRole === 'VIEWER'
      ? await repos.audits.list(options.orgId, {
          sharedViewerUserId: options.actorUserId,
        })
      : await repos.audits.list(options.orgId, {
          ...(options.actorRole === 'AUDITOR' ? { assigneeUserId: options.actorUserId } : {}),
        });

  const publishedAudits = candidateAudits.filter(
    (audit) => audit.status === 'PUBLISHED' || audit.status === 'CLOSED',
  );

  const perAuditData = await Promise.all(
    publishedAudits.map(async (audit) => {
      const [snapshots, actionRows] = await Promise.all([
        repos.reports.listByAudit(options.orgId, audit.id),
        repos.actions.listByAudit(options.orgId, audit.id),
      ]);
      return {
        audit,
        snapshots,
        actionRows,
      };
    }),
  );

  const sharedAudits: ViewerPortalAuditSummaryDto[] = [];
  const allActions: ViewerPortalActionDto[] = [];

  for (const { audit, snapshots, actionRows } of perAuditData) {
    const latestRow = snapshots[0] ?? null;
    if (!latestRow) {
      continue;
    }

    const isSharedWithViewer = audit.sharedWithViewerIds.includes(options.actorUserId);
    const isAssignedToAudit = options.actorRole !== 'VIEWER';
    const visibleActions =
      options.actorRole === 'VIEWER' ? toExternalViewerActions(actionRows) : actionRows;

    const mappedActions: ViewerPortalActionDto[] = visibleActions.map((action) => {
      const assignedToMe = action.ownerUserId === options.actorUserId;
      const canUpdateStatus =
        audit.status !== 'ARCHIVED' &&
        can(options.actorRole, 'action.updateStatus', {
          isAssignedToAudit,
          isSharedWithViewer,
          isAssignedToAction: assignedToMe,
          auditStatus: audit.status,
          isPublished: true,
        });

      return {
        id: action.id,
        auditId: audit.id,
        auditTitle: audit.title,
        title: action.title,
        description: action.description,
        ownerName: action.ownerName,
        dueDate: action.dueDate.toISOString(),
        resources: action.resources,
        status: action.status,
        linkedFindingCodes: [...action.linkedFindingCodes],
        assignedToMe,
        canUpdateStatus,
      };
    });

    allActions.push(...mappedActions);

    sharedAudits.push({
      auditId: audit.id,
      title: audit.title,
      status: audit.status,
      party: audit.party,
      publishedAt: audit.publishedAt ? audit.publishedAt.toISOString() : null,
      auditee: {
        id: audit.auditee.id,
        name: audit.auditee.name,
        isSelf: audit.auditee.isSelf,
      },
      latestSnapshot: toSnapshotSummaryDto(latestRow),
      actionCount: mappedActions.length,
      openActionCount: mappedActions.filter((a) => a.status !== 'DONE').length,
      assignedToMeCount: mappedActions.filter((a) => a.assignedToMe).length,
    });
  }

  allActions.sort((a, b) => a.dueDate.localeCompare(b.dueDate) || a.id.localeCompare(b.id));

  return {
    sharedAudits,
    actions: allActions,
  };
}

/**
 * Loads a single shared published audit for the Client (`VIEWER`) Portal (`GET /api/v1/portal/audits/:id`
 * and `/portal/audits/[id]`).
 *
 * Returns `404 NotFoundError` whenever the audit is in `DRAFT` / `IN_PROGRESS` / `IN_REVIEW` / `ARCHIVED`,
 * is not shared with the acting `VIEWER`, has no published snapshot, or belongs to another org
 * (`PLAN 6.4 Verify: "viewer cannot see draft audit (404)"`).
 */
export async function getViewerPortalAuditDetailForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<ViewerPortalAuditDetailDto> {
  const repos = getRepositories();
  // Org-scoped load first so cross-org IDs always return 404 NOT_FOUND across all roles (NFR-2)
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponder = auditRow.responders.some((r) => r.user.id === options.actorUserId);
    if (!isResponder) {
      throw new NotFoundError('Audit not found');
    }
    throw new ForbiddenError();
  }

  const isPublished = auditRow.status === 'PUBLISHED' || auditRow.status === 'CLOSED';
  const isSharedWithViewer = auditRow.sharedWithViewerIds.includes(options.actorUserId);
  const isAssignedToAudit = auditRow.assignees.some((a) => a.user.id === options.actorUserId);

  if (options.actorRole === 'VIEWER') {
    if (!isPublished || !isSharedWithViewer) {
      throw new NotFoundError('Audit not found');
    }
  } else {
    if (
      !can(options.actorRole, 'report.view', {
        isAssignedToAudit,
        auditStatus: auditRow.status,
        isPublished,
      })
    ) {
      throw new ForbiddenError();
    }
    if (!isPublished) {
      throw new NotFoundError('Published report not found');
    }
  }

  const [snapshotRows, actionRows, publicEvidenceRows] = await Promise.all([
    repos.reports.listByAudit(options.orgId, auditRow.id),
    repos.actions.listByAudit(options.orgId, auditRow.id),
    repos.evidence.listByAudit(options.orgId, auditRow.id, { includeInternal: false }),
  ]);

  const latestRow = snapshotRows[0];
  if (!latestRow) {
    throw new NotFoundError('Published report snapshot not found');
  }

  const model = extractStoredReportModel(latestRow);
  const visibleActions =
    options.actorRole === 'VIEWER' ? toExternalViewerActions(actionRows) : actionRows;
  const actions: ViewerPortalActionDto[] = visibleActions.map((action) => {
    const assignedToMe = action.ownerUserId === options.actorUserId;
    const canUpdateStatus =
      auditRow.status !== 'ARCHIVED' &&
      can(options.actorRole, 'action.updateStatus', {
        isAssignedToAudit,
        isSharedWithViewer,
        isAssignedToAction: assignedToMe,
        auditStatus: auditRow.status,
        isPublished: true,
      });

    return {
      id: action.id,
      auditId: auditRow.id,
      auditTitle: auditRow.title,
      title: action.title,
      description: action.description,
      ownerName: action.ownerName,
      dueDate: action.dueDate.toISOString(),
      resources: action.resources,
      status: action.status,
      linkedFindingCodes: [...action.linkedFindingCodes],
      assignedToMe,
      canUpdateStatus,
    };
  });

  // Defense in depth: never expose `internalOnly === true` evidence or evidence on an `internalOnly` finding (SPEC §2, §11 #6)
  const publicEvidence: ViewerPortalEvidenceDto[] = publicEvidenceRows
    .filter((ev) => !ev.internalOnly && ev.finding?.internalOnly !== true)
    .map((ev) => ({
      id: ev.id,
      fileName: ev.fileName,
      contentType: ev.contentType,
      size: ev.size,
      createdAt: ev.createdAt.toISOString(),
      findingCode: ev.finding?.code ?? null,
      itemKey: ev.auditItem?.itemKey ?? null,
    }));

  return {
    audit: {
      id: auditRow.id,
      title: auditRow.title,
      status: auditRow.status,
      party: auditRow.party,
      publishedAt: auditRow.publishedAt ? auditRow.publishedAt.toISOString() : null,
      auditee: {
        id: auditRow.auditee.id,
        name: auditRow.auditee.name,
        isSelf: auditRow.auditee.isSelf,
      },
    },
    latestSnapshot: toSnapshotSummaryDto(latestRow),
    snapshots: snapshotRows.map(toSnapshotSummaryDto),
    model,
    markdown: latestRow.markdown,
    actions,
    publicEvidence,
  };
}

export async function getViewerPortalAuditDetailOrNullForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<ViewerPortalAuditDetailDto | null> {
  try {
    return await getViewerPortalAuditDetailForOrg(options);
  } catch (err) {
    if (err instanceof NotFoundError || err instanceof ForbiddenError) {
      return null;
    }
    throw err;
  }
}
