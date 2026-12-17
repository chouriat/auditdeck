import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  computeCapDeadlineInfo,
  doesProfileIncludeAuditeeResponses,
  evaluateCapSubmissionEligibility,
  summarizeCorrectiveActionPlans,
  type CapDeadlineInfo,
  type CapDecision,
  type CorrectiveActionPlanSummary,
  type CreateCorrectiveActionPlanInput,
  type DecideCorrectiveActionPlanInput,
  type FindingClassification,
  type FindingStatus,
  type PermissionContext,
  type RiskLevel,
  type Role,
} from '@auditdeck/core';
import { getRepositories, NotFoundError } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { type AuditActionDto } from './actions';
import { resolveProfileForAuditRow } from './audits';
import { ensureSystemCatalogSeeded } from './templates';

export interface CorrectiveActionPlanDto {
  readonly id: string;
  readonly orgId: string;
  readonly findingId: string;
  readonly auditId: string;
  readonly findingCode: string;
  readonly findingTitle: string;
  readonly findingRiskLevel: RiskLevel;
  readonly findingRiskScore: number;
  readonly findingClassification: FindingClassification | null;
  readonly findingStatus: FindingStatus;
  readonly submittedBy: {
    readonly id: string;
    readonly name: string;
  };
  readonly plannedAction: string;
  readonly ownerName: string;
  readonly targetDate: string;
  readonly comment: string | null;
  readonly decision: CapDecision;
  readonly decisionComment: string | null;
  readonly decidedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly createdAt: string;
}

export interface FindingCorrectiveActionPlansListDto {
  readonly findingId: string;
  readonly correctiveActionPlans: readonly CorrectiveActionPlanDto[];
}

export interface AuditCorrectiveActionPlansListDto {
  readonly auditId: string;
  readonly deadline: CapDeadlineInfo;
  readonly summary: CorrectiveActionPlanSummary;
  readonly correctiveActionPlans: readonly CorrectiveActionPlanDto[];
}

export interface DecideCorrectiveActionPlanDto {
  readonly correctiveActionPlan: CorrectiveActionPlanDto;
  readonly createdAction: AuditActionDto | null;
}

type CapRepoRow = Awaited<
  ReturnType<ReturnType<typeof getRepositories>['findings']['getCorrectiveActionPlanById']>
>;

type DecidedCapActionRow = NonNullable<
  Awaited<
    ReturnType<ReturnType<typeof getRepositories>['findings']['decideCorrectiveActionPlan']>
  >['createdAction']
>;

export function toCorrectiveActionPlanDto(row: CapRepoRow): CorrectiveActionPlanDto {
  return {
    id: row.id,
    orgId: row.orgId,
    findingId: row.findingId,
    auditId: row.finding.auditId,
    findingCode: row.finding.code,
    findingTitle: row.finding.title,
    findingRiskLevel: row.finding.riskLevel,
    findingRiskScore: row.finding.riskScore,
    findingClassification: row.finding.classification,
    findingStatus: row.finding.status,
    submittedBy: {
      id: row.submittedBy.id,
      name: row.submittedBy.name,
    },
    plannedAction: row.plannedAction,
    ownerName: row.ownerName,
    targetDate: row.targetDate.toISOString(),
    comment: row.comment,
    decision: row.decision,
    decisionComment: row.decisionComment,
    decidedBy: row.decidedBy
      ? {
          id: row.decidedBy.id,
          name: row.decidedBy.name,
        }
      : null,
    createdAt: row.createdAt.toISOString(),
  };
}

function toCreatedCapActionDto(row: DecidedCapActionRow): AuditActionDto {
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    title: row.title,
    description: row.description,
    ownerUserId: row.ownerUserId,
    ownerUser: row.ownerUser
      ? {
          id: row.ownerUser.id,
          name: row.ownerUser.name,
        }
      : null,
    ownerExternal: row.ownerExternal
      ? {
          name: row.ownerExternal.name,
          ...(row.ownerExternal.email ? { email: row.ownerExternal.email } : {}),
        }
      : null,
    ownerName: row.ownerName,
    dueDate: row.dueDate.toISOString(),
    resources: row.resources,
    status: row.status,
    linkedFindingIds: [...row.linkedFindingIds],
    linkedFindingCodes: [...row.linkedFindingCodes],
    linkedFindings: row.linkedFindings.map((finding) => ({
      id: finding.id,
      code: finding.code,
      title: finding.title,
      riskLevel: finding.riskLevel,
      riskScore: finding.riskScore,
      status: finding.status,
    })),
    createdAt: row.createdAt.toISOString(),
  };
}

export async function resolveFindingCapsPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly findingId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  // Org-scoped load first so cross-tenant finding IDs always return 404 NOT_FOUND (NFR-2)
  const findingRow = await repos.findings.getById(options.orgId, options.findingId);
  const auditRow = await repos.audits.getById(options.orgId, findingRow.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit || !findingRow.sharedWithAuditee || findingRow.internalOnly) {
      throw new NotFoundError('Finding not found');
    }
    return {
      isResponderOnAudit: true,
      sharedWithAuditee: true,
      internalOnly: false,
    };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return {
    isAssignedToAudit,
    sharedWithAuditee: findingRow.sharedWithAuditee,
    internalOnly: findingRow.internalOnly,
  };
}

export async function resolveAuditCapsPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    return {
      isResponderOnAudit: true,
      sharedWithAuditee: true,
      internalOnly: false,
    };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function resolveCapDecisionPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly capId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    await repos.findings.getCorrectiveActionPlanById(options.orgId, options.capId, {
      responderUserId: options.actorUserId,
    });
    return {
      isResponderOnAudit: true,
      sharedWithAuditee: true,
      internalOnly: false,
    };
  }

  const capRow = await repos.findings.getCorrectiveActionPlanById(options.orgId, options.capId);
  const auditRow = await repos.audits.getById(options.orgId, capRow.finding.auditId);
  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function listFindingCorrectiveActionPlansForOrg(options: {
  readonly orgId: string;
  readonly findingId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<FindingCorrectiveActionPlansListDto> {
  const permCtx = await resolveFindingCapsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'cap.view', permCtx)) {
    throw new ForbiddenError();
  }

  const rows = await getRepositories().findings.listCorrectiveActionPlansByFinding(
    options.orgId,
    options.findingId,
    options.actorRole === 'AUDITEE_RESPONDER'
      ? { responderUserId: options.actorUserId }
      : undefined,
  );

  return {
    findingId: options.findingId,
    correctiveActionPlans: rows.map(toCorrectiveActionPlanDto),
  };
}

export async function listAuditCorrectiveActionPlansForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditCorrectiveActionPlansListDto> {
  await ensureSystemCatalogSeeded();
  const permCtx = await resolveAuditCapsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'cap.view', permCtx)) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const isResponder = options.actorRole === 'AUDITEE_RESPONDER';

  const [capRows, findingRows] = await Promise.all([
    repos.findings.listCorrectiveActionPlansByAudit(
      options.orgId,
      auditRow.id,
      isResponder ? { responderUserId: options.actorUserId } : undefined,
    ),
    repos.findings.listByAudit(options.orgId, auditRow.id, {
      responderMode: isResponder,
    }),
  ]);

  const deadline = computeCapDeadlineInfo({
    publishedAt: auditRow.publishedAt,
    partyDetails: auditRow.partyDetails,
  });
  const summary = summarizeCorrectiveActionPlans({
    findings: findingRows,
    caps: capRows,
  });

  return {
    auditId: auditRow.id,
    deadline,
    summary,
    correctiveActionPlans: capRows.map(toCorrectiveActionPlanDto),
  };
}

export async function createFindingCorrectiveActionPlanForOrg(options: {
  readonly orgId: string;
  readonly findingId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateCorrectiveActionPlanInput;
}): Promise<{ readonly correctiveActionPlan: CorrectiveActionPlanDto }> {
  await ensureSystemCatalogSeeded();
  const permCtx = await resolveFindingCapsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'cap.create', permCtx)) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  const isResponder = options.actorRole === 'AUDITEE_RESPONDER';
  const findingRow = await repos.findings.getById(options.orgId, options.findingId, {
    responderMode: isResponder,
  });
  const auditRow = await repos.audits.getById(options.orgId, findingRow.auditId);
  const profile = resolveProfileForAuditRow(auditRow);

  const existingCaps = await repos.findings.listCorrectiveActionPlansByFinding(
    options.orgId,
    findingRow.id,
    isResponder ? { responderUserId: options.actorUserId } : undefined,
  );

  const eligibility = evaluateCapSubmissionEligibility({
    profile,
    auditStatus: auditRow.status,
    finding: {
      sharedWithAuditee: findingRow.sharedWithAuditee,
      internalOnly: findingRow.internalOnly,
    },
    existingDecisions: existingCaps.map((cap) => cap.decision),
  });

  if (!eligibility.allowed) {
    if (eligibility.reasonCode === 'MODULE_DISABLED') {
      throw new ApiError({
        code: 'VALIDATION_ERROR',
        status: 422,
        message:
          eligibility.message ?? 'Corrective action plans are not enabled for this audit profile.',
      });
    }
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: eligibility.message ?? 'Cannot submit a corrective action plan for this finding.',
    });
  }

  const created = await repos.findings.createCorrectiveActionPlan(
    options.orgId,
    findingRow.id,
    {
      submittedById: options.actorUserId,
      plannedAction: options.input.plannedAction,
      ownerName: options.input.ownerName,
      targetDate: new Date(options.input.targetDate),
      comment: options.input.comment ?? null,
    },
    {
      ...(isResponder ? { responderUserId: options.actorUserId } : {}),
      requireSharedPublicFinding: true,
      disallowClosedOrArchived: true,
      disallowDuplicateActiveCap: true,
    },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.CAP_SUBMITTED,
    entityType: ActivityEntityType.CORRECTIVE_ACTION_PLAN,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      findingId: findingRow.id,
      findingCode: findingRow.code,
      ownerName: created.ownerName,
    },
  });

  return {
    correctiveActionPlan: toCorrectiveActionPlanDto(created),
  };
}

export async function decideCorrectiveActionPlanForOrg(options: {
  readonly orgId: string;
  readonly capId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: DecideCorrectiveActionPlanInput;
}): Promise<DecideCorrectiveActionPlanDto> {
  await ensureSystemCatalogSeeded();
  const permCtx = await resolveCapDecisionPermissionContextForOrg(options);
  if (!can(options.actorRole, 'cap.decide', permCtx)) {
    throw new ForbiddenError();
  }

  const repos = getRepositories();
  const existing = await repos.findings.getCorrectiveActionPlanById(options.orgId, options.capId);
  const auditRow = await repos.audits.getById(options.orgId, existing.finding.auditId);
  const profile = resolveProfileForAuditRow(auditRow);

  if (!doesProfileIncludeAuditeeResponses(profile)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Corrective action plans are not enabled for this audit profile',
    });
  }

  const { correctiveActionPlan, createdAction } = await repos.findings.decideCorrectiveActionPlan(
    options.orgId,
    existing.id,
    {
      decidedById: options.actorUserId,
      decision: options.input.decision,
      decisionComment: options.input.decisionComment ?? null,
    },
    {
      disallowClosedOrArchived: true,
    },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.CAP_DECIDED,
    entityType: ActivityEntityType.CORRECTIVE_ACTION_PLAN,
    entityId: correctiveActionPlan.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      findingId: correctiveActionPlan.findingId,
      findingCode: correctiveActionPlan.finding.code,
      decision: correctiveActionPlan.decision,
      ...(createdAction ? { actionId: createdAction.id } : {}),
    },
  });

  if (createdAction) {
    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actorUserId,
      action: ActivityAction.ACTION_CREATED,
      entityType: ActivityEntityType.ACTION,
      entityId: createdAction.id,
      clientIp: options.clientIp,
      meta: {
        auditId: createdAction.auditId,
        title: createdAction.title,
        linkedFindingCodes: createdAction.linkedFindingCodes,
        sourceCapId: correctiveActionPlan.id,
      },
    });
  }

  return {
    correctiveActionPlan: toCorrectiveActionPlanDto(correctiveActionPlan),
    createdAction: createdAction ? toCreatedCapActionDto(createdAction) : null,
  };
}
