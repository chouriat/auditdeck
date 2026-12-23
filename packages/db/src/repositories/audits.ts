import {
  AuditObjectiveSchema,
  AuditPartySchema,
  AuditStatusSchema,
  AUDITOR_EXECUTION_ROLES,
  ControlStatusSchema,
  deriveControlStatus,
  generateAuditItems,
  isAuditChecklistEditable,
  LEAD_ONLY_ROLES,
  TemplateContentSchema,
  type AuditObjective,
  type AuditParty,
  type AuditStatus,
  type ControlStatus,
  type EventTrigger,
  type GeneratedAuditItem,
  type PublishGateData,
  type ScheduledAuditKind,
  type TargetType,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  syncAuditControlStatusesTx,
  type PersistedAuditControlStatusRecord,
  type SyncedAuditControlsState,
} from './_controls.js';
import {
  assertOrgExists,
  dedupeTrimmedIds,
  requireAuditeeInOrg,
  requireAuditInOrg,
  requireFindingsInAudit,
  requireId,
  requireItemsInAudit,
  requireMemberUserInOrg,
  requireMemberUsersInOrg,
  requireOrgId,
  requireVisibleFrameworks,
  toInputJson,
} from './_guards.js';
import {
  applyRetestOutcomesOnPublishTx,
  parseRetestSourceSnapshot,
  seedRetestItemsFromScheduleTx,
} from './_retest.js';

export interface CreateAuditRepoInput {
  readonly auditeeId: string;
  readonly title: string;
  readonly leadId: string;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly partyDetails?: unknown;
  readonly objectiveDetails?: unknown;
  readonly scope?: unknown;
  readonly authorization?: unknown;
  readonly methodology?: string | null;
  readonly toolsUsed?: readonly string[];
  readonly targetIds: readonly string[];
  readonly templateVersionIds: readonly string[];
  readonly frameworkIds?: readonly string[];
  readonly frameworkKeys?: readonly string[];
  readonly assigneeIds?: readonly string[];
  readonly responderIds?: readonly string[];
  readonly verifyEvidenceIds?: readonly string[];
  readonly initialItems?: readonly GeneratedAuditItem[];
  readonly generateItemsFromTemplates?: {
    readonly trigger?: EventTrigger | undefined;
  };
  readonly scheduledAuditId?: string | undefined;
}

export interface UpdateAuditRepoInput {
  readonly title?: string;
  readonly status?: AuditStatus;
  readonly leadId?: string;
  readonly party?: AuditParty;
  readonly objectives?: readonly AuditObjective[];
  readonly partyDetails?: unknown;
  readonly objectiveDetails?: unknown;
  readonly opinion?: unknown;
  readonly scope?: unknown;
  readonly authorization?: unknown;
  readonly methodology?: string | null;
  readonly toolsUsed?: readonly string[];
  readonly assigneeIds?: readonly string[];
  readonly frameworkKeys?: readonly string[];
  readonly startedAt?: Date | null;
  readonly publishedAt?: Date | null;
  readonly closedAt?: Date | null;
  /** Audit Summary narrative (FR-82). Setting it without `summaryOverviewIsAiDraft` marks it human-written. */
  readonly summaryOverview?: string | null;
  readonly summaryOverviewIsAiDraft?: boolean;
}

export interface OverrideAuditControlRepoInput {
  readonly overrideStatus: ControlStatus | null;
  readonly overrideJustification?: string | null;
  readonly overriddenById: string;
}

export interface ListAuditsFilter {
  readonly status?: AuditStatus;
  readonly party?: AuditParty;
  readonly objective?: AuditObjective;
  readonly auditeeId?: string;
  readonly q?: string;
  readonly assigneeUserId?: string;
  readonly responderUserId?: string;
  readonly sharedViewerUserId?: string;
}

export interface LoadDashboardRepoOptions {
  readonly assigneeUserId?: string;
}

export interface CreateCommentInput {
  readonly authorId: string;
  readonly body: string;
  readonly auditItemId?: string | null;
  readonly findingId?: string | null;
}

const AUDIT_DETAIL_INCLUDE = {
  auditee: true,
  lead: {
    select: {
      id: true,
      name: true,
      email: true,
    },
  },
  targets: {
    include: {
      target: true,
    },
  },
  templates: {
    orderBy: { sortOrder: 'asc' },
    include: {
      templateVersion: {
        include: {
          template: true,
        },
      },
    },
  },
  assignees: {
    include: {
      user: {
        select: {
          id: true,
          name: true,
          email: true,
        },
      },
    },
  },
  responders: {
    include: {
      user: {
        select: {
          id: true,
          name: true,
          email: true,
        },
      },
    },
  },
  frameworks: {
    include: {
      framework: true,
    },
  },
  spawnedFromSchedules: {
    orderBy: { createdAt: 'asc' },
    include: {
      sourceAudit: {
        select: {
          id: true,
          title: true,
          deletedAt: true,
          items: {
            where: {
              result: 'FAIL',
            },
            orderBy: { sortOrder: 'asc' },
            select: {
              itemKey: true,
              areaKey: true,
              templateKey: true,
              title: true,
              isCustom: true,
            },
          },
        },
      },
    },
  },
  _count: {
    select: {
      items: true,
      findings: true,
      actions: true,
    },
  },
} as const;

type PrismaTxClient = Parameters<Parameters<PrismaClient['$transaction']>[0]>[0];
type PrismaClientOrTx = PrismaClient | PrismaTxClient;

async function validateAndReplaceAssigneesTx(
  tx: PrismaClientOrTx,
  cleanOrgId: string,
  auditId: string,
  userIds: readonly string[],
): Promise<void> {
  const validUserIds = await requireMemberUsersInOrg(tx, cleanOrgId, userIds, 'assigneeIds');
  if (validUserIds.length > 0) {
    const memberships = await tx.membership.findMany({
      where: {
        orgId: cleanOrgId,
        userId: { in: [...validUserIds] },
      },
      select: {
        userId: true,
        role: true,
      },
    });
    const nonAuditor = memberships.find((m) => !AUDITOR_EXECUTION_ROLES.includes(m.role));
    if (nonAuditor) {
      const msg =
        'Only internal audit team members (Owner, Lead Auditor, or Auditor) can be assigned to an audit';
      throw new RepositoryValidationError(msg, {
        assigneeIds: msg,
      });
    }
  }

  await tx.auditAssignee.deleteMany({ where: { auditId } });
  if (validUserIds.length > 0) {
    await tx.auditAssignee.createMany({
      data: validUserIds.map((userId) => ({ auditId, userId })),
    });
  }
}

async function resolveFrameworkIdsByKeysTx(
  tx: PrismaClientOrTx,
  cleanOrgId: string,
  rawFrameworkKeys: readonly string[],
): Promise<readonly string[]> {
  const uniqueFrameworkKeys = [
    ...new Set(rawFrameworkKeys.map((k) => k.trim()).filter((k) => k.length > 0)),
  ];
  if (uniqueFrameworkKeys.length === 0) {
    return [];
  }

  const visibleFrameworks = await tx.framework.findMany({
    where: {
      key: { in: uniqueFrameworkKeys },
      OR: [{ orgId: null }, { orgId: cleanOrgId }],
    },
    select: {
      id: true,
      key: true,
      orgId: true,
      version: true,
    },
    orderBy: [{ version: 'desc' }],
  });

  const resolvedIds: string[] = [];
  for (const fwKey of uniqueFrameworkKeys) {
    const candidates = visibleFrameworks.filter((fw) => fw.key === fwKey);
    const chosen =
      candidates.find((fw) => fw.orgId === cleanOrgId) ??
      candidates.find((fw) => fw.orgId === null);
    if (!chosen) {
      throw new RepositoryValidationError(`Unknown compliance framework "${fwKey}"`, {
        frameworks: `Unknown compliance framework "${fwKey}"`,
      });
    }
    resolvedIds.push(chosen.id);
  }
  return resolvedIds;
}

function extractGuidanceControlRefs(guidance: unknown): readonly string[] {
  if (typeof guidance !== 'object' || guidance === null || Array.isArray(guidance)) {
    return [];
  }
  const controls = (guidance as Record<string, unknown>)['controls'];
  if (!Array.isArray(controls)) {
    return [];
  }
  return controls.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0);
}

async function loadPublishGateDataTx(
  tx: PrismaClientOrTx,
  cleanOrgId: string,
  auditId: string,
): Promise<PublishGateData> {
  const [itemRows, findingRows, auditFrameworks, controlRows, riskRows, seRows, retestRows] =
    await Promise.all([
      tx.auditItem.findMany({
        where: {
          auditId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        select: {
          itemKey: true,
          result: true,
          guidance: true,
        },
        orderBy: [{ sortOrder: 'asc' }, { id: 'asc' }],
      }),
      tx.finding.findMany({
        where: {
          orgId: cleanOrgId,
          auditId,
        },
        select: {
          id: true,
          code: true,
          title: true,
          likelihood: true,
          impact: true,
          riskLevel: true,
          status: true,
          manuallyVerified: true,
          cvssVector: true,
          classification: true,
          remediation: true,
          remediationIsAiDraft: true,
          stepsToReproduce: true,
          proofRequest: true,
          proofResponse: true,
          _count: {
            select: {
              evidence: true,
            },
          },
        },
        orderBy: [{ code: 'asc' }],
      }),
      tx.auditFramework.findMany({
        where: {
          auditId,
          audit: {
            orgId: cleanOrgId,
            deletedAt: null,
          },
        },
        include: {
          framework: {
            include: {
              controls: {
                orderBy: { controlId: 'asc' },
              },
            },
          },
        },
        orderBy: [{ frameworkId: 'asc' }],
      }),
      tx.auditControlStatus.findMany({
        where: {
          orgId: cleanOrgId,
          auditId,
        },
        include: {
          frameworkControl: {
            select: {
              controlId: true,
              framework: {
                select: {
                  key: true,
                },
              },
            },
          },
        },
        orderBy: [{ id: 'asc' }],
      }),
      tx.riskEntry.findMany({
        where: {
          orgId: cleanOrgId,
          auditId,
        },
        select: {
          id: true,
          code: true,
          title: true,
          residualLikelihood: true,
          residualImpact: true,
          treatment: true,
          acceptedById: true,
          acceptedByExternal: true,
          acceptedAt: true,
          status: true,
        },
        orderBy: [{ code: 'asc' }],
      }),
      tx.socialEngineeringCampaign.findMany({
        where: {
          orgId: cleanOrgId,
          auditId,
        },
        select: {
          id: true,
          type: true,
          approval: true,
        },
        orderBy: [{ id: 'asc' }],
      }),
      tx.retestItem.findMany({
        where: {
          orgId: cleanOrgId,
          auditId,
        },
        select: {
          id: true,
          sourceSnapshot: true,
          outcome: true,
        },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      }),
    ]);

  const acceptedByIds = [
    ...new Set(
      riskRows
        .map((row) => row.acceptedById)
        .filter((val): val is string => typeof val === 'string' && val.length > 0),
    ),
  ];

  const roleByUserId = new Map<
    string,
    'OWNER' | 'LEAD_AUDITOR' | 'AUDITOR' | 'VIEWER' | 'AUDITEE_RESPONDER'
  >();
  if (acceptedByIds.length > 0) {
    const memberships = await tx.membership.findMany({
      where: {
        orgId: cleanOrgId,
        userId: { in: acceptedByIds },
      },
      select: {
        userId: true,
        role: true,
      },
    });
    for (const m of memberships) {
      roleByUserId.set(m.userId, m.role);
    }
  }

  const itemControlsByKey = new Map<string, readonly string[]>();
  for (const item of itemRows) {
    itemControlsByKey.set(item.itemKey, extractGuidanceControlRefs(item.guidance));
  }

  const persistedControlById = new Map(
    controlRows.map((row) => [row.frameworkControlId, row] as const),
  );
  const emittedControlIds = new Set<string>();
  const mergedControlStatuses: Array<{
    readonly frameworkControlId: string;
    readonly controlRef: string;
    readonly derivedStatus: (typeof controlRows)[number]['derivedStatus'];
    readonly overrideStatus: (typeof controlRows)[number]['overrideStatus'];
    readonly overrideJustification: string | null;
  }> = [];

  for (const af of auditFrameworks) {
    for (const ctrl of af.framework.controls) {
      emittedControlIds.add(ctrl.id);
      const controlRef = `${af.framework.key}/${ctrl.controlId}`;
      const mappedItems = itemRows.filter((item) =>
        (itemControlsByKey.get(item.itemKey) ?? []).includes(controlRef),
      );
      const liveDerived = deriveControlStatus(mappedItems.map((i) => ({ result: i.result })));
      const persisted = persistedControlById.get(ctrl.id);
      const derivedStatus =
        mappedItems.length > 0 ? liveDerived : (persisted?.derivedStatus ?? liveDerived);
      mergedControlStatuses.push({
        frameworkControlId: ctrl.id,
        controlRef,
        derivedStatus,
        overrideStatus: persisted?.overrideStatus ?? null,
        overrideJustification: persisted?.overrideJustification ?? null,
      });
    }
  }

  for (const row of controlRows) {
    if (emittedControlIds.has(row.frameworkControlId)) {
      continue;
    }
    mergedControlStatuses.push({
      frameworkControlId: row.frameworkControlId,
      controlRef: `${row.frameworkControl.framework.key}/${row.frameworkControl.controlId}`,
      derivedStatus: row.derivedStatus,
      overrideStatus: row.overrideStatus,
      overrideJustification: row.overrideJustification,
    });
  }

  const auditFlags = await tx.audit.findFirst({
    where: { id: auditId, orgId: cleanOrgId, deletedAt: null },
    select: { summaryOverview: true, summaryOverviewIsAiDraft: true },
  });

  return {
    summaryOverviewIsAiDraft: auditFlags?.summaryOverviewIsAiDraft ?? false,
    hasReviewedSummaryOverview:
      auditFlags?.summaryOverviewIsAiDraft !== true &&
      typeof auditFlags?.summaryOverview === 'string' &&
      auditFlags.summaryOverview.trim().length > 0,
    items: itemRows.map((row) => ({
      itemKey: row.itemKey,
      result: row.result,
    })),
    findings: findingRows.map((row) => ({
      id: row.id,
      code: row.code,
      title: row.title,
      likelihood: row.likelihood,
      impact: row.impact,
      riskLevel: row.riskLevel,
      status: row.status,
      manuallyVerified: row.manuallyVerified,
      cvssVector: row.cvssVector,
      classification: row.classification,
      remediation: row.remediation,
      remediationIsAiDraft: row.remediationIsAiDraft,
      hasReproSteps:
        typeof row.stepsToReproduce === 'string' && row.stepsToReproduce.trim().length > 0,
      hasProof:
        (typeof row.proofRequest === 'string' && row.proofRequest.trim().length > 0) ||
        (typeof row.proofResponse === 'string' && row.proofResponse.trim().length > 0) ||
        row._count.evidence > 0,
    })),
    controlStatuses: mergedControlStatuses,
    riskEntries: riskRows.map((row) => ({
      id: row.id,
      code: row.code,
      title: row.title,
      residualLikelihood: row.residualLikelihood,
      residualImpact: row.residualImpact,
      treatment: row.treatment,
      acceptedById: row.acceptedById,
      ...(row.acceptedById !== null
        ? { acceptedByRole: roleByUserId.get(row.acceptedById) ?? 'VIEWER' }
        : {}),
      acceptedByExternal: row.acceptedByExternal,
      acceptedAt: row.acceptedAt,
      status: row.status,
    })),
    seCampaigns: seRows.map((row) => ({
      id: row.id,
      type: row.type,
      approval: row.approval,
    })),
    retestItems: retestRows
      .map((row) => ({
        id: row.id,
        code: parseRetestSourceSnapshot(row.sourceSnapshot).code,
        outcome: row.outcome,
      }))
      .sort((a, b) => a.code.localeCompare(b.code) || a.id.localeCompare(b.id)),
  };
}

export function createAuditsRepository(db: PrismaClient) {
  return {
    async list(orgId: string, filter?: ListAuditsFilter) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanSharedViewerUserId =
        filter?.sharedViewerUserId !== undefined
          ? requireId(filter.sharedViewerUserId, 'sharedViewerUserId')
          : undefined;

      if (
        cleanSharedViewerUserId !== undefined &&
        filter?.status !== undefined &&
        filter.status !== 'PUBLISHED' &&
        filter.status !== 'CLOSED'
      ) {
        return [];
      }

      const cleanQ =
        filter?.q !== undefined && filter.q.trim().length > 0 ? filter.q.trim() : undefined;

      return db.audit.findMany({
        where: {
          orgId: cleanOrgId,
          deletedAt: null,
          ...(cleanSharedViewerUserId !== undefined
            ? {
                status:
                  filter?.status !== undefined
                    ? filter.status
                    : { in: ['PUBLISHED', 'CLOSED'] satisfies AuditStatus[] },
                sharedWithViewerIds: { has: cleanSharedViewerUserId },
              }
            : filter?.status !== undefined
              ? { status: filter.status }
              : {}),
          ...(filter?.party !== undefined ? { party: filter.party } : {}),
          ...(filter?.objective !== undefined ? { objectives: { has: filter.objective } } : {}),
          ...(filter?.auditeeId !== undefined
            ? { auditeeId: requireId(filter.auditeeId, 'auditeeId') }
            : {}),
          ...(cleanQ !== undefined
            ? {
                OR: [
                  { title: { contains: cleanQ, mode: 'insensitive' } },
                  { auditee: { name: { contains: cleanQ, mode: 'insensitive' } } },
                  {
                    targets: {
                      some: {
                        target: { name: { contains: cleanQ, mode: 'insensitive' } },
                      },
                    },
                  },
                ],
              }
            : {}),
          ...(filter?.assigneeUserId !== undefined
            ? {
                assignees: {
                  some: { userId: requireId(filter.assigneeUserId, 'assigneeUserId') },
                },
              }
            : {}),
          ...(filter?.responderUserId !== undefined
            ? {
                responders: {
                  some: { userId: requireId(filter.responderUserId, 'responderUserId') },
                },
              }
            : {}),
        },
        include: {
          auditee: {
            select: {
              id: true,
              name: true,
              isSelf: true,
            },
          },
          lead: {
            select: {
              id: true,
              name: true,
            },
          },
          targets: {
            include: {
              target: {
                select: {
                  id: true,
                  name: true,
                  type: true,
                  environment: true,
                },
              },
            },
          },
          _count: {
            select: {
              items: true,
            },
          },
        },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
    },

    async loadDashboardData(orgId: string, options?: LoadDashboardRepoOptions) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAssigneeId =
        options?.assigneeUserId !== undefined
          ? requireId(options.assigneeUserId, 'assigneeUserId')
          : undefined;

      const auditScopeWhere = {
        orgId: cleanOrgId,
        deletedAt: null,
        ...(cleanAssigneeId !== undefined
          ? {
              assignees: {
                some: { userId: cleanAssigneeId },
              },
            }
          : {}),
      };

      const [audits, findings, actionRows, capRows] = await Promise.all([
        db.audit.findMany({
          where: auditScopeWhere,
          include: {
            auditee: {
              select: {
                id: true,
                name: true,
                isSelf: true,
              },
            },
            lead: {
              select: {
                id: true,
                name: true,
              },
            },
            targets: {
              include: {
                target: {
                  select: {
                    id: true,
                    name: true,
                    type: true,
                    environment: true,
                  },
                },
              },
            },
            _count: {
              select: {
                items: true,
              },
            },
          },
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        }),
        db.finding.findMany({
          where: {
            orgId: cleanOrgId,
            audit: auditScopeWhere,
          },
          select: {
            id: true,
            auditId: true,
            code: true,
            title: true,
            riskLevel: true,
            riskScore: true,
            status: true,
          },
          orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        }),
        db.action.findMany({
          where: {
            orgId: cleanOrgId,
            status: { not: 'DONE' },
            audit: auditScopeWhere,
          },
          select: {
            id: true,
            auditId: true,
            title: true,
            ownerExternal: true,
            dueDate: true,
            status: true,
            ownerUser: {
              select: {
                id: true,
                name: true,
              },
            },
          },
          orderBy: [{ dueDate: 'asc' }, { id: 'asc' }],
        }),
        db.correctiveActionPlan.findMany({
          where: {
            orgId: cleanOrgId,
            decision: 'PENDING',
            finding: {
              orgId: cleanOrgId,
              audit: auditScopeWhere,
            },
          },
          select: {
            id: true,
            findingId: true,
            plannedAction: true,
            ownerName: true,
            targetDate: true,
            decision: true,
            createdAt: true,
            finding: {
              select: {
                id: true,
                auditId: true,
                code: true,
                title: true,
                riskLevel: true,
              },
            },
          },
          orderBy: [{ targetDate: 'asc' }, { createdAt: 'asc' }, { id: 'asc' }],
        }),
      ]);

      const actions = actionRows.map((row) => {
        const ext =
          typeof row.ownerExternal === 'object' &&
          row.ownerExternal !== null &&
          !Array.isArray(row.ownerExternal)
            ? (row.ownerExternal as { readonly name?: unknown })
            : null;
        const extName =
          ext && typeof ext.name === 'string' && ext.name.trim().length > 0
            ? ext.name.trim()
            : null;

        return {
          id: row.id,
          auditId: row.auditId,
          title: row.title,
          ownerName: row.ownerUser?.name ?? extName,
          dueDate: row.dueDate,
          status: row.status,
        };
      });

      const correctiveActionPlans = capRows.map((cap) => ({
        id: cap.id,
        findingId: cap.findingId,
        auditId: cap.finding.auditId,
        findingCode: cap.finding.code,
        findingTitle: cap.finding.title,
        findingRiskLevel: cap.finding.riskLevel,
        plannedAction: cap.plannedAction,
        ownerName: cap.ownerName,
        targetDate: cap.targetDate,
        decision: cap.decision,
        createdAt: cap.createdAt,
      }));

      return {
        audits,
        findings,
        actions,
        correctiveActionPlans,
      };
    },

    async getById(
      orgId: string,
      auditId: string,
      options?: { readonly responderUserId?: string; readonly includeDeleted?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const audit = await db.audit.findFirst({
        where: {
          id: cleanAuditId,
          orgId: cleanOrgId,
          ...(options?.includeDeleted ? {} : { deletedAt: null }),
          ...(options?.responderUserId !== undefined
            ? {
                responders: {
                  some: { userId: requireId(options.responderUserId, 'responderUserId') },
                },
              }
            : {}),
        },
        include: AUDIT_DETAIL_INCLUDE,
      });
      if (!audit) {
        throw new NotFoundError('Audit not found');
      }
      return audit;
    },

    async create(orgId: string, input: CreateAuditRepoInput) {
      const cleanOrgId = requireOrgId(orgId);
      const title = input.title.trim();
      if (title.length === 0) {
        throw new RepositoryValidationError('Audit title must not be empty', {
          title: 'Required',
        });
      }

      const partyParsed = AuditPartySchema.safeParse(input.party);
      if (!partyParsed.success) {
        throw new RepositoryValidationError('Invalid audit party');
      }
      if (!Array.isArray(input.objectives) || input.objectives.length === 0) {
        throw new RepositoryValidationError('Audit requires at least one objective');
      }
      const objectives: AuditObjective[] = [];
      for (const obj of input.objectives) {
        const parsed = AuditObjectiveSchema.safeParse(obj);
        if (!parsed.success) {
          throw new RepositoryValidationError(`Invalid audit objective: ${String(obj)}`);
        }
        if (!objectives.includes(parsed.data)) {
          objectives.push(parsed.data);
        }
      }

      const uniqueTargetIds = dedupeTrimmedIds(input.targetIds, 'targetId');
      if (uniqueTargetIds.length === 0) {
        throw new RepositoryValidationError('Audit requires at least one target');
      }
      const uniqueTemplateVersionIds = dedupeTrimmedIds(
        input.templateVersionIds,
        'templateVersionId',
      );
      if (uniqueTemplateVersionIds.length === 0) {
        throw new RepositoryValidationError('Audit requires at least one template version');
      }

      return db.$transaction(async (tx) => {
        await assertOrgExists(tx, cleanOrgId);

        // 1. Verify auditee belongs to orgId
        const auditee = await requireAuditeeInOrg(tx, cleanOrgId, input.auditeeId);

        // 2. Verify lead auditor is a member of orgId
        const leadMembership = await requireMemberUserInOrg(tx, cleanOrgId, input.leadId, 'leadId');

        // 3. Row-lock targets FOR SHARE (sorted IDs to avoid deadlocks) so concurrent target
        // auditee reassignment (`FOR UPDATE`) cannot race with audit creation, and verify all
        // targets belong to orgId AND to the selected auditee (SPEC FR-92).
        const sortedTargetIds = [...uniqueTargetIds].sort();
        const targetsInOrg = await tx.$queryRaw<
          Array<{
            id: string;
            auditeeId: string;
            type: TargetType;
          }>
        >(Prisma.sql`
          SELECT "id", "auditeeId", "type"
          FROM "Target"
          WHERE "id" IN (${Prisma.join(sortedTargetIds)})
            AND "orgId" = ${cleanOrgId}
          ORDER BY "id" ASC
          FOR SHARE
        `);
        if (targetsInOrg.length !== uniqueTargetIds.length) {
          throw new NotFoundError('Target not found');
        }
        if (targetsInOrg.some((t) => t.auditeeId !== auditee.id)) {
          throw new RepositoryValidationError(
            'All audit targets must belong to the audit auditee',
            {
              targetIds: 'All audit targets must belong to the selected auditee',
            },
          );
        }

        // 4. Row-lock all template versions `FOR UPDATE OF tv` in sorted ID order so no concurrent
        // `updateUnlockedVersion` edit can land at the same moment, mark them `locked = true`
        // (FR-21), and generate `AuditItem`s directly from the row-locked `content`.
        const sortedVersionIds = [...uniqueTemplateVersionIds].sort();
        const lockedVersionRows = await tx.$queryRaw<
          Array<{
            id: string;
            templateId: string;
            version: number;
            locked: boolean;
            content: unknown;
          }>
        >(Prisma.sql`
          SELECT tv."id", tv."templateId", tv."version", tv."locked", tv."content"
          FROM "TemplateVersion" tv
          INNER JOIN "Template" t ON t."id" = tv."templateId"
          WHERE tv."id" IN (${Prisma.join(sortedVersionIds)})
            AND (t."orgId" IS NULL OR t."orgId" = ${cleanOrgId})
          ORDER BY tv."id" ASC
          FOR UPDATE OF tv
        `);
        if (lockedVersionRows.length !== uniqueTemplateVersionIds.length) {
          throw new NotFoundError('Template version not found');
        }
        await tx.templateVersion.updateMany({
          where: { id: { in: sortedVersionIds } },
          data: { locked: true },
        });

        const lockedVersionById = new Map(lockedVersionRows.map((row) => [row.id, row] as const));
        const templateVersions = uniqueTemplateVersionIds.map((id) => lockedVersionById.get(id)!);

        let itemsToCreate: readonly GeneratedAuditItem[] = input.initialItems ?? [];
        if (input.generateItemsFromTemplates !== undefined) {
          const orderedTemplateContents = templateVersions.map((ver) =>
            TemplateContentSchema.parse(ver.content),
          );
          const targetById = new Map(targetsInOrg.map((t) => [t.id, t] as const));
          const orderedTargetTypes = uniqueTargetIds.map((id) => targetById.get(id)!.type);
          try {
            itemsToCreate = generateAuditItems(
              orderedTemplateContents,
              orderedTargetTypes,
              input.generateItemsFromTemplates.trigger,
            );
          } catch (err) {
            const msg =
              err instanceof Error
                ? err.message
                : 'Unable to generate checklist items from selected templates';
            throw new RepositoryValidationError(msg, {
              templateVersionIds: msg,
            });
          }
        }

        // 5. Verify optional frameworks (by ID and/or key), referenced evidence IDs, assignees, and responders
        const explicitFrameworkIds = await requireVisibleFrameworks(
          tx,
          cleanOrgId,
          input.frameworkIds ?? [],
        );
        const keyFrameworkIds = await resolveFrameworkIdsByKeysTx(
          tx,
          cleanOrgId,
          input.frameworkKeys ?? [],
        );
        const frameworkIds = [...new Set([...explicitFrameworkIds, ...keyFrameworkIds])];

        const verifyEvidenceIds = dedupeTrimmedIds(input.verifyEvidenceIds ?? [], 'evidenceId');
        if (verifyEvidenceIds.length > 0) {
          const foundEvidenceCount = await tx.evidence.count({
            where: {
              id: { in: [...verifyEvidenceIds] },
              orgId: cleanOrgId,
            },
          });
          if (foundEvidenceCount !== verifyEvidenceIds.length) {
            throw new NotFoundError('Evidence document not found');
          }
        }

        const assigneeIds = await requireMemberUsersInOrg(
          tx,
          cleanOrgId,
          input.assigneeIds ?? [],
          'assigneeIds',
        );
        const responderIds = await requireMemberUsersInOrg(
          tx,
          cleanOrgId,
          input.responderIds ?? [],
          'responderIds',
        );

        let lockedScheduledAuditId: string | null = null;
        let lockedScheduleKind: ScheduledAuditKind | null = null;
        let lockedScheduleSourceAuditId: string | null = null;
        if (input.scheduledAuditId !== undefined && input.scheduledAuditId.trim().length > 0) {
          const cleanSchedId = requireId(input.scheduledAuditId, 'scheduledAuditId');
          const schedRows = await tx.$queryRaw<
            Array<{
              id: string;
              targetId: string;
              kind: ScheduledAuditKind;
              sourceAuditId: string | null;
              createdAuditId: string | null;
              createdAuditDeletedAt: Date | null;
            }>
          >(Prisma.sql`
            SELECT
              sa."id",
              sa."targetId",
              sa."kind",
              sa."sourceAuditId",
              sa."createdAuditId",
              ca."deletedAt" AS "createdAuditDeletedAt"
            FROM "ScheduledAudit" sa
            LEFT JOIN "Audit" ca ON ca."id" = sa."createdAuditId"
            WHERE sa."id" = ${cleanSchedId}
              AND sa."orgId" = ${cleanOrgId}
            FOR UPDATE OF sa
          `);
          const schedRow = schedRows[0];
          if (!schedRow) {
            throw new NotFoundError('Scheduled follow-up audit not found');
          }
          if (schedRow.createdAuditId !== null && schedRow.createdAuditDeletedAt === null) {
            throw new ConflictError(
              'A follow-up audit has already been created for this scheduled follow-up',
            );
          }
          if (!uniqueTargetIds.includes(schedRow.targetId)) {
            const msg = 'Follow-up audit must include the scheduled target';
            throw new RepositoryValidationError(msg, {
              targetIds: msg,
            });
          }
          lockedScheduledAuditId = schedRow.id;
          lockedScheduleKind = schedRow.kind;
          lockedScheduleSourceAuditId = schedRow.sourceAuditId;
        }

        const created = await tx.audit.create({
          data: {
            orgId: cleanOrgId,
            auditeeId: auditee.id,
            title,
            status: 'DRAFT',
            leadId: leadMembership.userId,
            party: partyParsed.data,
            objectives,
            partyDetails: toInputJson(input.partyDetails ?? {}),
            objectiveDetails: toInputJson(input.objectiveDetails ?? {}),
            scope: toInputJson(input.scope ?? { inScope: [], outOfScope: [] }),
            ...(input.authorization !== undefined && input.authorization !== null
              ? { authorization: toInputJson(input.authorization) }
              : {}),
            methodology: input.methodology?.trim() || null,
            toolsUsed: (input.toolsUsed ?? []).map((t) => t.trim()).filter((t) => t.length > 0),
            targets: {
              create: uniqueTargetIds.map((targetId) => ({ targetId })),
            },
            templates: {
              create: templateVersions.map((tv, idx) => ({
                templateVersionId: tv.id,
                sortOrder: idx,
              })),
            },
            ...(frameworkIds.length > 0
              ? {
                  frameworks: {
                    create: frameworkIds.map((frameworkId) => ({ frameworkId })),
                  },
                }
              : {}),
            ...(assigneeIds.length > 0
              ? {
                  assignees: {
                    create: assigneeIds.map((userId) => ({ userId })),
                  },
                }
              : {}),
            ...(responderIds.length > 0
              ? {
                  responders: {
                    create: responderIds.map((userId) => ({ userId })),
                  },
                }
              : {}),
            ...(itemsToCreate.length > 0
              ? {
                  items: {
                    create: itemsToCreate.map((item) => ({
                      templateKey: item.templateKey,
                      areaKey: item.areaKey,
                      itemKey: item.itemKey,
                      title: item.title,
                      guidance: toInputJson(item.guidance),
                      isCustom: item.isCustom,
                      result: item.result,
                      sortOrder: item.sortOrder,
                    })),
                  },
                }
              : {}),
            ...(lockedScheduledAuditId !== null
              ? {
                  spawnedFromSchedules: {
                    connect: { id: lockedScheduledAuditId },
                  },
                }
              : {}),
          },
          include: AUDIT_DETAIL_INCLUDE,
        });

        if (frameworkIds.length > 0) {
          await syncAuditControlStatusesTx(tx, cleanOrgId, created.id);
        }

        if (lockedScheduleKind === 'RETEST' && lockedScheduleSourceAuditId !== null) {
          await seedRetestItemsFromScheduleTx(tx, {
            orgId: cleanOrgId,
            createdAuditId: created.id,
            sourceAuditId: lockedScheduleSourceAuditId,
          });
        }

        return created;
      });
    },

    async update(
      orgId: string,
      auditId: string,
      input: UpdateAuditRepoInput,
      options?: {
        readonly requireEditableAudit?: boolean;
        readonly disallowClosedOrArchived?: boolean;
        readonly requireLeadRoleForLeadId?: boolean;
        readonly verifyEvidenceIds?: readonly string[];
        readonly validateInTx?: (
          existing: Awaited<ReturnType<typeof requireAuditInOrg>>,
        ) =>
          | (Partial<UpdateAuditRepoInput> & { readonly verifyEvidenceIds?: readonly string[] })
          | void;
      },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT "id", "status"
          FROM "Audit"
          WHERE "id" = ${cleanAuditId}
            AND "orgId" = ${cleanOrgId}
            AND "deletedAt" IS NULL
          FOR UPDATE
        `);
        if (!lockedRows[0]) {
          throw new NotFoundError('Audit not found');
        }

        const existing = await requireAuditInOrg(tx, cleanOrgId, cleanAuditId);

        if (options?.requireEditableAudit && !isAuditChecklistEditable(existing.status)) {
          throw new ConflictError(`Cannot update audit details while audit is ${existing.status}`);
        }

        if (
          options?.disallowClosedOrArchived &&
          (existing.status === 'CLOSED' || existing.status === 'ARCHIVED')
        ) {
          throw new ConflictError(
            `Cannot update audit assignees while audit is ${existing.status}`,
          );
        }

        const txOverrides = options?.validateInTx?.(existing);
        const { verifyEvidenceIds: txVerifyEvidenceIds, ...txInputOverrides } = txOverrides ?? {};
        const effectiveInput: UpdateAuditRepoInput = txOverrides
          ? { ...input, ...txInputOverrides }
          : input;

        if (
          (effectiveInput.party !== undefined || effectiveInput.objectives !== undefined) &&
          existing.status !== 'DRAFT'
        ) {
          throw new ConflictError(
            'Audit party and objectives can only be modified while the audit is in DRAFT',
          );
        }

        let nextLeadId = existing.leadId;
        if (effectiveInput.leadId !== undefined && effectiveInput.leadId !== existing.leadId) {
          const leadMember = await requireMemberUserInOrg(
            tx,
            cleanOrgId,
            effectiveInput.leadId,
            'leadId',
          );
          if (options?.requireLeadRoleForLeadId && !LEAD_ONLY_ROLES.includes(leadMember.role)) {
            const msg = 'Audit lead must have the Owner or Lead Auditor role';
            throw new RepositoryValidationError(msg, { leadId: msg });
          }
          nextLeadId = leadMember.userId;
        }

        const verifyEvidenceIds = dedupeTrimmedIds(
          [...(options?.verifyEvidenceIds ?? []), ...(txVerifyEvidenceIds ?? [])],
          'evidenceId',
        );
        if (verifyEvidenceIds.length > 0) {
          const foundEvidenceCount = await tx.evidence.count({
            where: {
              id: { in: [...verifyEvidenceIds] },
              orgId: cleanOrgId,
              auditId: existing.id,
            },
          });
          if (foundEvidenceCount !== verifyEvidenceIds.length) {
            throw new NotFoundError('Evidence document not found');
          }
        }

        if (effectiveInput.assigneeIds !== undefined) {
          await validateAndReplaceAssigneesTx(
            tx,
            cleanOrgId,
            existing.id,
            effectiveInput.assigneeIds,
          );
        }

        if (effectiveInput.frameworkKeys !== undefined) {
          const nextFrameworkIds = await resolveFrameworkIdsByKeysTx(
            tx,
            cleanOrgId,
            effectiveInput.frameworkKeys,
          );
          await tx.auditFramework.deleteMany({
            where: { auditId: existing.id },
          });
          if (nextFrameworkIds.length > 0) {
            await tx.auditFramework.createMany({
              data: nextFrameworkIds.map((frameworkId) => ({
                auditId: existing.id,
                frameworkId,
              })),
            });
          }
          await syncAuditControlStatusesTx(tx, cleanOrgId, existing.id);
        }

        let nextStatus = existing.status;
        if (effectiveInput.status !== undefined) {
          const parsedStatus = AuditStatusSchema.safeParse(effectiveInput.status);
          if (!parsedStatus.success) {
            throw new RepositoryValidationError('Invalid audit status');
          }
          nextStatus = parsedStatus.data;
        }

        const nextTitle =
          effectiveInput.title !== undefined ? effectiveInput.title.trim() : existing.title;
        if (nextTitle.length === 0) {
          throw new RepositoryValidationError('Audit title must not be empty');
        }

        return tx.audit.update({
          where: { id: existing.id },
          data: {
            title: nextTitle,
            status: nextStatus,
            leadId: nextLeadId,
            ...(effectiveInput.party !== undefined
              ? { party: AuditPartySchema.parse(effectiveInput.party) }
              : {}),
            ...(effectiveInput.objectives !== undefined
              ? {
                  objectives: effectiveInput.objectives.map((o) => AuditObjectiveSchema.parse(o)),
                }
              : {}),
            ...(effectiveInput.partyDetails !== undefined
              ? { partyDetails: toInputJson(effectiveInput.partyDetails) }
              : {}),
            ...(effectiveInput.objectiveDetails !== undefined
              ? { objectiveDetails: toInputJson(effectiveInput.objectiveDetails) }
              : {}),
            ...(effectiveInput.opinion !== undefined
              ? {
                  opinion:
                    effectiveInput.opinion === null
                      ? Prisma.DbNull
                      : toInputJson(effectiveInput.opinion),
                }
              : {}),
            ...(effectiveInput.scope !== undefined
              ? { scope: toInputJson(effectiveInput.scope) }
              : {}),
            ...(effectiveInput.authorization !== undefined
              ? {
                  authorization:
                    effectiveInput.authorization === null
                      ? Prisma.DbNull
                      : toInputJson(effectiveInput.authorization),
                }
              : {}),
            ...(effectiveInput.methodology !== undefined
              ? { methodology: effectiveInput.methodology?.trim() || null }
              : {}),
            ...(effectiveInput.summaryOverview !== undefined
              ? {
                  summaryOverview: effectiveInput.summaryOverview?.trim() || null,
                  summaryOverviewIsAiDraft: effectiveInput.summaryOverviewIsAiDraft ?? false,
                }
              : effectiveInput.summaryOverviewIsAiDraft !== undefined
                ? { summaryOverviewIsAiDraft: effectiveInput.summaryOverviewIsAiDraft }
                : {}),
            ...(effectiveInput.toolsUsed !== undefined
              ? {
                  toolsUsed: effectiveInput.toolsUsed
                    .map((t) => t.trim())
                    .filter((t) => t.length > 0),
                }
              : {}),
            ...(effectiveInput.startedAt !== undefined
              ? { startedAt: effectiveInput.startedAt }
              : {}),
            ...(effectiveInput.publishedAt !== undefined
              ? { publishedAt: effectiveInput.publishedAt }
              : {}),
            ...(effectiveInput.closedAt !== undefined ? { closedAt: effectiveInput.closedAt } : {}),
          },
          include: AUDIT_DETAIL_INCLUDE,
        });
      });
    },

    async setAssignees(
      orgId: string,
      auditId: string,
      userIds: readonly string[],
      options?: { readonly disallowClosedOrArchived?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT "id", "status"
          FROM "Audit"
          WHERE "id" = ${cleanAuditId}
            AND "orgId" = ${cleanOrgId}
            AND "deletedAt" IS NULL
          FOR UPDATE
        `);
        const lockedAudit = lockedRows[0];
        if (!lockedAudit) {
          throw new NotFoundError('Audit not found');
        }

        if (
          options?.disallowClosedOrArchived &&
          (lockedAudit.status === 'CLOSED' || lockedAudit.status === 'ARCHIVED')
        ) {
          throw new ConflictError(
            `Cannot update audit assignees while audit is ${lockedAudit.status}`,
          );
        }

        await validateAndReplaceAssigneesTx(tx, cleanOrgId, lockedAudit.id, userIds);

        return tx.audit.findUniqueOrThrow({
          where: { id: lockedAudit.id },
          include: AUDIT_DETAIL_INCLUDE,
        });
      });
    },

    async setSharedViewers(
      orgId: string,
      auditId: string,
      viewerUserIds: readonly string[],
      options?: { readonly requirePublishedAudit?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT "id", "status"
          FROM "Audit"
          WHERE "id" = ${cleanAuditId}
            AND "orgId" = ${cleanOrgId}
            AND "deletedAt" IS NULL
          FOR UPDATE
        `);
        const lockedAudit = lockedRows[0];
        if (!lockedAudit) {
          throw new NotFoundError('Audit not found');
        }

        if (
          options?.requirePublishedAudit !== false &&
          lockedAudit.status !== 'PUBLISHED' &&
          lockedAudit.status !== 'CLOSED'
        ) {
          throw new ConflictError(
            `Cannot share report with Viewer members while audit is ${lockedAudit.status}; publish the report first`,
          );
        }

        const validUserIds = await requireMemberUsersInOrg(
          tx,
          cleanOrgId,
          viewerUserIds,
          'viewerUserIds',
        );
        if (validUserIds.length > 0) {
          const memberships = await tx.membership.findMany({
            where: {
              orgId: cleanOrgId,
              userId: { in: [...validUserIds] },
            },
            select: {
              userId: true,
              role: true,
            },
          });
          const nonViewer = memberships.find((m) => m.role !== 'VIEWER');
          if (nonViewer) {
            const msg =
              'Only organization members with the Viewer (Client) role can be granted Viewer report access';
            throw new RepositoryValidationError(msg, {
              viewerUserIds: msg,
            });
          }
        }

        return tx.audit.update({
          where: { id: lockedAudit.id },
          data: {
            sharedWithViewerIds: [...validUserIds],
          },
          include: AUDIT_DETAIL_INCLUDE,
        });
      });
    },

    async loadPublishGateData(orgId: string, auditId: string): Promise<PublishGateData> {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      return loadPublishGateDataTx(db, cleanOrgId, audit.id);
    },

    async listControls(
      orgId: string,
      auditId: string,
    ): Promise<
      SyncedAuditControlsState & {
        readonly audit: Awaited<ReturnType<PrismaClient['audit']['findUniqueOrThrow']>> &
          Prisma.AuditGetPayload<{ include: typeof AUDIT_DETAIL_INCLUDE }>;
        readonly gateData: PublishGateData;
      }
    > {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      return db.$transaction(async (tx) => {
        await requireAuditInOrg(tx, cleanOrgId, cleanAuditId);
        const audit = await tx.audit.findUniqueOrThrow({
          where: { id: cleanAuditId },
          include: AUDIT_DETAIL_INCLUDE,
        });
        const synced = await syncAuditControlStatusesTx(tx, cleanOrgId, audit.id);
        const gateData = await loadPublishGateDataTx(tx, cleanOrgId, audit.id);
        return {
          audit,
          ...synced,
          gateData,
        };
      });
    },

    async overrideControlStatus(
      orgId: string,
      auditId: string,
      controlStatusOrFrameworkControlId: string,
      input: OverrideAuditControlRepoInput,
      options?: { readonly requireEditableAudit?: boolean },
    ): Promise<
      SyncedAuditControlsState & {
        readonly audit: Awaited<ReturnType<PrismaClient['audit']['findUniqueOrThrow']>> &
          Prisma.AuditGetPayload<{ include: typeof AUDIT_DETAIL_INCLUDE }>;
        readonly updatedControlStatus: PersistedAuditControlStatusRecord;
        readonly gateData: PublishGateData;
      }
    > {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const cleanTargetId = requireId(controlStatusOrFrameworkControlId, 'controlStatusId');

      let validatedOverrideStatus: ControlStatus | null = null;
      let cleanJustification: string | null = null;
      if (input.overrideStatus !== null) {
        const parsedStatus = ControlStatusSchema.safeParse(input.overrideStatus);
        if (!parsedStatus.success) {
          throw new RepositoryValidationError('Invalid control override status', {
            overrideStatus: 'Invalid control override status',
          });
        }
        validatedOverrideStatus = parsedStatus.data;
        const trimmedJustification = input.overrideJustification?.trim() ?? '';
        if (trimmedJustification.length === 0) {
          const msg = 'A written justification is required when overriding a control status.';
          throw new RepositoryValidationError(msg, {
            overrideJustification: msg,
          });
        }
        cleanJustification = trimmedJustification;
      }

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT "id", "status"
          FROM "Audit"
          WHERE "id" = ${cleanAuditId}
            AND "orgId" = ${cleanOrgId}
            AND "deletedAt" IS NULL
          FOR UPDATE
        `);
        const lockedAudit = lockedRows[0];
        if (!lockedAudit) {
          throw new NotFoundError('Audit not found');
        }

        const initialSynced = await syncAuditControlStatusesTx(tx, cleanOrgId, lockedAudit.id);
        const targetRow = initialSynced.controlStatuses.find(
          (row) => row.id === cleanTargetId || row.frameworkControlId === cleanTargetId,
        );
        if (!targetRow) {
          throw new NotFoundError('Audit control status not found');
        }

        if (
          options?.requireEditableAudit !== false &&
          !isAuditChecklistEditable(lockedAudit.status)
        ) {
          throw new ConflictError(
            `Cannot override control statuses while audit is ${lockedAudit.status}`,
          );
        }

        let overriddenById: string | null = null;
        if (validatedOverrideStatus !== null) {
          const member = await requireMemberUserInOrg(
            tx,
            cleanOrgId,
            input.overriddenById,
            'overriddenById',
          );
          overriddenById = member.userId;
        }

        const updatedRow = await tx.auditControlStatus.update({
          where: { id: targetRow.id },
          data: {
            overrideStatus: validatedOverrideStatus,
            overrideJustification: cleanJustification,
            overriddenById,
          },
          include: {
            overriddenBy: {
              select: {
                id: true,
                name: true,
              },
            },
          },
        });

        const updatedControlStatuses = initialSynced.controlStatuses.map((row) =>
          row.id === updatedRow.id ? updatedRow : row,
        );
        const audit = await tx.audit.findUniqueOrThrow({
          where: { id: lockedAudit.id },
          include: AUDIT_DETAIL_INCLUDE,
        });
        const gateData = await loadPublishGateDataTx(tx, cleanOrgId, lockedAudit.id);

        return {
          audit,
          frameworks: initialSynced.frameworks,
          items: initialSynced.items,
          controlStatuses: updatedControlStatuses,
          updatedControlStatus: updatedRow,
          gateData,
        };
      });
    },

    async transitionStatus<TDecision>(
      orgId: string,
      auditId: string,
      options: {
        readonly targetStatus: AuditStatus;
        readonly actorUserId?: string | null;
        readonly now?: Date;
        readonly evaluateInTx: (args: {
          readonly audit: Awaited<ReturnType<PrismaClient['audit']['findUniqueOrThrow']>> &
            Prisma.AuditGetPayload<{ include: typeof AUDIT_DETAIL_INCLUDE }>;
          readonly gateData: PublishGateData;
        }) => TDecision;
      },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const parsedTarget = AuditStatusSchema.safeParse(options.targetStatus);
      if (!parsedTarget.success) {
        throw new RepositoryValidationError('Invalid target audit status');
      }
      const targetStatus = parsedTarget.data;
      const now = options.now ?? new Date();

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT "id", "status"
          FROM "Audit"
          WHERE "id" = ${cleanAuditId}
            AND "orgId" = ${cleanOrgId}
            AND "deletedAt" IS NULL
          FOR UPDATE
        `);
        if (!lockedRows[0]) {
          throw new NotFoundError('Audit not found');
        }

        const existing = await tx.audit.findUniqueOrThrow({
          where: { id: cleanAuditId },
          include: AUDIT_DETAIL_INCLUDE,
        });
        const gateData = await loadPublishGateDataTx(tx, cleanOrgId, existing.id);

        const decision = options.evaluateInTx({
          audit: existing,
          gateData,
        });

        const nextStartedAt =
          targetStatus === 'IN_PROGRESS' && existing.startedAt === null ? now : existing.startedAt;
        const nextPublishedAt = targetStatus === 'PUBLISHED' ? now : existing.publishedAt;
        const nextClosedAt = targetStatus === 'CLOSED' ? now : existing.closedAt;

        const updated = await tx.audit.update({
          where: { id: existing.id },
          data: {
            status: targetStatus,
            startedAt: nextStartedAt,
            publishedAt: nextPublishedAt,
            closedAt: nextClosedAt,
          },
          include: AUDIT_DETAIL_INCLUDE,
        });

        if (targetStatus === 'PUBLISHED') {
          await applyRetestOutcomesOnPublishTx(tx, {
            orgId: cleanOrgId,
            retestAuditId: existing.id,
            actorUserId: options.actorUserId,
            now,
          });
        }

        return {
          previousStatus: existing.status,
          audit: updated,
          gateData,
          decision,
        };
      });
    },

    async addResponder(orgId: string, auditId: string, userId: string): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      await db.$transaction(async (tx) => {
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);
        const member = await requireMemberUserInOrg(tx, cleanOrgId, userId, 'responderUserId');
        await tx.auditResponder.upsert({
          where: {
            auditId_userId: {
              auditId: audit.id,
              userId: member.userId,
            },
          },
          create: {
            auditId: audit.id,
            userId: member.userId,
          },
          update: {},
        });
      });
    },

    async removeResponder(orgId: string, auditId: string, userId: string): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanUserId = requireId(userId, 'responderUserId');
      await db.$transaction(async (tx) => {
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);
        await tx.auditResponder.deleteMany({
          where: {
            auditId: audit.id,
            userId: cleanUserId,
          },
        });
      });
    },

    async listResponders(orgId: string, auditId: string, now: Date = new Date()) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);

      const [responderRows, pendingInvitations] = await Promise.all([
        db.auditResponder.findMany({
          where: {
            auditId: audit.id,
            audit: {
              orgId: cleanOrgId,
              deletedAt: null,
            },
          },
          include: {
            user: {
              select: {
                id: true,
                name: true,
                email: true,
              },
            },
          },
          orderBy: [{ user: { name: 'asc' } }, { userId: 'asc' }],
        }),
        db.invitation.findMany({
          where: {
            orgId: cleanOrgId,
            auditId: audit.id,
            role: 'AUDITEE_RESPONDER',
            status: 'pending',
            expiresAt: { gt: now },
          },
          include: {
            inviter: {
              select: {
                id: true,
                name: true,
                email: true,
              },
            },
          },
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        }),
      ]);

      return {
        responders: responderRows.map((entry) => ({
          userId: entry.user.id,
          name: entry.user.name,
          email: entry.user.email,
        })),
        pendingInvitations,
      };
    },

    async revokeResponderOrInvitation(
      orgId: string,
      auditId: string,
      userOrInvitationId: string,
      options?: { readonly disallowClosedOrArchived?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const cleanTargetId = requireId(userOrInvitationId, 'responderId');

      return db.$transaction(async (tx) => {
        const lockedAudits = await tx.$queryRaw<
          Array<{
            id: string;
            status: AuditStatus;
          }>
        >(Prisma.sql`
          SELECT "id", "status"
          FROM "Audit"
          WHERE "id" = ${cleanAuditId}
            AND "orgId" = ${cleanOrgId}
            AND "deletedAt" IS NULL
          FOR UPDATE
        `);
        const lockedAudit = lockedAudits[0];
        if (!lockedAudit) {
          throw new NotFoundError('Audit not found');
        }

        const existingResponder = await tx.auditResponder.findUnique({
          where: {
            auditId_userId: {
              auditId: lockedAudit.id,
              userId: cleanTargetId,
            },
          },
          include: {
            user: {
              select: {
                id: true,
                name: true,
                email: true,
              },
            },
          },
        });

        const existingInvite = existingResponder
          ? null
          : await tx.invitation.findFirst({
              where: {
                id: cleanTargetId,
                orgId: cleanOrgId,
                auditId: lockedAudit.id,
                role: 'AUDITEE_RESPONDER',
                status: 'pending',
              },
            });

        if (!existingResponder && !existingInvite) {
          throw new NotFoundError('Auditee responder not found on this audit');
        }

        if (
          options?.disallowClosedOrArchived !== false &&
          (lockedAudit.status === 'CLOSED' || lockedAudit.status === 'ARCHIVED')
        ) {
          throw new ConflictError(
            `Cannot modify auditee responders while audit is ${lockedAudit.status}`,
          );
        }

        if (existingResponder) {
          // Preserve `requestedFromUserId` so requests privately addressed to the revoked
          // responder (and any evidence uploaded to them) never become open (`NULL`) to
          // other responders on the same audit; backfill `requestedFromName` for auditor display.
          await tx.evidenceRequest.updateMany({
            where: {
              orgId: cleanOrgId,
              auditId: lockedAudit.id,
              requestedFromUserId: existingResponder.userId,
              requestedFromName: null,
            },
            data: {
              requestedFromName: existingResponder.user.name,
            },
          });

          await tx.auditResponder.delete({
            where: {
              auditId_userId: {
                auditId: lockedAudit.id,
                userId: existingResponder.userId,
              },
            },
          });

          await tx.invitation.updateMany({
            where: {
              orgId: cleanOrgId,
              auditId: lockedAudit.id,
              email: existingResponder.user.email.trim().toLowerCase(),
              role: 'AUDITEE_RESPONDER',
              status: 'pending',
            },
            data: {
              status: 'canceled',
            },
          });

          return {
            kind: 'removed_responder' as const,
            userId: existingResponder.userId,
            responderName: existingResponder.user.name,
          };
        }

        await tx.invitation.update({
          where: { id: existingInvite!.id },
          data: { status: 'canceled' },
        });

        return {
          kind: 'canceled_invitation' as const,
          invitationId: existingInvite!.id,
        };
      });
    },

    async listForResponder(orgId: string, responderUserId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanResponderId = requireId(responderUserId, 'responderUserId');

      return db.audit.findMany({
        where: {
          orgId: cleanOrgId,
          deletedAt: null,
          responders: {
            some: {
              userId: cleanResponderId,
            },
          },
        },
        select: {
          id: true,
          title: true,
          status: true,
          party: true,
          objectives: true,
          createdAt: true,
          auditee: {
            select: {
              id: true,
              name: true,
            },
          },
          lead: {
            select: {
              id: true,
              name: true,
            },
          },
          targets: {
            select: {
              target: {
                select: {
                  id: true,
                  name: true,
                  type: true,
                  environment: true,
                },
              },
            },
            orderBy: {
              targetId: 'asc',
            },
          },
          evidenceRequests: {
            where: {
              orgId: cleanOrgId,
              OR: [{ requestedFromUserId: null }, { requestedFromUserId: cleanResponderId }],
            },
            select: {
              id: true,
              status: true,
              dueDate: true,
            },
          },
          findings: {
            where: {
              orgId: cleanOrgId,
              sharedWithAuditee: true,
              internalOnly: false,
            },
            select: {
              id: true,
            },
          },
        },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
    },

    async listComments(
      orgId: string,
      auditId: string,
      filter?: {
        readonly auditItemId?: string | undefined;
        readonly findingId?: string | undefined;
      },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      return db.comment.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
          ...(filter?.auditItemId !== undefined
            ? { auditItemId: requireId(filter.auditItemId, 'auditItemId') }
            : {}),
          ...(filter?.findingId !== undefined
            ? { findingId: requireId(filter.findingId, 'findingId') }
            : {}),
        },
        include: {
          author: {
            select: {
              id: true,
              name: true,
            },
          },
          auditItem: {
            select: {
              id: true,
              itemKey: true,
              areaKey: true,
            },
          },
          finding: {
            select: {
              id: true,
              code: true,
            },
          },
        },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
    },

    async createComment(
      orgId: string,
      auditId: string,
      input: CreateCommentInput,
      options?: { readonly disallowArchived?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const body = input.body.trim();
      if (body.length === 0) {
        throw new RepositoryValidationError('Comment body must not be empty');
      }

      return db.$transaction(async (tx) => {
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);
        if (options?.disallowArchived && audit.status === 'ARCHIVED') {
          throw new ConflictError('Cannot post comments on an ARCHIVED audit');
        }
        const author = await requireMemberUserInOrg(tx, cleanOrgId, input.authorId, 'authorId');

        let auditItemId: string | null = null;
        if (input.auditItemId !== undefined && input.auditItemId !== null) {
          const [validItemId] = await requireItemsInAudit(tx, cleanOrgId, audit.id, [
            input.auditItemId,
          ]);
          auditItemId = validItemId!;
        }

        let findingId: string | null = null;
        if (input.findingId !== undefined && input.findingId !== null) {
          const [validFindingId] = await requireFindingsInAudit(tx, cleanOrgId, audit.id, [
            input.findingId,
          ]);
          findingId = validFindingId!;
        }

        return tx.comment.create({
          data: {
            orgId: cleanOrgId,
            auditId: audit.id,
            auditItemId,
            findingId,
            authorId: author.userId,
            body,
          },
          include: {
            author: {
              select: {
                id: true,
                name: true,
              },
            },
            auditItem: {
              select: {
                id: true,
                itemKey: true,
                areaKey: true,
              },
            },
            finding: {
              select: {
                id: true,
                code: true,
              },
            },
          },
        });
      });
    },

    async softDelete(orgId: string, auditId: string, now: Date = new Date()): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      await db.$transaction(async (tx) => {
        const existing = await requireAuditInOrg(tx, cleanOrgId, auditId);
        await tx.audit.update({
          where: { id: existing.id },
          data: { deletedAt: now },
        });
      });
    },
  };
}

export type AuditsRepository = ReturnType<typeof createAuditsRepository>;
