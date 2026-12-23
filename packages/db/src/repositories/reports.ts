import {
  attachActionDueDatesToFindings,
  deriveControlStatus,
  ExternalOwnerSchema,
  FindingStatus,
  OrgSettingsSchema,
  proposeFollowUps,
  ScheduledAuditKindSchema,
  SeCampaignMetricsSchema,
  TemplateContentSchema,
  type AuditObjective,
  type AuditParty,
  type AuditStatus,
  type OrgSettings,
  type PublishGateData,
  type ReportActionInput,
  type ReportAssetInput,
  type ReportAttackStepInput,
  type ReportAuditItemInput,
  type ReportCapInput,
  type ReportComplianceControlInput,
  type ReportComplianceFrameworkInput,
  type ReportEvidenceInput,
  type ReportEvidenceRequestInput,
  type ReportFindingInput,
  type ReportFollowUpInput,
  type ReportModel,
  type ReportRiskEntryInput,
  type ReportSeCampaignInput,
  type ReportTimelineEntryInput,
  type RetestOutcome,
  type RetestSourceSnapshot,
  type Role,
  type ScheduledAuditKind,
  type TargetType,
  type TemplateContent,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
import {
  isPrismaErrorWithCode,
  requireAuditInOrg,
  requireId,
  requireMemberUserInOrg,
  requireOrgId,
  requireReportInOrg,
  requireTargetInOrg,
  toInputJson,
} from './_guards.js';
import { applyRetestOutcomesOnPublishTx, parseRetestSourceSnapshot } from './_retest.js';
import { parseStoredFindingLocations } from './findings.js';

export interface CreateReportSnapshotInput {
  readonly data: ReportModel | Record<string, unknown>;
  readonly markdown: string;
  readonly htmlKey?: string | null;
  readonly pdfKey?: string | null;
  readonly publishedById: string;
  readonly publishedAt?: Date;
}

export interface CreateShareLinkInput {
  readonly tokenHash: string;
  readonly expiresAt: Date;
}

export interface CreateScheduledAuditInput {
  readonly targetId: string;
  readonly sourceAuditId?: string | null;
  readonly kind: ScheduledAuditKind;
  readonly dueDate: Date;
}

export interface ListScheduledAuditsFilter {
  readonly sourceAuditId?: string;
  readonly pendingOnly?: boolean;
  readonly assigneeUserId?: string;
}

const SCHEDULED_AUDIT_SUMMARY_INCLUDE = {
  target: {
    select: {
      id: true,
      auditeeId: true,
      name: true,
      type: true,
      environment: true,
    },
  },
  sourceAudit: {
    select: {
      id: true,
      title: true,
      status: true,
      party: true,
      objectives: true,
      auditeeId: true,
      deletedAt: true,
      assignees: {
        select: {
          userId: true,
        },
      },
      targets: {
        orderBy: { targetId: 'asc' },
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
    },
  },
  createdAudit: {
    select: {
      id: true,
      title: true,
      status: true,
      deletedAt: true,
    },
  },
} as const;

const SCHEDULED_AUDIT_PREFILL_INCLUDE = {
  target: {
    select: {
      id: true,
      auditeeId: true,
      name: true,
      type: true,
      environment: true,
      auditee: {
        select: {
          id: true,
          name: true,
          isSelf: true,
        },
      },
    },
  },
  sourceAudit: {
    select: {
      id: true,
      title: true,
      status: true,
      party: true,
      objectives: true,
      auditeeId: true,
      partyDetails: true,
      objectiveDetails: true,
      scope: true,
      authorization: true,
      deletedAt: true,
      assignees: {
        select: {
          userId: true,
        },
      },
      targets: {
        orderBy: { targetId: 'asc' },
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
      templates: {
        orderBy: { sortOrder: 'asc' },
        include: {
          templateVersion: {
            select: {
              id: true,
              version: true,
              template: {
                select: {
                  id: true,
                  key: true,
                  name: true,
                },
              },
            },
          },
        },
      },
      items: {
        orderBy: { sortOrder: 'asc' },
        select: {
          itemKey: true,
          areaKey: true,
          templateKey: true,
          title: true,
          result: true,
          isCustom: true,
        },
      },
    },
  },
  createdAudit: {
    select: {
      id: true,
      title: true,
      status: true,
      deletedAt: true,
    },
  },
} as const;

export type ScheduledAuditSummaryRecord = Prisma.ScheduledAuditGetPayload<{
  include: typeof SCHEDULED_AUDIT_SUMMARY_INCLUDE;
}>;

export type ScheduledAuditPrefillRecord = Prisma.ScheduledAuditGetPayload<{
  include: typeof SCHEDULED_AUDIT_PREFILL_INCLUDE;
}>;

const REPORT_INCLUDE = {
  org: {
    select: {
      id: true,
      name: true,
    },
  },
  publishedBy: {
    select: {
      id: true,
      name: true,
    },
  },
  audit: {
    select: {
      id: true,
      orgId: true,
      title: true,
      status: true,
      party: true,
      publishedAt: true,
      deletedAt: true,
      sharedWithViewerIds: true,
      auditee: {
        select: {
          id: true,
          name: true,
          isSelf: true,
        },
      },
      assignees: {
        select: {
          userId: true,
        },
      },
      responders: {
        select: {
          userId: true,
        },
      },
    },
  },
} as const;

export type ReportSnapshotRecord = Prisma.ReportSnapshotGetPayload<{
  include: typeof REPORT_INCLUDE;
}>;

const SHARE_LINK_SUMMARY_INCLUDE = {
  report: {
    select: {
      id: true,
      auditId: true,
      version: true,
    },
  },
} as const;

export type ShareLinkSummaryRecord = Prisma.ShareLinkGetPayload<{
  include: typeof SHARE_LINK_SUMMARY_INCLUDE;
}>;

const SHARE_LINK_WITH_REPORT_INCLUDE = {
  report: {
    include: REPORT_INCLUDE,
  },
} as const;

export type ShareLinkWithReportRecord = Prisma.ShareLinkGetPayload<{
  include: typeof SHARE_LINK_WITH_REPORT_INCLUDE;
}>;

export interface LoadedRetestItemInput {
  readonly id: string;
  readonly sourceFindingId: string | null;
  readonly sourceSnapshot: RetestSourceSnapshot;
  readonly outcome: RetestOutcome;
  readonly notes: string | null;
  readonly evidenceIds: readonly string[];
  readonly testedByName: string | null;
  readonly testedAt: Date | null;
  readonly appliedAt: Date | null;
}

export interface LoadedAuditReportSource {
  readonly org: {
    readonly id: string;
    readonly name: string;
    readonly settings: unknown;
  };
  readonly audit: {
    readonly id: string;
    readonly orgId: string;
    readonly auditeeId: string;
    readonly title: string;
    readonly status: AuditStatus;
    readonly party: AuditParty;
    readonly objectives: readonly AuditObjective[];
    readonly partyDetails: unknown;
    readonly objectiveDetails: unknown;
    readonly opinion: unknown;
    readonly opinionDecidedByName: string | null;
    readonly scope: unknown;
    readonly authorization: unknown;
    readonly methodology: string | null;
    /** Audit Summary narrative (FR-82); null while unset or still an unreviewed AI draft. */
    readonly summaryOverview: string | null;
    readonly toolsUsed: readonly string[];
    readonly startedAt: Date | null;
    readonly publishedAt: Date | null;
    readonly closedAt: Date | null;
    readonly auditee: {
      readonly id: string;
      readonly name: string;
      readonly isSelf: boolean;
    };
    readonly lead: {
      readonly id: string;
      readonly name: string;
    };
    readonly targets: readonly {
      readonly id: string;
      readonly name: string;
      readonly type: TargetType;
      readonly environment: string;
    }[];
    readonly templates: readonly TemplateContent[];
    readonly assigneeUserIds: readonly string[];
    readonly auditorNames: readonly string[];
    readonly responderUserIds: readonly string[];
    readonly sharedViewerUserIds: readonly string[];
    readonly frameworkKeys: readonly string[];
  };
  readonly items: readonly ReportAuditItemInput[];
  readonly findings: readonly ReportFindingInput[];
  readonly actions: readonly ReportActionInput[];
  readonly persistedFollowUps: readonly ReportFollowUpInput[];
  readonly evidence: readonly ReportEvidenceInput[];
  readonly complianceFrameworks: readonly ReportComplianceFrameworkInput[];
  readonly evidenceRequests: readonly ReportEvidenceRequestInput[];
  readonly correctiveActionPlans: readonly ReportCapInput[];
  readonly attackSteps: readonly ReportAttackStepInput[];
  readonly seCampaigns: readonly ReportSeCampaignInput[];
  readonly retestItems: readonly LoadedRetestItemInput[];
  readonly assets: readonly ReportAssetInput[];
  readonly riskEntries: readonly ReportRiskEntryInput[];
  readonly timelineEntries: readonly ReportTimelineEntryInput[];
  readonly gateData: PublishGateData;
  readonly snapshots: readonly ReportSnapshotRecord[];
}

const MAX_SHARE_LINK_DAYS = 30;
const MS_PER_DAY = 86_400_000;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/i;

type PrismaTxClient = Parameters<Parameters<PrismaClient['$transaction']>[0]>[0];
type PrismaClientOrTx = PrismaClient | PrismaTxClient;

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

function extractOpinionDecidedById(opinion: unknown): string | null {
  if (typeof opinion !== 'object' || opinion === null || Array.isArray(opinion)) {
    return null;
  }
  const decidedById = (opinion as Record<string, unknown>)['decidedById'];
  return typeof decidedById === 'string' && decidedById.trim().length > 0
    ? decidedById.trim()
    : null;
}

async function loadReportSourceTx(
  tx: PrismaClientOrTx,
  cleanOrgId: string,
  auditId: string,
): Promise<LoadedAuditReportSource> {
  const cleanAuditId = requireId(auditId, 'auditId');

  const [orgRow, auditRow] = await Promise.all([
    tx.organization.findFirst({
      where: { id: cleanOrgId },
      select: {
        id: true,
        name: true,
        settings: true,
      },
    }),
    tx.audit.findFirst({
      where: {
        id: cleanAuditId,
        orgId: cleanOrgId,
        deletedAt: null,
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
              },
            },
          },
        },
        responders: {
          select: {
            userId: true,
          },
        },
        frameworks: {
          include: {
            framework: {
              include: {
                controls: {
                  orderBy: { controlId: 'asc' },
                },
              },
            },
          },
          orderBy: { frameworkId: 'asc' },
        },
      },
    }),
  ]);

  if (!orgRow || !auditRow) {
    throw new NotFoundError('Audit not found');
  }

  const [
    itemRows,
    findingRows,
    actionRows,
    evidenceRows,
    scheduledRows,
    controlRows,
    evidenceRequestRows,
    attackStepRows,
    seRows,
    retestRows,
    assetRows,
    riskRows,
    timelineRows,
    snapshotRows,
  ] = await Promise.all([
    tx.auditItem.findMany({
      where: {
        auditId: auditRow.id,
        audit: {
          orgId: cleanOrgId,
          deletedAt: null,
        },
      },
      orderBy: [{ sortOrder: 'asc' }, { id: 'asc' }],
    }),
    tx.finding.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      include: {
        findingItems: {
          include: {
            auditItem: {
              select: {
                id: true,
                itemKey: true,
              },
            },
          },
        },
        correctiveActionPlans: {
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        },
      },
      orderBy: [{ code: 'asc' }],
    }),
    tx.action.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      include: {
        ownerUser: {
          select: {
            id: true,
            name: true,
          },
        },
        actionFindings: {
          select: {
            findingId: true,
          },
        },
      },
      orderBy: [{ dueDate: 'asc' }, { createdAt: 'asc' }, { id: 'asc' }],
    }),
    tx.evidence.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    }),
    tx.scheduledAudit.findMany({
      where: {
        orgId: cleanOrgId,
        sourceAuditId: auditRow.id,
      },
      include: {
        target: {
          select: {
            id: true,
            name: true,
          },
        },
      },
      orderBy: [{ dueDate: 'asc' }, { id: 'asc' }],
    }),
    tx.auditControlStatus.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      include: {
        frameworkControl: {
          select: {
            id: true,
            controlId: true,
            title: true,
            framework: {
              select: {
                id: true,
                key: true,
                name: true,
              },
            },
          },
        },
      },
      orderBy: [{ id: 'asc' }],
    }),
    tx.evidenceRequest.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      include: {
        requestedFromUser: {
          select: {
            id: true,
            name: true,
          },
        },
      },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    }),
    tx.attackStep.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      orderBy: [{ order: 'asc' }, { id: 'asc' }],
    }),
    tx.socialEngineeringCampaign.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      orderBy: [{ id: 'asc' }],
    }),
    tx.retestItem.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      include: {
        testedBy: {
          select: {
            id: true,
            name: true,
          },
        },
      },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    }),
    tx.asset.findMany({
      where: {
        orgId: cleanOrgId,
        auditeeId: auditRow.auditeeId,
      },
      orderBy: [{ name: 'asc' }, { id: 'asc' }],
    }),
    tx.riskEntry.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      include: {
        acceptedBy: {
          select: {
            id: true,
            name: true,
          },
        },
      },
      orderBy: [{ code: 'asc' }],
    }),
    tx.timelineEntry.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      orderBy: [{ at: 'asc' }, { id: 'asc' }],
    }),
    tx.reportSnapshot.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: auditRow.id,
      },
      include: REPORT_INCLUDE,
      orderBy: { version: 'desc' },
    }),
  ]);

  // Hydrate opinion decider name (if opinion JSON stores decidedById) and risk acceptor roles
  const opinionDecidedById = extractOpinionDecidedById(auditRow.opinion);
  const acceptedByIds = [
    ...new Set(
      riskRows
        .map((row) => row.acceptedById)
        .filter((val): val is string => typeof val === 'string' && val.length > 0),
    ),
  ];
  const membershipLookupIds = [
    ...new Set([...acceptedByIds, ...(opinionDecidedById !== null ? [opinionDecidedById] : [])]),
  ];

  const roleByUserId = new Map<string, Role>();
  const nameByUserId = new Map<string, string>();
  nameByUserId.set(auditRow.lead.id, auditRow.lead.name);
  for (const entry of auditRow.assignees) {
    nameByUserId.set(entry.user.id, entry.user.name);
  }

  if (membershipLookupIds.length > 0) {
    const memberships = await tx.membership.findMany({
      where: {
        orgId: cleanOrgId,
        userId: { in: membershipLookupIds },
      },
      select: {
        userId: true,
        role: true,
        user: {
          select: {
            name: true,
          },
        },
      },
    });
    for (const m of memberships) {
      roleByUserId.set(m.userId, m.role);
      nameByUserId.set(m.userId, m.user.name);
    }
  }

  const opinionDecidedByName =
    opinionDecidedById !== null ? (nameByUserId.get(opinionDecidedById) ?? null) : null;

  // Parse templates
  const templates: TemplateContent[] = [];
  for (const at of auditRow.templates) {
    const parsed = TemplateContentSchema.safeParse(at.templateVersion.content);
    if (parsed.success) {
      templates.push({
        ...parsed.data,
        version: at.templateVersion.version,
      });
    }
  }

  // Build compliance framework inputs + gate controlStatuses
  const itemControlsByKey = new Map<string, readonly string[]>();
  for (const item of itemRows) {
    itemControlsByKey.set(item.itemKey, extractGuidanceControlRefs(item.guidance));
  }

  const persistedControlById = new Map(
    controlRows.map((row) => [row.frameworkControlId, row] as const),
  );
  const emittedControlIds = new Set<string>();
  const gateControlStatuses: Array<{
    readonly frameworkControlId: string;
    readonly controlRef: string;
    readonly derivedStatus: (typeof controlRows)[number]['derivedStatus'];
    readonly overrideStatus: (typeof controlRows)[number]['overrideStatus'];
    readonly overrideJustification: string | null;
  }> = [];

  const complianceFrameworks: ReportComplianceFrameworkInput[] = auditRow.frameworks.map((af) => {
    const controls: ReportComplianceControlInput[] = af.framework.controls.map((ctrl) => {
      emittedControlIds.add(ctrl.id);
      const controlRef = `${af.framework.key}/${ctrl.controlId}`;
      const mappedItems = itemRows.filter((item) =>
        (itemControlsByKey.get(item.itemKey) ?? []).includes(controlRef),
      );
      const liveDerived = deriveControlStatus(mappedItems.map((i) => ({ result: i.result })));
      const persisted = persistedControlById.get(ctrl.id);
      const derivedStatus =
        mappedItems.length > 0 ? liveDerived : (persisted?.derivedStatus ?? liveDerived);

      gateControlStatuses.push({
        frameworkControlId: ctrl.id,
        controlRef,
        derivedStatus,
        overrideStatus: persisted?.overrideStatus ?? null,
        overrideJustification: persisted?.overrideJustification ?? null,
      });

      return {
        controlId: ctrl.controlId,
        title: ctrl.title,
        derivedStatus,
        overrideStatus: persisted?.overrideStatus ?? null,
        overrideJustification: persisted?.overrideJustification ?? null,
        mappedItemKeys: mappedItems.map((i) => i.itemKey),
      };
    });

    return {
      key: af.framework.key,
      name: af.framework.name,
      controls,
    };
  });

  for (const row of controlRows) {
    if (emittedControlIds.has(row.frameworkControlId)) {
      continue;
    }
    gateControlStatuses.push({
      frameworkControlId: row.frameworkControlId,
      controlRef: `${row.frameworkControl.framework.key}/${row.frameworkControl.controlId}`,
      derivedStatus: row.derivedStatus,
      overrideStatus: row.overrideStatus,
      overrideJustification: row.overrideJustification,
    });
  }

  const items: ReportAuditItemInput[] = itemRows.map((row) => ({
    id: row.id,
    templateKey: row.templateKey,
    areaKey: row.areaKey,
    itemKey: row.itemKey,
    title: row.title,
    isCustom: row.isCustom,
    result: row.result,
    notes: row.notes,
    sortOrder: row.sortOrder,
  }));

  const findings: ReportFindingInput[] = findingRows.map((row) => ({
    id: row.id,
    code: row.code,
    title: row.title,
    description: row.description,
    affectedAsset: row.affectedAsset,
    affectedLocations: parseStoredFindingLocations(row.affectedLocations),
    areaKey: row.areaKey,
    linkedItemIds: row.findingItems.map((fi) => fi.auditItem.id),
    linkedItemKeys: row.findingItems.map((fi) => fi.auditItem.itemKey),
    likelihood: row.likelihood,
    impact: row.impact,
    cvssVector: row.cvssVector,
    cvssScore: row.cvssScore,
    cweId: row.cweId,
    classification: row.classification,
    stepsToReproduce: row.stepsToReproduce,
    proofRequest: row.proofRequest,
    proofResponse: row.proofResponse,
    remediation: row.remediation,
    references: row.references,
    status: row.status,
    manuallyVerified: row.manuallyVerified,
    internalOnly: row.internalOnly,
  }));

  const correctiveActionPlans: ReportCapInput[] = findingRows.flatMap((finding) =>
    finding.correctiveActionPlans.map((cap) => ({
      findingId: finding.id,
      plannedAction: cap.plannedAction,
      ownerName: cap.ownerName,
      targetDate: cap.targetDate.toISOString(),
      comment: cap.comment,
      decision: cap.decision,
      decisionComment: cap.decisionComment,
    })),
  );

  const actions: ReportActionInput[] = actionRows.map((row) => {
    const parsedExternal = ExternalOwnerSchema.safeParse(row.ownerExternal);
    const ownerExternal = parsedExternal.success
      ? {
          name: parsedExternal.data.name,
          email: parsedExternal.data.email ?? null,
        }
      : null;

    return {
      id: row.id,
      title: row.title,
      description: row.description,
      linkedFindingIds: row.actionFindings.map((af) => af.findingId),
      ownerName: row.ownerUser?.name ?? null,
      ownerUserId: row.ownerUserId,
      ownerExternal,
      dueDate: row.dueDate.toISOString(),
      resources: row.resources,
      status: row.status,
    };
  });

  // Group persisted ScheduledAudit rows by (kind, dueDate ISO) into ReportFollowUpInput[]
  const auditTargetIds = auditRow.targets.map((entry) => entry.target.id);
  const followUpTargetNameById = new Map<string, string>(
    auditRow.targets.map((entry) => [entry.target.id, entry.target.name] as const),
  );
  for (const row of scheduledRows) {
    followUpTargetNameById.set(row.target.id, row.target.name);
  }
  const followUpGroupMap = new Map<
    string,
    { readonly kind: ScheduledAuditKind; readonly dueDate: string; readonly targetIds: string[] }
  >();
  for (const row of scheduledRows) {
    const dueIso = row.dueDate.toISOString();
    const key = `${row.kind}::${dueIso}`;
    const mergedTargetIds = [...new Set([row.targetId, ...auditTargetIds])];
    const existing = followUpGroupMap.get(key);
    if (existing) {
      for (const tid of mergedTargetIds) {
        if (!existing.targetIds.includes(tid)) {
          existing.targetIds.push(tid);
        }
      }
    } else {
      followUpGroupMap.set(key, {
        kind: row.kind,
        dueDate: dueIso,
        targetIds: mergedTargetIds,
      });
    }
  }
  const persistedFollowUps: ReportFollowUpInput[] = Array.from(followUpGroupMap.values()).map(
    (entry) => ({
      kind: entry.kind,
      dueDate: entry.dueDate,
      targetIds: entry.targetIds,
      targetNames: entry.targetIds.map((tid) => followUpTargetNameById.get(tid) ?? tid),
    }),
  );

  const evidence: ReportEvidenceInput[] = evidenceRows.map((row) => ({
    id: row.id,
    fileName: row.fileName,
    contentType: row.contentType,
    size: row.size,
    sha256: row.sha256,
    auditItemId: row.auditItemId,
    findingId: row.findingId,
    internalOnly: row.internalOnly,
    createdAt: row.createdAt.toISOString(),
  }));

  const evidenceRequests: ReportEvidenceRequestInput[] = evidenceRequestRows.map((row) => ({
    id: row.id,
    title: row.title,
    controlRefs: row.controlRefs,
    requestedFromName: row.requestedFromName ?? row.requestedFromUser?.name ?? null,
    dueDate: row.dueDate ? row.dueDate.toISOString() : null,
    status: row.status,
  }));

  const attackSteps: ReportAttackStepInput[] = attackStepRows.map((row) => ({
    order: row.order,
    at: row.at ? row.at.toISOString() : null,
    description: row.description,
    findingIds: row.findingIds,
    evidenceIds: row.evidenceIds,
  }));

  const seCampaigns: ReportSeCampaignInput[] = [];
  for (const row of seRows) {
    const parsedMetrics = SeCampaignMetricsSchema.safeParse(row.metrics);
    if (!parsedMetrics.success) {
      continue;
    }
    seCampaigns.push({
      type: row.type,
      startAt: row.startAt ? row.startAt.toISOString() : null,
      endAt: row.endAt ? row.endAt.toISOString() : null,
      populationSize: row.populationSize,
      metrics: parsedMetrics.data,
      notes: row.notes,
    });
  }

  const retestItems: LoadedRetestItemInput[] = retestRows
    .map((row) => ({
      id: row.id,
      sourceFindingId: row.sourceFindingId,
      sourceSnapshot: parseRetestSourceSnapshot(row.sourceSnapshot),
      outcome: row.outcome,
      notes: row.notes,
      evidenceIds: [...row.evidenceIds],
      testedByName: row.testedBy?.name ?? null,
      testedAt: row.testedAt,
      appliedAt: row.appliedAt,
    }))
    .sort(
      (a, b) =>
        a.sourceSnapshot.code.localeCompare(b.sourceSnapshot.code) || a.id.localeCompare(b.id),
    );

  const assets: ReportAssetInput[] = assetRows.map((row) => ({
    id: row.id,
    name: row.name,
    type: row.type,
    owner: row.owner,
    confidentiality: row.confidentiality,
    integrity: row.integrity,
    availability: row.availability,
  }));

  const riskEntries: ReportRiskEntryInput[] = riskRows.map((row) => ({
    id: row.id,
    code: row.code,
    title: row.title,
    assetIds: row.assetIds,
    threat: row.threat,
    vulnerability: row.vulnerability,
    existingControls: row.existingControls,
    inherentLikelihood: row.inherentLikelihood,
    inherentImpact: row.inherentImpact,
    residualLikelihood: row.residualLikelihood,
    residualImpact: row.residualImpact,
    treatment: row.treatment,
    treatmentDetails: row.treatmentDetails,
    ownerName: row.ownerName,
    dueDate: row.dueDate ? row.dueDate.toISOString() : null,
    acceptedByName: row.acceptedBy?.name ?? null,
    acceptedByExternal: row.acceptedByExternal,
    acceptedAt: row.acceptedAt ? row.acceptedAt.toISOString() : null,
    status: row.status,
    findingIds: row.findingIds,
  }));

  const timelineEntries: ReportTimelineEntryInput[] = timelineRows.map((row) => ({
    at: row.at.toISOString(),
    description: row.description,
    source: row.source,
    evidenceIds: row.evidenceIds,
  }));

  const findingIdsWithEvidence = new Set<string>();
  for (const ev of evidenceRows) {
    if (ev.findingId !== null) {
      findingIdsWithEvidence.add(ev.findingId);
    }
  }

  const gateData: PublishGateData = {
    summaryOverviewIsAiDraft: auditRow.summaryOverviewIsAiDraft,
    hasReviewedSummaryOverview:
      !auditRow.summaryOverviewIsAiDraft &&
      typeof auditRow.summaryOverview === 'string' &&
      auditRow.summaryOverview.trim().length > 0,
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
        findingIdsWithEvidence.has(row.id),
    })),
    controlStatuses: gateControlStatuses,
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
    retestItems: retestItems.map((item) => ({
      id: item.id,
      code: item.sourceSnapshot.code,
      outcome: item.outcome,
    })),
  };

  const auditorNameSet = new Set<string>([auditRow.lead.name]);
  for (const assignee of auditRow.assignees) {
    auditorNameSet.add(assignee.user.name);
  }

  return {
    org: {
      id: orgRow.id,
      name: orgRow.name,
      settings: orgRow.settings,
    },
    audit: {
      id: auditRow.id,
      orgId: auditRow.orgId,
      auditeeId: auditRow.auditeeId,
      title: auditRow.title,
      status: auditRow.status,
      party: auditRow.party,
      objectives: auditRow.objectives,
      partyDetails: auditRow.partyDetails,
      objectiveDetails: auditRow.objectiveDetails,
      opinion: auditRow.opinion,
      opinionDecidedByName,
      scope: auditRow.scope,
      authorization: auditRow.authorization,
      methodology: auditRow.methodology,
      summaryOverview: auditRow.summaryOverviewIsAiDraft ? null : auditRow.summaryOverview,
      toolsUsed: auditRow.toolsUsed,
      startedAt: auditRow.startedAt,
      publishedAt: auditRow.publishedAt,
      closedAt: auditRow.closedAt,
      auditee: auditRow.auditee,
      lead: auditRow.lead,
      targets: auditRow.targets.map((entry) => entry.target),
      templates,
      assigneeUserIds: auditRow.assignees.map((entry) => entry.user.id),
      auditorNames: Array.from(auditorNameSet),
      responderUserIds: auditRow.responders.map((entry) => entry.userId),
      sharedViewerUserIds: auditRow.sharedWithViewerIds,
      frameworkKeys: auditRow.frameworks.map((entry) => entry.framework.key),
    },
    items,
    findings,
    actions,
    persistedFollowUps,
    evidence,
    complianceFrameworks,
    evidenceRequests,
    correctiveActionPlans,
    attackSteps,
    seCampaigns,
    retestItems,
    assets,
    riskEntries,
    timelineEntries,
    gateData,
    snapshots: snapshotRows,
  };
}

function parseOrgSettingsForFollowUps(raw: unknown): OrgSettings {
  const parsed = OrgSettingsSchema.safeParse(raw);
  return parsed.success ? parsed.data : OrgSettingsSchema.parse({});
}

async function ensureProposedScheduledAuditsInTx(
  tx: PrismaClientOrTx,
  cleanOrgId: string,
  source: LoadedAuditReportSource,
  publishTimestamp: Date,
): Promise<readonly ScheduledAuditSummaryRecord[]> {
  const existing = await tx.scheduledAudit.findMany({
    where: {
      orgId: cleanOrgId,
      sourceAuditId: source.audit.id,
    },
    include: SCHEDULED_AUDIT_SUMMARY_INCLUDE,
    orderBy: [{ dueDate: 'asc' }, { id: 'asc' }],
  });
  if (existing.length > 0) {
    return existing;
  }

  const orgSettings = parseOrgSettingsForFollowUps(source.org.settings);
  const reportableFindings = source.findings.filter(
    (f) => !f.internalOnly && f.status !== FindingStatus.FALSE_POSITIVE,
  );
  const enrichedFindings = attachActionDueDatesToFindings(reportableFindings, source.actions);
  const proposals = proposeFollowUps(
    {
      id: source.audit.id,
      targetIds: source.audit.targets.map((t) => t.id),
      publishedAt: publishTimestamp,
      retestItems: source.retestItems,
    },
    enrichedFindings,
    orgSettings,
    publishTimestamp,
  );

  const createdRows: ScheduledAuditSummaryRecord[] = [];
  for (const proposal of proposals) {
    const targetId = proposal.targetId ?? source.audit.targets[0]?.id ?? null;
    if (!targetId) {
      continue;
    }
    const created = await tx.scheduledAudit.create({
      data: {
        orgId: cleanOrgId,
        targetId,
        sourceAuditId: source.audit.id,
        kind: proposal.kind,
        dueDate: proposal.dueDate,
      },
      include: SCHEDULED_AUDIT_SUMMARY_INCLUDE,
    });
    createdRows.push(created);
  }

  createdRows.sort((a, b) => a.dueDate.getTime() - b.dueDate.getTime());
  return createdRows;
}

export function createReportsRepository(db: PrismaClient) {
  return {
    async listByAudit(orgId: string, auditId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);

      return db.reportSnapshot.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
        },
        include: REPORT_INCLUDE,
        orderBy: { version: 'desc' },
      });
    },

    async getById(orgId: string, reportId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanReportId = requireId(reportId, 'reportId');
      const report = await db.reportSnapshot.findFirst({
        where: {
          id: cleanReportId,
          orgId: cleanOrgId,
          audit: {
            deletedAt: null,
          },
        },
        include: REPORT_INCLUDE,
      });
      if (!report) {
        throw new NotFoundError('Report snapshot not found');
      }
      return report;
    },

    async loadReportSource(orgId: string, auditId: string): Promise<LoadedAuditReportSource> {
      const cleanOrgId = requireOrgId(orgId);
      return loadReportSourceTx(db, cleanOrgId, auditId);
    },

    async publishAuditSnapshot<TExtra = undefined>(
      orgId: string,
      auditId: string,
      options: {
        readonly publishedById: string;
        readonly now?: Date;
        readonly buildSnapshotInTx: (args: {
          readonly source: LoadedAuditReportSource;
          readonly publishedAt: Date;
        }) => {
          readonly model: ReportModel;
          readonly markdown: string;
          readonly extra?: TExtra;
        };
      },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      const now = options.now ?? new Date();

      try {
        return await db.$transaction(async (tx) => {
          // 1. Acquire PostgreSQL row lock on Audit to serialize against concurrent item/finding/action/status mutations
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

          const publisher = await requireMemberUserInOrg(
            tx,
            cleanOrgId,
            options.publishedById,
            'publishedById',
          );

          if (lockedAudit.status === 'CLOSED' || lockedAudit.status === 'ARCHIVED') {
            throw new ConflictError(`Cannot publish report while audit is ${lockedAudit.status}`);
          }
          if (lockedAudit.status !== 'IN_REVIEW' && lockedAudit.status !== 'PUBLISHED') {
            throw new ConflictError(
              `Audit must be IN_REVIEW to publish (current status: ${lockedAudit.status})`,
            );
          }

          // 2. Load full audit report source + publish gate data inside the locked transaction
          const source = await loadReportSourceTx(tx, cleanOrgId, cleanAuditId);

          // 3. Evaluate RBAC, canTransition / publishBlockers, ReportModel, and Markdown via caller callback
          const built = options.buildSnapshotInTx({
            source,
            publishedAt: now,
          });
          if (built.markdown.trim().length === 0) {
            throw new RepositoryValidationError('Report markdown must not be empty');
          }

          // 4. Transition IN_REVIEW -> PUBLISHED (startedAt was already set on DRAFT -> IN_PROGRESS);
          //    on PUBLISHED republish, leave Audit.publishedAt untouched if already stamped.
          let auditPublishedAt = source.audit.publishedAt ?? now;
          if (source.audit.status === 'IN_REVIEW') {
            auditPublishedAt = now;
            await tx.audit.update({
              where: { id: source.audit.id },
              data: {
                status: 'PUBLISHED',
                publishedAt: now,
              },
            });
          } else if (source.audit.publishedAt === null) {
            auditPublishedAt = now;
            await tx.audit.update({
              where: { id: source.audit.id },
              data: {
                publishedAt: now,
              },
            });
          }

          await applyRetestOutcomesOnPublishTx(tx, {
            orgId: cleanOrgId,
            retestAuditId: source.audit.id,
            actorUserId: publisher.userId,
            now: auditPublishedAt,
          });

          // 5. Ensure proposed ScheduledAudit follow-up rows exist on initial publish (FR-52, PLAN 6.3)
          const scheduledAudits = await ensureProposedScheduledAuditsInTx(
            tx,
            cleanOrgId,
            source,
            auditPublishedAt,
          );

          // 6. Persist frozen ReportSnapshot version (n + 1)
          const latestVersion = source.snapshots[0]?.version ?? 0;
          const nextVersion = latestVersion + 1;

          const snapshot = await tx.reportSnapshot.create({
            data: {
              orgId: cleanOrgId,
              auditId: source.audit.id,
              version: nextVersion,
              data: toInputJson(built.model),
              markdown: built.markdown,
              htmlKey: null,
              pdfKey: null,
              publishedById: publisher.userId,
              publishedAt: now,
            },
            include: REPORT_INCLUDE,
          });

          return {
            snapshot,
            scheduledAudits,
            previousStatus: source.audit.status,
            publishedAt: auditPublishedAt,
            model: built.model,
            extra: built.extra,
          };
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('A concurrent report snapshot version already exists');
        }
        throw err;
      }
    },

    async createSnapshot(orgId: string, auditId: string, input: CreateReportSnapshotInput) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');
      if (input.markdown.trim().length === 0) {
        throw new RepositoryValidationError('Report markdown must not be empty');
      }

      try {
        return await db.$transaction(async (tx) => {
          // 1. Cross-tenant guard + Audit FOR UPDATE lock to serialize snapshot version allocation
          const lockedRows = await tx.$queryRaw<Array<{ id: string }>>(Prisma.sql`
            SELECT "id"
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

          // 2. Cross-tenant guard: publishedById MUST be a member of cleanOrgId
          const publisher = await requireMemberUserInOrg(
            tx,
            cleanOrgId,
            input.publishedById,
            'publishedById',
          );

          const latest = await tx.reportSnapshot.findFirst({
            where: { orgId: cleanOrgId, auditId: lockedAudit.id },
            orderBy: { version: 'desc' },
            select: { version: true },
          });
          const nextVersion = (latest?.version ?? 0) + 1;

          return tx.reportSnapshot.create({
            data: {
              orgId: cleanOrgId,
              auditId: lockedAudit.id,
              version: nextVersion,
              data: toInputJson(input.data),
              markdown: input.markdown,
              htmlKey: input.htmlKey ?? null,
              pdfKey: input.pdfKey ?? null,
              publishedById: publisher.userId,
              ...(input.publishedAt !== undefined ? { publishedAt: input.publishedAt } : {}),
            },
            include: REPORT_INCLUDE,
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('A concurrent report snapshot version already exists');
        }
        throw err;
      }
    },

    async createInitialSnapshotIfMissing(
      orgId: string,
      auditId: string,
      options: {
        readonly publishedById: string;
        readonly buildFromSourceInTx: (source: LoadedAuditReportSource) => {
          readonly data: ReportModel | Record<string, unknown>;
          readonly markdown: string;
          readonly publishedAt?: Date;
        };
      },
    ): Promise<ReportSnapshotRecord | null> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanAuditId = requireId(auditId, 'auditId');

      try {
        return await db.$transaction(async (tx) => {
          const lockedRows = await tx.$queryRaw<Array<{ id: string }>>(Prisma.sql`
            SELECT "id"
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

          const existing = await tx.reportSnapshot.findFirst({
            where: { orgId: cleanOrgId, auditId: lockedAudit.id },
            select: { id: true },
          });
          if (existing) {
            return null;
          }

          const publisher = await requireMemberUserInOrg(
            tx,
            cleanOrgId,
            options.publishedById,
            'publishedById',
          );
          const source = await loadReportSourceTx(tx, cleanOrgId, lockedAudit.id);
          const built = options.buildFromSourceInTx(source);
          if (built.markdown.trim().length === 0) {
            throw new RepositoryValidationError('Report markdown must not be empty');
          }

          const effectiveInitialPublishedAt =
            built.publishedAt ?? source.audit.publishedAt ?? new Date();

          await applyRetestOutcomesOnPublishTx(tx, {
            orgId: cleanOrgId,
            retestAuditId: source.audit.id,
            actorUserId: publisher.userId,
            now: effectiveInitialPublishedAt,
          });

          await ensureProposedScheduledAuditsInTx(
            tx,
            cleanOrgId,
            source,
            effectiveInitialPublishedAt,
          );

          return tx.reportSnapshot.create({
            data: {
              orgId: cleanOrgId,
              auditId: lockedAudit.id,
              version: 1,
              data: toInputJson(built.data),
              markdown: built.markdown,
              htmlKey: null,
              pdfKey: null,
              publishedById: publisher.userId,
              ...(built.publishedAt !== undefined ? { publishedAt: built.publishedAt } : {}),
            },
            include: REPORT_INCLUDE,
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          return null;
        }
        throw err;
      }
    },

    async updateArtifactKeys(
      orgId: string,
      reportId: string,
      keys: { readonly htmlKey?: string | null; readonly pdfKey?: string | null },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      return db.$transaction(async (tx) => {
        const existing = await requireReportInOrg(tx, cleanOrgId, reportId);
        return tx.reportSnapshot.update({
          where: { id: existing.id },
          data: {
            ...(keys.htmlKey !== undefined ? { htmlKey: keys.htmlKey } : {}),
            ...(keys.pdfKey !== undefined ? { pdfKey: keys.pdfKey } : {}),
          },
          include: REPORT_INCLUDE,
        });
      });
    },

    async listShareLinks(
      orgId: string,
      reportId: string,
    ): Promise<readonly ShareLinkSummaryRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const report = await requireReportInOrg(db, cleanOrgId, reportId);
      return db.shareLink.findMany({
        where: {
          orgId: cleanOrgId,
          reportId: report.id,
        },
        include: SHARE_LINK_SUMMARY_INCLUDE,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
    },

    async getShareLinkById(orgId: string, shareLinkId: string): Promise<ShareLinkSummaryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanShareLinkId = requireId(shareLinkId, 'shareLinkId');
      const existing = await db.shareLink.findFirst({
        where: {
          id: cleanShareLinkId,
          orgId: cleanOrgId,
        },
        include: SHARE_LINK_SUMMARY_INCLUDE,
      });
      if (!existing) {
        throw new NotFoundError('Share link not found');
      }
      return existing;
    },

    async createShareLink(
      orgId: string,
      reportId: string,
      input: CreateShareLinkInput,
      now: Date = new Date(),
      options?: { readonly requirePublishedAudit?: boolean },
    ): Promise<ShareLinkSummaryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const tokenHash = input.tokenHash.trim().toLowerCase();
      if (!SHA256_HEX_REGEX.test(tokenHash)) {
        throw new RepositoryValidationError(
          'Share link tokenHash must be a 64-character SHA-256 hex string',
        );
      }
      if (
        !(input.expiresAt instanceof Date) ||
        Number.isNaN(input.expiresAt.getTime()) ||
        input.expiresAt.getTime() <= now.getTime() ||
        input.expiresAt.getTime() - now.getTime() > MAX_SHARE_LINK_DAYS * MS_PER_DAY
      ) {
        throw new RepositoryValidationError(
          `Share link expiresAt must be in the future and at most ${MAX_SHARE_LINK_DAYS} days from now`,
        );
      }

      try {
        return await db.$transaction(async (tx) => {
          // Cross-tenant guard: reportId MUST belong to cleanOrgId
          const report = await requireReportInOrg(tx, cleanOrgId, reportId);

          if (options?.requirePublishedAudit) {
            const lockedAudits = await tx.$queryRaw<
              Array<{
                id: string;
                status: AuditStatus;
                deletedAt: Date | null;
              }>
            >(Prisma.sql`
              SELECT "id", "status", "deletedAt"
              FROM "Audit"
              WHERE "id" = ${report.auditId}
                AND "orgId" = ${cleanOrgId}
              FOR SHARE
            `);
            const parentAudit = lockedAudits[0];
            if (!parentAudit || parentAudit.deletedAt !== null) {
              throw new NotFoundError('Report snapshot not found');
            }
            if (parentAudit.status !== 'PUBLISHED' && parentAudit.status !== 'CLOSED') {
              throw new ConflictError(
                `Cannot create a share link while parent audit is ${parentAudit.status}`,
              );
            }
          }

          return tx.shareLink.create({
            data: {
              orgId: cleanOrgId,
              reportId: report.id,
              tokenHash,
              expiresAt: input.expiresAt,
            },
            include: SHARE_LINK_SUMMARY_INCLUDE,
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('Share link tokenHash already exists');
        }
        throw err;
      }
    },

    async revokeShareLink(
      orgId: string,
      shareLinkId: string,
      revokedAt: Date = new Date(),
    ): Promise<ShareLinkSummaryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanShareLinkId = requireId(shareLinkId, 'shareLinkId');

      return db.$transaction(async (tx) => {
        const existing = await tx.shareLink.findFirst({
          where: { id: cleanShareLinkId, orgId: cleanOrgId },
        });
        if (!existing) {
          throw new NotFoundError('Share link not found');
        }
        return tx.shareLink.update({
          where: { id: existing.id },
          data: { revokedAt: existing.revokedAt ?? revokedAt },
          include: SHARE_LINK_SUMMARY_INCLUDE,
        });
      });
    },

    async getActiveShareLinkByTokenHash(
      orgId: string,
      tokenHash: string,
      now: Date = new Date(),
    ): Promise<ShareLinkWithReportRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanHash = tokenHash.trim().toLowerCase();
      if (!SHA256_HEX_REGEX.test(cleanHash)) {
        throw new NotFoundError('Share link not found');
      }

      const shareLink = await db.shareLink.findFirst({
        where: {
          orgId: cleanOrgId,
          tokenHash: cleanHash,
        },
        include: SHARE_LINK_WITH_REPORT_INCLUDE,
      });

      if (
        !shareLink ||
        shareLink.revokedAt !== null ||
        shareLink.expiresAt.getTime() <= now.getTime() ||
        shareLink.report.orgId !== cleanOrgId ||
        shareLink.report.audit.orgId !== cleanOrgId ||
        shareLink.report.audit.deletedAt !== null ||
        (shareLink.report.audit.status !== 'PUBLISHED' &&
          shareLink.report.audit.status !== 'CLOSED')
      ) {
        throw new NotFoundError('Share link not found');
      }

      return shareLink;
    },

    async listScheduledAudits(
      orgId: string,
      filter?: ListScheduledAuditsFilter,
    ): Promise<readonly ScheduledAuditSummaryRecord[]> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanSourceAuditId =
        filter?.sourceAuditId !== undefined
          ? requireId(filter.sourceAuditId, 'sourceAuditId')
          : undefined;
      const cleanAssigneeId =
        filter?.assigneeUserId !== undefined
          ? requireId(filter.assigneeUserId, 'assigneeUserId')
          : undefined;

      if (cleanSourceAuditId !== undefined) {
        await requireAuditInOrg(db, cleanOrgId, cleanSourceAuditId);
      }

      const rows = await db.scheduledAudit.findMany({
        where: {
          orgId: cleanOrgId,
          ...(cleanSourceAuditId !== undefined ? { sourceAuditId: cleanSourceAuditId } : {}),
          ...(cleanAssigneeId !== undefined
            ? {
                sourceAudit: {
                  deletedAt: null,
                  assignees: {
                    some: {
                      userId: cleanAssigneeId,
                    },
                  },
                },
              }
            : {
                OR: [{ sourceAuditId: null }, { sourceAudit: { deletedAt: null } }],
              }),
        },
        include: SCHEDULED_AUDIT_SUMMARY_INCLUDE,
        orderBy: [{ dueDate: 'asc' }, { id: 'asc' }],
      });

      if (filter?.pendingOnly) {
        return rows.filter(
          (row) => row.createdAudit === null || row.createdAudit.deletedAt !== null,
        );
      }

      return rows;
    },

    async getScheduledAuditById(
      orgId: string,
      followUpId: string,
    ): Promise<ScheduledAuditSummaryRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanId = requireId(followUpId, 'followUpId');
      const row = await db.scheduledAudit.findFirst({
        where: {
          id: cleanId,
          orgId: cleanOrgId,
          OR: [{ sourceAuditId: null }, { sourceAudit: { deletedAt: null } }],
        },
        include: SCHEDULED_AUDIT_SUMMARY_INCLUDE,
      });
      if (!row) {
        throw new NotFoundError('Scheduled follow-up audit not found');
      }
      return row;
    },

    async getScheduledAuditForPrefill(
      orgId: string,
      followUpId: string,
    ): Promise<ScheduledAuditPrefillRecord> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanId = requireId(followUpId, 'followUpId');
      const row = await db.scheduledAudit.findFirst({
        where: {
          id: cleanId,
          orgId: cleanOrgId,
          OR: [{ sourceAuditId: null }, { sourceAudit: { deletedAt: null } }],
        },
        include: SCHEDULED_AUDIT_PREFILL_INCLUDE,
      });
      if (!row) {
        throw new NotFoundError('Scheduled follow-up audit not found');
      }
      return row;
    },

    async updateScheduledAuditDueDate(
      orgId: string,
      followUpId: string,
      dueDate: Date,
    ): Promise<{
      readonly updated: ScheduledAuditSummaryRecord;
      readonly previousDueDate: Date;
    }> {
      const cleanOrgId = requireOrgId(orgId);
      const cleanId = requireId(followUpId, 'followUpId');
      if (!(dueDate instanceof Date) || Number.isNaN(dueDate.getTime())) {
        throw new RepositoryValidationError('Invalid scheduled audit dueDate');
      }

      return db.$transaction(async (tx) => {
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            dueDate: Date;
            sourceAuditId: string | null;
            sourceAuditStatus: AuditStatus | null;
            sourceAuditDeletedAt: Date | null;
            createdAuditId: string | null;
            createdAuditDeletedAt: Date | null;
          }>
        >(Prisma.sql`
          SELECT
            sa."id",
            sa."dueDate",
            sa."sourceAuditId",
            src."status" AS "sourceAuditStatus",
            src."deletedAt" AS "sourceAuditDeletedAt",
            sa."createdAuditId",
            ca."deletedAt" AS "createdAuditDeletedAt"
          FROM "ScheduledAudit" sa
          LEFT JOIN "Audit" src ON src."id" = sa."sourceAuditId"
          LEFT JOIN "Audit" ca ON ca."id" = sa."createdAuditId"
          WHERE sa."id" = ${cleanId}
            AND sa."orgId" = ${cleanOrgId}
          FOR UPDATE OF sa
        `);
        const locked = lockedRows[0];
        if (!locked || (locked.sourceAuditId !== null && locked.sourceAuditDeletedAt !== null)) {
          throw new NotFoundError('Scheduled follow-up audit not found');
        }
        if (locked.sourceAuditStatus === 'ARCHIVED') {
          throw new ConflictError('Cannot update follow-up dates while source audit is ARCHIVED');
        }
        if (locked.createdAuditId !== null && locked.createdAuditDeletedAt === null) {
          throw new ConflictError(
            'Cannot update follow-up due date after the follow-up audit has already been started',
          );
        }

        const updated = await tx.scheduledAudit.update({
          where: { id: locked.id },
          data: {
            dueDate,
          },
          include: SCHEDULED_AUDIT_SUMMARY_INCLUDE,
        });

        return {
          updated,
          previousDueDate: locked.dueDate,
        };
      });
    },

    async createScheduledAudit(orgId: string, input: CreateScheduledAuditInput) {
      const cleanOrgId = requireOrgId(orgId);
      const parsedKind = ScheduledAuditKindSchema.safeParse(input.kind);
      if (!parsedKind.success) {
        throw new RepositoryValidationError('Invalid scheduled audit kind');
      }
      if (!(input.dueDate instanceof Date) || Number.isNaN(input.dueDate.getTime())) {
        throw new RepositoryValidationError('Invalid scheduled audit dueDate');
      }

      return db.$transaction(async (tx) => {
        // Cross-tenant guards: targetId and optional sourceAuditId MUST belong to cleanOrgId
        const target = await requireTargetInOrg(tx, cleanOrgId, input.targetId);

        let sourceAuditId: string | null = null;
        if (input.sourceAuditId !== undefined && input.sourceAuditId !== null) {
          const sourceAudit = await requireAuditInOrg(tx, cleanOrgId, input.sourceAuditId);
          sourceAuditId = sourceAudit.id;
        }

        return tx.scheduledAudit.create({
          data: {
            orgId: cleanOrgId,
            targetId: target.id,
            sourceAuditId,
            kind: parsedKind.data,
            dueDate: input.dueDate,
          },
        });
      });
    },
  };
}

export type ReportsRepository = ReturnType<typeof createReportsRepository>;
