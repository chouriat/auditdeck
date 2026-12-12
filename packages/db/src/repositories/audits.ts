import {
  AuditObjectiveSchema,
  AuditPartySchema,
  AuditStatusSchema,
  type AuditObjective,
  type AuditParty,
  type AuditStatus,
  type GeneratedAuditItem,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';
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
  requireVisibleTemplateVersions,
  toInputJson,
} from './_guards.js';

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
  readonly assigneeIds?: readonly string[];
  readonly responderIds?: readonly string[];
  readonly initialItems?: readonly GeneratedAuditItem[];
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
  readonly startedAt?: Date | null;
  readonly publishedAt?: Date | null;
  readonly closedAt?: Date | null;
}

export interface ListAuditsFilter {
  readonly status?: AuditStatus;
  readonly party?: AuditParty;
  readonly objective?: AuditObjective;
  readonly auditeeId?: string;
  readonly assigneeUserId?: string;
  readonly responderUserId?: string;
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
} as const;

export function createAuditsRepository(db: PrismaClient) {
  return {
    async list(orgId: string, filter?: ListAuditsFilter) {
      const cleanOrgId = requireOrgId(orgId);
      return db.audit.findMany({
        where: {
          orgId: cleanOrgId,
          deletedAt: null,
          ...(filter?.status !== undefined ? { status: filter.status } : {}),
          ...(filter?.party !== undefined ? { party: filter.party } : {}),
          ...(filter?.objective !== undefined ? { objectives: { has: filter.objective } } : {}),
          ...(filter?.auditeeId !== undefined
            ? { auditeeId: requireId(filter.auditeeId, 'auditeeId') }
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
        },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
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

        // 3. Verify all targets belong to orgId AND to the selected auditee (SPEC FR-92)
        const targetsInOrg = await tx.target.findMany({
          where: {
            id: { in: [...uniqueTargetIds] },
            orgId: cleanOrgId,
          },
          select: {
            id: true,
            auditeeId: true,
          },
        });
        if (targetsInOrg.length !== uniqueTargetIds.length) {
          throw new NotFoundError('Target not found');
        }
        if (targetsInOrg.some((t) => t.auditeeId !== auditee.id)) {
          throw new RepositoryValidationError('All audit targets must belong to the audit auditee');
        }

        // 4. Verify all template versions are system or owned by orgId, then lock them (FR-21)
        const templateVersions = await requireVisibleTemplateVersions(
          tx,
          cleanOrgId,
          uniqueTemplateVersionIds,
        );
        await tx.templateVersion.updateMany({
          where: { id: { in: templateVersions.map((tv) => tv.id) } },
          data: { locked: true },
        });

        // 5. Verify optional frameworks, assignees, and responders belong to / are visible to orgId
        const frameworkIds = await requireVisibleFrameworks(
          tx,
          cleanOrgId,
          input.frameworkIds ?? [],
        );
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
            ...(input.initialItems && input.initialItems.length > 0
              ? {
                  items: {
                    create: input.initialItems.map((item) => ({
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
          },
          include: AUDIT_DETAIL_INCLUDE,
        });

        return created;
      });
    },

    async update(orgId: string, auditId: string, input: UpdateAuditRepoInput) {
      const cleanOrgId = requireOrgId(orgId);

      return db.$transaction(async (tx) => {
        const existing = await requireAuditInOrg(tx, cleanOrgId, auditId);

        if (
          (input.party !== undefined || input.objectives !== undefined) &&
          existing.status !== 'DRAFT'
        ) {
          throw new ConflictError(
            'Audit party and objectives can only be modified while the audit is in DRAFT',
          );
        }

        let nextLeadId = existing.leadId;
        if (input.leadId !== undefined && input.leadId !== existing.leadId) {
          const leadMember = await requireMemberUserInOrg(tx, cleanOrgId, input.leadId, 'leadId');
          nextLeadId = leadMember.userId;
        }

        let nextStatus = existing.status;
        if (input.status !== undefined) {
          const parsedStatus = AuditStatusSchema.safeParse(input.status);
          if (!parsedStatus.success) {
            throw new RepositoryValidationError('Invalid audit status');
          }
          nextStatus = parsedStatus.data;
        }

        const nextTitle = input.title !== undefined ? input.title.trim() : existing.title;
        if (nextTitle.length === 0) {
          throw new RepositoryValidationError('Audit title must not be empty');
        }

        return tx.audit.update({
          where: { id: existing.id },
          data: {
            title: nextTitle,
            status: nextStatus,
            leadId: nextLeadId,
            ...(input.party !== undefined ? { party: AuditPartySchema.parse(input.party) } : {}),
            ...(input.objectives !== undefined
              ? {
                  objectives: input.objectives.map((o) => AuditObjectiveSchema.parse(o)),
                }
              : {}),
            ...(input.partyDetails !== undefined
              ? { partyDetails: toInputJson(input.partyDetails) }
              : {}),
            ...(input.objectiveDetails !== undefined
              ? { objectiveDetails: toInputJson(input.objectiveDetails) }
              : {}),
            ...(input.opinion !== undefined
              ? {
                  opinion: input.opinion === null ? Prisma.DbNull : toInputJson(input.opinion),
                }
              : {}),
            ...(input.scope !== undefined ? { scope: toInputJson(input.scope) } : {}),
            ...(input.authorization !== undefined
              ? {
                  authorization:
                    input.authorization === null ? Prisma.DbNull : toInputJson(input.authorization),
                }
              : {}),
            ...(input.methodology !== undefined
              ? { methodology: input.methodology?.trim() || null }
              : {}),
            ...(input.toolsUsed !== undefined
              ? {
                  toolsUsed: input.toolsUsed.map((t) => t.trim()).filter((t) => t.length > 0),
                }
              : {}),
            ...(input.startedAt !== undefined ? { startedAt: input.startedAt } : {}),
            ...(input.publishedAt !== undefined ? { publishedAt: input.publishedAt } : {}),
            ...(input.closedAt !== undefined ? { closedAt: input.closedAt } : {}),
          },
          include: AUDIT_DETAIL_INCLUDE,
        });
      });
    },

    async setAssignees(orgId: string, auditId: string, userIds: readonly string[]): Promise<void> {
      const cleanOrgId = requireOrgId(orgId);
      await db.$transaction(async (tx) => {
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);
        const validUserIds = await requireMemberUsersInOrg(tx, cleanOrgId, userIds, 'assigneeIds');
        await tx.auditAssignee.deleteMany({ where: { auditId: audit.id } });
        if (validUserIds.length > 0) {
          await tx.auditAssignee.createMany({
            data: validUserIds.map((userId) => ({ auditId: audit.id, userId })),
          });
        }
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

    async listComments(orgId: string, auditId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const audit = await requireAuditInOrg(db, cleanOrgId, auditId);
      return db.comment.findMany({
        where: {
          orgId: cleanOrgId,
          auditId: audit.id,
        },
        include: {
          author: {
            select: {
              id: true,
              name: true,
            },
          },
        },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
    },

    async createComment(orgId: string, auditId: string, input: CreateCommentInput) {
      const cleanOrgId = requireOrgId(orgId);
      const body = input.body.trim();
      if (body.length === 0) {
        throw new RepositoryValidationError('Comment body must not be empty');
      }

      return db.$transaction(async (tx) => {
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);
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
