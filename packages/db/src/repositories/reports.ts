import {
  ScheduledAuditKindSchema,
  type ReportModel,
  type ScheduledAuditKind,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { type PrismaClient } from '../generated/prisma/client.js';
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

const REPORT_INCLUDE = {
  publishedBy: {
    select: {
      id: true,
      name: true,
    },
  },
} as const;

const MAX_SHARE_LINK_DAYS = 30;
const MS_PER_DAY = 86_400_000;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/i;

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
        where: { id: cleanReportId, orgId: cleanOrgId },
        include: REPORT_INCLUDE,
      });
      if (!report) {
        throw new NotFoundError('Report snapshot not found');
      }
      return report;
    },

    async createSnapshot(orgId: string, auditId: string, input: CreateReportSnapshotInput) {
      const cleanOrgId = requireOrgId(orgId);
      if (input.markdown.trim().length === 0) {
        throw new RepositoryValidationError('Report markdown must not be empty');
      }

      return db.$transaction(async (tx) => {
        // 1. Cross-tenant guard: auditId MUST belong to cleanOrgId
        const audit = await requireAuditInOrg(tx, cleanOrgId, auditId);

        // 2. Cross-tenant guard: publishedById MUST be a member of cleanOrgId
        const publisher = await requireMemberUserInOrg(
          tx,
          cleanOrgId,
          input.publishedById,
          'publishedById',
        );

        const latest = await tx.reportSnapshot.findFirst({
          where: { orgId: cleanOrgId, auditId: audit.id },
          orderBy: { version: 'desc' },
          select: { version: true },
        });
        const nextVersion = (latest?.version ?? 0) + 1;

        return tx.reportSnapshot.create({
          data: {
            orgId: cleanOrgId,
            auditId: audit.id,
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

    async listShareLinks(orgId: string, reportId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const report = await requireReportInOrg(db, cleanOrgId, reportId);
      return db.shareLink.findMany({
        where: {
          orgId: cleanOrgId,
          reportId: report.id,
        },
        orderBy: { createdAt: 'desc' },
      });
    },

    async createShareLink(
      orgId: string,
      reportId: string,
      input: CreateShareLinkInput,
      now: Date = new Date(),
    ) {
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

          return tx.shareLink.create({
            data: {
              orgId: cleanOrgId,
              reportId: report.id,
              tokenHash,
              expiresAt: input.expiresAt,
            },
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('Share link tokenHash already exists');
        }
        throw err;
      }
    },

    async revokeShareLink(orgId: string, shareLinkId: string, revokedAt: Date = new Date()) {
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
          data: { revokedAt },
        });
      });
    },

    async listScheduledAudits(orgId: string) {
      const cleanOrgId = requireOrgId(orgId);
      return db.scheduledAudit.findMany({
        where: { orgId: cleanOrgId },
        include: {
          target: {
            select: {
              id: true,
              name: true,
              type: true,
            },
          },
        },
        orderBy: { dueDate: 'asc' },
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
