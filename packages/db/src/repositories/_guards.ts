import { NotFoundError, RepositoryValidationError } from '../errors.js';
import { Prisma, type PrismaClient } from '../generated/prisma/client.js';

export type DbClientOrTx = PrismaClient | Prisma.TransactionClient;

export function requireOrgId(orgId: string): string {
  if (typeof orgId !== 'string') {
    throw new RepositoryValidationError('orgId is required');
  }
  const trimmed = orgId.trim();
  if (trimmed.length === 0) {
    throw new RepositoryValidationError('orgId must be a non-empty string');
  }
  return trimmed;
}

export function requireId(id: string, label: string): string {
  if (typeof id !== 'string') {
    throw new NotFoundError(`${label} not found`);
  }
  const trimmed = id.trim();
  if (trimmed.length === 0) {
    throw new NotFoundError(`${label} not found`);
  }
  return trimmed;
}

export function dedupeTrimmedIds(ids: readonly string[], label: string): readonly string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of ids) {
    const clean = requireId(raw, label);
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

export function isPrismaErrorWithCode(err: unknown, code: string): boolean {
  return err instanceof Prisma.PrismaClientKnownRequestError && err.code === code;
}

export function toInputJson(value: unknown): Prisma.InputJsonValue {
  return JSON.parse(JSON.stringify(value)) as Prisma.InputJsonValue;
}

export async function assertOrgExists(tx: DbClientOrTx, orgId: string): Promise<void> {
  const cleanOrgId = requireOrgId(orgId);
  const org = await tx.organization.findUnique({
    where: { id: cleanOrgId },
    select: { id: true },
  });
  if (!org) {
    throw new NotFoundError('Organization not found');
  }
}

export async function requireAuditeeInOrg(tx: DbClientOrTx, orgId: string, auditeeId: string) {
  const cleanOrgId = requireOrgId(orgId);
  const cleanAuditeeId = requireId(auditeeId, 'auditeeId');
  const auditee = await tx.auditee.findFirst({
    where: { id: cleanAuditeeId, orgId: cleanOrgId },
  });
  if (!auditee) {
    throw new NotFoundError('Auditee not found');
  }
  return auditee;
}

export async function requireTargetInOrg(tx: DbClientOrTx, orgId: string, targetId: string) {
  const cleanOrgId = requireOrgId(orgId);
  const cleanTargetId = requireId(targetId, 'targetId');
  const target = await tx.target.findFirst({
    where: { id: cleanTargetId, orgId: cleanOrgId },
  });
  if (!target) {
    throw new NotFoundError('Target not found');
  }
  return target;
}

export async function requireAuditInOrg(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
  options?: { readonly includeDeleted?: boolean },
) {
  const cleanOrgId = requireOrgId(orgId);
  const cleanAuditId = requireId(auditId, 'auditId');
  const audit = await tx.audit.findFirst({
    where: {
      id: cleanAuditId,
      orgId: cleanOrgId,
      ...(options?.includeDeleted ? {} : { deletedAt: null }),
    },
  });
  if (!audit) {
    throw new NotFoundError('Audit not found');
  }
  return audit;
}

export async function requireMemberUserInOrg(
  tx: DbClientOrTx,
  orgId: string,
  userId: string,
  label = 'userId',
) {
  const cleanOrgId = requireOrgId(orgId);
  const cleanUserId = requireId(userId, label);
  const membership = await tx.membership.findUnique({
    where: {
      orgId_userId: {
        orgId: cleanOrgId,
        userId: cleanUserId,
      },
    },
    include: {
      user: {
        select: {
          id: true,
          name: true,
          email: true,
          mfaEnabled: true,
        },
      },
    },
  });
  if (!membership) {
    throw new NotFoundError(`Member not found for ${label}`);
  }
  return membership;
}

export async function requireMemberUsersInOrg(
  tx: DbClientOrTx,
  orgId: string,
  userIds: readonly string[],
  label = 'userIds',
): Promise<readonly string[]> {
  const cleanOrgId = requireOrgId(orgId);
  const uniqueIds = dedupeTrimmedIds(userIds, label);
  if (uniqueIds.length === 0) {
    return [];
  }
  const count = await tx.membership.count({
    where: {
      orgId: cleanOrgId,
      userId: { in: [...uniqueIds] },
    },
  });
  if (count !== uniqueIds.length) {
    throw new NotFoundError(`One or more users in ${label} do not belong to the organization`);
  }
  return uniqueIds;
}

export async function requireItemsInAudit(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
  itemIds: readonly string[],
): Promise<readonly string[]> {
  const cleanOrgId = requireOrgId(orgId);
  const cleanAuditId = requireId(auditId, 'auditId');
  const uniqueIds = dedupeTrimmedIds(itemIds, 'itemId');
  if (uniqueIds.length === 0) {
    return [];
  }
  const count = await tx.auditItem.count({
    where: {
      id: { in: [...uniqueIds] },
      auditId: cleanAuditId,
      audit: {
        orgId: cleanOrgId,
        deletedAt: null,
      },
    },
  });
  if (count !== uniqueIds.length) {
    throw new NotFoundError('Audit item not found in audit');
  }
  return uniqueIds;
}

export async function requireFindingsInAudit(
  tx: DbClientOrTx,
  orgId: string,
  auditId: string,
  findingIds: readonly string[],
): Promise<readonly string[]> {
  const cleanOrgId = requireOrgId(orgId);
  const cleanAuditId = requireId(auditId, 'auditId');
  const uniqueIds = dedupeTrimmedIds(findingIds, 'findingId');
  if (uniqueIds.length === 0) {
    return [];
  }
  const count = await tx.finding.count({
    where: {
      id: { in: [...uniqueIds] },
      orgId: cleanOrgId,
      auditId: cleanAuditId,
      audit: {
        orgId: cleanOrgId,
        deletedAt: null,
      },
    },
  });
  if (count !== uniqueIds.length) {
    throw new NotFoundError('Finding not found in audit');
  }
  return uniqueIds;
}

export async function requireVisibleTemplateVersions(
  tx: DbClientOrTx,
  orgId: string,
  templateVersionIds: readonly string[],
) {
  const cleanOrgId = requireOrgId(orgId);
  const uniqueIds = dedupeTrimmedIds(templateVersionIds, 'templateVersionId');
  if (uniqueIds.length === 0) {
    return [];
  }
  const rows = await tx.templateVersion.findMany({
    where: {
      id: { in: [...uniqueIds] },
      template: {
        OR: [{ orgId: null }, { orgId: cleanOrgId }],
      },
    },
    include: {
      template: true,
    },
  });
  if (rows.length !== uniqueIds.length) {
    throw new NotFoundError('Template version not found');
  }
  const byId = new Map(rows.map((r) => [r.id, r] as const));
  return uniqueIds.map((id) => byId.get(id)!);
}

export async function requireVisibleFrameworks(
  tx: DbClientOrTx,
  orgId: string,
  frameworkIds: readonly string[],
): Promise<readonly string[]> {
  const cleanOrgId = requireOrgId(orgId);
  const uniqueIds = dedupeTrimmedIds(frameworkIds, 'frameworkId');
  if (uniqueIds.length === 0) {
    return [];
  }
  const count = await tx.framework.count({
    where: {
      id: { in: [...uniqueIds] },
      OR: [{ orgId: null }, { orgId: cleanOrgId }],
    },
  });
  if (count !== uniqueIds.length) {
    throw new NotFoundError('Framework not found');
  }
  return uniqueIds;
}

export async function requireReportInOrg(tx: DbClientOrTx, orgId: string, reportId: string) {
  const cleanOrgId = requireOrgId(orgId);
  const cleanReportId = requireId(reportId, 'reportId');
  const report = await tx.reportSnapshot.findFirst({
    where: { id: cleanReportId, orgId: cleanOrgId },
  });
  if (!report) {
    throw new NotFoundError('Report snapshot not found');
  }
  return report;
}
