import 'server-only';

import { createHash, randomBytes } from 'node:crypto';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  evaluateShareLinkStatus,
  resolveShareLinkExpiresAt,
  SHARE_LINK_TOKEN_BYTES,
  ShareLinkTokenSchema,
  type CreateShareLinkRequestInput,
  type PermissionContext,
  type ReportModel,
  type Role,
  type ShareLinkStatus,
  type UpdateAuditViewersInput,
} from '@auditdeck/core';
import {
  findShareLinkOrgScopeByTokenHash,
  getRepositories,
  NotFoundError,
  type ShareLinkSummaryRecord,
  type ShareLinkWithReportRecord,
} from '@auditdeck/db';

import { env } from '../../env';
import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import {
  extractStoredReportModel,
  resolveSnapshotPdfBytesForOrg,
  slugifyReportFileName,
} from './reports';

export interface ShareLinkSummaryDto {
  readonly id: string;
  readonly reportId: string;
  readonly auditId: string;
  readonly reportVersion: number;
  readonly status: ShareLinkStatus;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
  readonly createdAt: string;
}

export interface CreatedShareLinkDto {
  readonly shareLink: ShareLinkSummaryDto;
  readonly token: string;
  readonly shareUrl: string;
}

export interface PublicSharedReportDto {
  readonly organizationName: string;
  readonly reportId: string;
  readonly version: number;
  readonly publishedAt: string;
  readonly expiresAt: string;
  readonly model: ReportModel;
  readonly markdown: string;
  readonly markdownDownloadUrl: string;
  readonly pdfDownloadUrl: string;
}

export interface AuditViewerMemberOptionDto {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
  readonly shared: boolean;
}

export interface AuditViewersEnvelopeDto {
  readonly auditId: string;
  readonly sharedViewerUserIds: readonly string[];
  readonly viewerMembers: readonly AuditViewerMemberOptionDto[];
}

export function hashShareLinkToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

function toShareLinkSummaryDto(
  row: ShareLinkSummaryRecord,
  now: Date = new Date(),
): ShareLinkSummaryDto {
  return {
    id: row.id,
    reportId: row.reportId,
    auditId: row.report.auditId,
    reportVersion: row.report.version,
    status: evaluateShareLinkStatus(
      {
        expiresAt: row.expiresAt,
        revokedAt: row.revokedAt,
      },
      now,
    ),
    expiresAt: row.expiresAt.toISOString(),
    revokedAt: row.revokedAt ? row.revokedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
  };
}

export async function resolveAuditViewersManagePermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-org audit IDs always return 404 NOT_FOUND across all roles (NFR-2)
  const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);
  return {
    auditStatus: auditRow.status,
    isPublished: auditRow.status === 'PUBLISHED' || auditRow.status === 'CLOSED',
  };
}

export async function listAuditViewersForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
}): Promise<AuditViewersEnvelopeDto> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  if (!can(options.actorRole, 'shareLink.manage')) {
    throw new ForbiddenError();
  }

  const members = await repos.members.list(options.orgId);
  const sharedSet = new Set(auditRow.sharedWithViewerIds);
  const viewerMembers: AuditViewerMemberOptionDto[] = members
    .filter((member) => member.role === 'VIEWER')
    .sort((a, b) => a.user.name.localeCompare(b.user.name))
    .map((member) => ({
      userId: member.user.id,
      name: member.user.name,
      email: member.user.email,
      shared: sharedSet.has(member.user.id),
    }));

  const activeViewerIds = new Set(viewerMembers.map((m) => m.userId));
  const sharedViewerUserIds = auditRow.sharedWithViewerIds.filter((id) => activeViewerIds.has(id));

  return {
    auditId: auditRow.id,
    sharedViewerUserIds,
    viewerMembers,
  };
}

export async function setAuditViewersForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateAuditViewersInput;
}): Promise<AuditViewersEnvelopeDto> {
  const repos = getRepositories();
  // Org-scoped check first so cross-org IDs always return 404 NOT_FOUND across all roles (NFR-2)
  await repos.audits.getById(options.orgId, options.auditId);

  if (!can(options.actorRole, 'shareLink.manage')) {
    throw new ForbiddenError();
  }

  const updatedAudit = await repos.audits.setSharedViewers(
    options.orgId,
    options.auditId,
    options.input.viewerUserIds,
    { requirePublishedAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.AUDIT_VIEWERS_UPDATED,
    entityType: ActivityEntityType.AUDIT,
    entityId: updatedAudit.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updatedAudit.id,
      viewerCount: updatedAudit.sharedWithViewerIds.length,
    },
  });

  return listAuditViewersForOrg({
    orgId: options.orgId,
    auditId: updatedAudit.id,
    actorRole: options.actorRole,
  });
}

export async function resolveReportShareLinksPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly reportId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-org report IDs always return 404 NOT_FOUND across all roles (NFR-2)
  const snapshot = await getRepositories().reports.getById(options.orgId, options.reportId);
  return {
    auditStatus: snapshot.audit.status,
    isPublished: snapshot.audit.status === 'PUBLISHED' || snapshot.audit.status === 'CLOSED',
  };
}

export async function listReportShareLinksForOrg(options: {
  readonly orgId: string;
  readonly reportId: string;
  readonly actorRole: Role;
}): Promise<{ readonly shareLinks: readonly ShareLinkSummaryDto[] }> {
  const repos = getRepositories();
  const snapshot = await repos.reports.getById(options.orgId, options.reportId);
  if (!can(options.actorRole, 'shareLink.manage')) {
    throw new ForbiddenError();
  }

  const rows = await repos.reports.listShareLinks(options.orgId, snapshot.id);
  const now = new Date();
  return {
    shareLinks: rows.map((row) => toShareLinkSummaryDto(row, now)),
  };
}

export async function createReportShareLinkForOrg(options: {
  readonly orgId: string;
  readonly reportId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateShareLinkRequestInput;
  readonly now?: Date;
}): Promise<CreatedShareLinkDto> {
  const repos = getRepositories();
  // Org-scoped check first so cross-org report IDs always return 404 NOT_FOUND across all roles (NFR-2)
  const snapshot = await repos.reports.getById(options.orgId, options.reportId);
  if (!can(options.actorRole, 'shareLink.manage')) {
    throw new ForbiddenError();
  }

  const now = options.now ?? new Date();
  const resolvedExpiry = resolveShareLinkExpiresAt(options.input, now);
  if (!resolvedExpiry.ok) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: resolvedExpiry.message,
      fields: {
        [resolvedExpiry.field]: resolvedExpiry.message,
      },
    });
  }

  // Generate a cryptographically random 32-byte token (64 hex chars) and persist ONLY its SHA-256 hash (PLAN 6.4)
  const rawToken = randomBytes(SHARE_LINK_TOKEN_BYTES).toString('hex');
  const tokenHash = hashShareLinkToken(rawToken);

  const created = await repos.reports.createShareLink(
    options.orgId,
    snapshot.id,
    {
      tokenHash,
      expiresAt: resolvedExpiry.expiresAt,
    },
    now,
    { requirePublishedAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.SHARE_LINK_CREATED,
    entityType: ActivityEntityType.SHARE_LINK,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: created.report.auditId,
      reportId: created.reportId,
      reportVersion: created.report.version,
      expiresAt: created.expiresAt.toISOString(),
    },
  });

  const baseAppUrl = env.APP_URL.replace(/\/+$/, '');
  return {
    shareLink: toShareLinkSummaryDto(created, now),
    token: rawToken,
    shareUrl: `${baseAppUrl}/share/${rawToken}`,
  };
}

export async function resolveShareLinkByIdPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly shareLinkId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-org share-link IDs always return 404 NOT_FOUND across all roles (NFR-2)
  await getRepositories().reports.getShareLinkById(options.orgId, options.shareLinkId);
  return {};
}

export async function revokeShareLinkForOrg(options: {
  readonly orgId: string;
  readonly shareLinkId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly now?: Date;
}): Promise<{ readonly shareLink: ShareLinkSummaryDto }> {
  const repos = getRepositories();
  const existing = await repos.reports.getShareLinkById(options.orgId, options.shareLinkId);
  if (!can(options.actorRole, 'shareLink.manage')) {
    throw new ForbiddenError();
  }

  const now = options.now ?? new Date();
  const wasAlreadyRevoked = existing.revokedAt !== null;
  const revoked = await repos.reports.revokeShareLink(options.orgId, existing.id, now);

  if (!wasAlreadyRevoked) {
    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actorUserId,
      action: ActivityAction.SHARE_LINK_REVOKED,
      entityType: ActivityEntityType.SHARE_LINK,
      entityId: revoked.id,
      clientIp: options.clientIp,
      meta: {
        auditId: revoked.report.auditId,
        reportId: revoked.reportId,
        reportVersion: revoked.report.version,
      },
    });
  }

  return {
    shareLink: toShareLinkSummaryDto(revoked, now),
  };
}

async function loadActiveShareLinkRecordByRawToken(
  rawToken: string,
  now: Date = new Date(),
): Promise<{
  readonly normalizedToken: string;
  readonly shareLink: ShareLinkWithReportRecord;
}> {
  const parsedToken = ShareLinkTokenSchema.safeParse(rawToken);
  if (!parsedToken.success) {
    throw new NotFoundError('Share link not found');
  }

  const normalizedToken = parsedToken.data;
  const tokenHash = hashShareLinkToken(normalizedToken);
  const scope = await findShareLinkOrgScopeByTokenHash(tokenHash);
  if (!scope) {
    throw new NotFoundError('Share link not found');
  }

  const shareLink = await getRepositories().reports.getActiveShareLinkByTokenHash(
    scope.orgId,
    tokenHash,
    now,
  );

  return {
    normalizedToken,
    shareLink,
  };
}

export async function resolvePublicShareLinkReport(
  rawToken: string,
  now: Date = new Date(),
): Promise<PublicSharedReportDto> {
  const { normalizedToken, shareLink } = await loadActiveShareLinkRecordByRawToken(rawToken, now);
  const model = extractStoredReportModel(shareLink.report);

  return {
    organizationName: shareLink.report.org.name,
    reportId: shareLink.report.id,
    version: shareLink.report.version,
    publishedAt: shareLink.report.publishedAt.toISOString(),
    expiresAt: shareLink.expiresAt.toISOString(),
    model,
    markdown: shareLink.report.markdown,
    markdownDownloadUrl: `/api/v1/share/${encodeURIComponent(normalizedToken)}.md`,
    pdfDownloadUrl: `/api/v1/share/${encodeURIComponent(normalizedToken)}.pdf`,
  };
}

export async function resolvePublicShareLinkReportOrNull(
  rawToken: string,
  now: Date = new Date(),
): Promise<PublicSharedReportDto | null> {
  try {
    return await resolvePublicShareLinkReport(rawToken, now);
  } catch (err) {
    if (err instanceof NotFoundError) {
      return null;
    }
    throw err;
  }
}

export async function downloadPublicShareLinkMarkdown(
  rawToken: string,
  now: Date = new Date(),
): Promise<{
  readonly markdown: string;
  readonly fileName: string;
}> {
  const { shareLink } = await loadActiveShareLinkRecordByRawToken(rawToken, now);
  const model = extractStoredReportModel(shareLink.report);

  return {
    markdown: shareLink.report.markdown,
    fileName: slugifyReportFileName(model.title, shareLink.report.version, 'md'),
  };
}

export async function downloadPublicShareLinkPdf(
  rawToken: string,
  now: Date = new Date(),
): Promise<{
  readonly pdfBytes: Uint8Array;
  readonly fileName: string;
}> {
  const { shareLink } = await loadActiveShareLinkRecordByRawToken(rawToken, now);
  return resolveSnapshotPdfBytesForOrg(shareLink.orgId, shareLink.report);
}
