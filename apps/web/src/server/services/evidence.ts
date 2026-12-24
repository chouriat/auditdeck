import 'server-only';

import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

import { z } from 'zod';

import {
  ActivityAction,
  ActivityEntityType,
  buildAttachmentContentDisposition,
  can,
  EVIDENCE_DOWNLOAD_URL_TTL_SECONDS,
  EVIDENCE_UPLOAD_URL_TTL_SECONDS,
  EvidenceSha256Regex,
  isAuditChecklistEditable,
  isEvidenceRequestAddressedToResponder,
  MAX_EVIDENCE_FILENAME_LENGTH,
  MAX_EVIDENCE_SIZE_BYTES,
  resolveDeclaredEvidenceKind,
  verifyEvidenceMagicBytesAndContent,
  type AuditEvidenceListQuery,
  type ConfirmEvidenceInput,
  type PermissionContext,
  type PresignEvidenceInput,
  type Role,
  type UpdateEvidenceInput,
} from '@auditdeck/core';
import { getRepositories, NotFoundError } from '@auditdeck/db';

import { env } from '../../env';
import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import {
  createPresignedGetObjectUrl,
  createPresignedPutObjectUrl,
  deleteStoredObjectBestEffort,
  getStoredObjectBounded,
  putStoredObject,
} from '../storage/s3';

const UPLOAD_TOKEN_TTL_MS = 10 * 60 * 1_000; // 10 minutes

const UploadTokenPayloadSchema = z.strictObject({
  v: z.literal(1),
  orgId: z.string().min(1),
  auditId: z.string().min(1),
  auditItemId: z.string().min(1).nullable(),
  findingId: z.string().min(1).nullable(),
  evidenceRequestId: z.string().min(1).nullable().optional(),
  storageKey: z.string().min(1),
  fileName: z.string().min(1).max(MAX_EVIDENCE_FILENAME_LENGTH),
  canonicalContentType: z.string().min(1),
  size: z.number().int().min(1).max(MAX_EVIDENCE_SIZE_BYTES),
  sha256: z.string().regex(EvidenceSha256Regex),
  internalOnly: z.boolean(),
  uploadedById: z.string().min(1),
  exp: z.number().int().positive(),
});

type UploadTokenPayload = z.infer<typeof UploadTokenPayloadSchema>;

export interface AuditEvidenceDto {
  readonly id: string;
  readonly auditId: string;
  readonly auditItemId: string | null;
  readonly auditItem: {
    readonly id: string;
    readonly itemKey: string;
    readonly areaKey: string;
  } | null;
  readonly findingId: string | null;
  readonly finding: {
    readonly id: string;
    readonly code: string;
  } | null;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly: boolean;
  readonly uploadedBy: {
    readonly id: string;
    readonly name: string;
  };
  readonly createdAt: string;
}

export interface PresignEvidenceDto {
  readonly uploadUrl: string;
  readonly uploadMethod: 'PUT';
  readonly uploadHeaders: Readonly<Record<string, string>>;
  readonly uploadToken: string;
  readonly canonicalContentType: string;
  readonly expiresInSeconds: number;
}

export interface EvidenceDownloadUrlDto {
  readonly downloadUrl: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly expiresInSeconds: number;
}

function getUploadTokenSigningSecret(): string {
  return `${env.BETTER_AUTH_SECRET}:evidence-upload-token-v1`;
}

export function signEvidenceUploadToken(payload: UploadTokenPayload): string {
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sigB64 = createHmac('sha256', getUploadTokenSigningSecret())
    .update(payloadB64, 'utf8')
    .digest('base64url');
  return `${payloadB64}.${sigB64}`;
}

export function verifyEvidenceUploadToken(
  rawToken: string,
  nowMs: number = Date.now(),
): UploadTokenPayload {
  const dotIndex = rawToken.lastIndexOf('.');
  if (dotIndex <= 0 || dotIndex === rawToken.length - 1) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Invalid evidence upload token',
      fields: { uploadToken: 'Invalid evidence upload token' },
    });
  }

  const payloadB64 = rawToken.slice(0, dotIndex);
  const sigB64 = rawToken.slice(dotIndex + 1);
  const expectedSigB64 = createHmac('sha256', getUploadTokenSigningSecret())
    .update(payloadB64, 'utf8')
    .digest('base64url');

  const actualBuf = Buffer.from(sigB64, 'utf8');
  const expectedBuf = Buffer.from(expectedSigB64, 'utf8');
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Invalid evidence upload token signature',
      fields: { uploadToken: 'Invalid evidence upload token signature' },
    });
  }

  let rawDecoded: unknown;
  try {
    rawDecoded = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as unknown;
  } catch {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Malformed evidence upload token payload',
      fields: { uploadToken: 'Malformed evidence upload token payload' },
    });
  }

  const parsed = UploadTokenPayloadSchema.safeParse(rawDecoded);
  if (!parsed.success) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Malformed evidence upload token payload',
      fields: { uploadToken: 'Malformed evidence upload token payload' },
    });
  }

  if (nowMs > parsed.data.exp) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Evidence upload token has expired; request a new presigned upload URL',
      fields: {
        uploadToken: 'Evidence upload token has expired; request a new presigned upload URL',
      },
    });
  }

  return parsed.data;
}

function toAuditEvidenceDto(row: {
  readonly id: string;
  readonly auditId: string;
  readonly auditItemId: string | null;
  readonly auditItem?: {
    readonly id: string;
    readonly itemKey: string;
    readonly areaKey: string;
  } | null;
  readonly findingId: string | null;
  readonly finding?: {
    readonly id: string;
    readonly code: string;
  } | null;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly: boolean;
  readonly uploadedBy: {
    readonly id: string;
    readonly name: string;
  };
  readonly createdAt: Date;
}): AuditEvidenceDto {
  return {
    id: row.id,
    auditId: row.auditId,
    auditItemId: row.auditItemId,
    auditItem: row.auditItem
      ? {
          id: row.auditItem.id,
          itemKey: row.auditItem.itemKey,
          areaKey: row.auditItem.areaKey,
        }
      : null,
    findingId: row.findingId,
    finding: row.finding
      ? {
          id: row.finding.id,
          code: row.finding.code,
        }
      : null,
    fileName: row.fileName,
    contentType: row.contentType,
    size: row.size,
    sha256: row.sha256,
    internalOnly: row.internalOnly,
    uploadedBy: {
      id: row.uploadedBy.id,
      name: row.uploadedBy.name,
    },
    createdAt: row.createdAt.toISOString(),
  };
}

async function authorizeAuditEvidenceUpload(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly internalOnly: boolean;
  readonly auditItemId: string | null | undefined;
  readonly findingId: string | null | undefined;
  readonly evidenceRequestId: string | null | undefined;
}) {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  let resolvedEvidenceRequestId: string | null = null;

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    if (
      (options.auditItemId !== undefined && options.auditItemId !== null) ||
      (options.findingId !== undefined && options.findingId !== null)
    ) {
      throw new ForbiddenError(
        'Auditee responders can only upload evidence linked to an addressed evidence request',
      );
    }
    if (!options.evidenceRequestId) {
      throw new ForbiddenError(
        'Auditee responders must specify an addressed evidenceRequestId when uploading evidence',
      );
    }

    const reqRow = await repos.evidenceRequests.getById(options.orgId, options.evidenceRequestId, {
      responderUserId: options.actorUserId,
    });
    if (reqRow.auditId !== auditRow.id) {
      throw new NotFoundError('Evidence request not found');
    }
    if (reqRow.status === 'ACCEPTED') {
      throw new ApiError({
        code: 'CONFLICT',
        status: 409,
        message: 'Cannot upload additional evidence to an already accepted evidence request',
      });
    }
    resolvedEvidenceRequestId = reqRow.id;

    const responderCtx: PermissionContext = {
      isResponderOnAudit,
      isAddressedToResponder: true,
      internalOnly: options.internalOnly,
    };
    if (!can(options.actorRole, 'evidence.upload', responderCtx)) {
      throw new ForbiddenError();
    }
  } else {
    const isAssignedToAudit = auditRow.assignees.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (
      !can(options.actorRole, 'evidence.upload', {
        isAssignedToAudit,
        internalOnly: options.internalOnly,
      })
    ) {
      throw new ForbiddenError();
    }
    if (options.evidenceRequestId !== undefined && options.evidenceRequestId !== null) {
      if (options.internalOnly) {
        const msg = 'Evidence linked to an auditee evidence request cannot be marked internal-only';
        throw new ApiError({
          code: 'VALIDATION_ERROR',
          status: 422,
          message: msg,
          fields: { internalOnly: msg },
        });
      }
      const reqRow = await repos.evidenceRequests.getById(options.orgId, options.evidenceRequestId);
      if (reqRow.auditId !== auditRow.id) {
        throw new NotFoundError('Evidence request not found');
      }
      resolvedEvidenceRequestId = reqRow.id;
    }
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot upload evidence while audit is ${auditRow.status}`,
    });
  }

  return { auditRow, resolvedEvidenceRequestId };
}

function buildEvidenceViewPermissionContext(options: {
  readonly evidenceRow: Awaited<
    ReturnType<ReturnType<typeof getRepositories>['evidence']['getById']>
  >;
  readonly auditRow: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>;
  readonly actorUserId: string;
}): PermissionContext {
  const { evidenceRow, auditRow, actorUserId } = options;
  const effectiveInternalOnly =
    evidenceRow.internalOnly || evidenceRow.finding?.internalOnly === true;
  const isAssignedToAudit = auditRow.assignees.some((entry) => entry.user.id === actorUserId);
  const isResponderOnAudit = auditRow.responders.some((entry) => entry.user.id === actorUserId);
  const isAddressedToResponder = evidenceRow.evidenceRequestEvidence.some((entry) =>
    isEvidenceRequestAddressedToResponder(entry.evidenceRequest, actorUserId),
  );
  const isPublished = auditRow.status === 'PUBLISHED' || auditRow.status === 'CLOSED';

  return {
    isAssignedToAudit,
    isResponderOnAudit,
    isAddressedToResponder,
    sharedWithAuditee: evidenceRow.finding?.sharedWithAuditee === true,
    isPublished,
    auditStatus: auditRow.status,
    isSharedWithViewer: auditRow.sharedWithViewerIds.includes(actorUserId),
    internalOnly: effectiveInternalOnly,
  };
}

export async function listAuditEvidenceForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly query?: AuditEvidenceListQuery;
}): Promise<{ readonly evidence: readonly AuditEvidenceDto[] }> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    throw new ForbiddenError();
  }

  if (!can(options.actorRole, 'audit.view', { isAssignedToAudit: true })) {
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );

  if (
    !can(options.actorRole, 'audit.view', { isAssignedToAudit }) ||
    !can(options.actorRole, 'evidence.view', { isAssignedToAudit })
  ) {
    throw new ForbiddenError();
  }

  if (options.query?.auditItemId !== undefined) {
    const item = await repos.items.getById(options.orgId, options.query.auditItemId);
    if (item.auditId !== auditRow.id) {
      throw new NotFoundError('Audit item not found');
    }
  }

  if (options.query?.findingId !== undefined) {
    const finding = await repos.findings.getById(options.orgId, options.query.findingId);
    if (finding.auditId !== auditRow.id) {
      throw new NotFoundError('Finding not found');
    }
  }

  const rows = await repos.evidence.listByAudit(options.orgId, auditRow.id, {
    includeInternal: true,
    ...(options.query?.auditItemId !== undefined ? { auditItemId: options.query.auditItemId } : {}),
    ...(options.query?.findingId !== undefined ? { findingId: options.query.findingId } : {}),
  });

  return {
    evidence: rows.map(toAuditEvidenceDto),
  };
}

export async function presignEvidenceUploadForOrg(options: {
  readonly orgId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly input: PresignEvidenceInput;
}): Promise<PresignEvidenceDto> {
  const { auditRow, resolvedEvidenceRequestId } = await authorizeAuditEvidenceUpload({
    orgId: options.orgId,
    auditId: options.input.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    internalOnly: options.input.internalOnly,
    auditItemId: options.input.auditItemId,
    findingId: options.input.findingId,
    evidenceRequestId: options.input.evidenceRequestId,
  });

  const repos = getRepositories();
  let resolvedItemId: string | null = null;
  if (options.input.auditItemId !== undefined && options.input.auditItemId !== null) {
    const item = await repos.items.getById(options.orgId, options.input.auditItemId);
    if (item.auditId !== auditRow.id) {
      throw new NotFoundError('Audit item not found');
    }
    resolvedItemId = item.id;
  }

  let resolvedFindingId: string | null = null;
  if (options.input.findingId !== undefined && options.input.findingId !== null) {
    const finding = await repos.findings.getById(options.orgId, options.input.findingId);
    if (finding.auditId !== auditRow.id) {
      throw new NotFoundError('Finding not found');
    }
    resolvedFindingId = finding.id;
  }

  const declared = resolveDeclaredEvidenceKind(options.input.fileName, options.input.contentType);
  if (!declared.ok) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: declared.message,
      fields: {
        [declared.field]: declared.message,
      },
    });
  }

  const objectId = randomUUID();
  const stagingKey = buildEvidenceUploadStagingKey({
    orgId: options.orgId,
    auditId: auditRow.id,
    objectId,
    storageSafeFileName: declared.storageSafeFileName,
  });
  const presigned = createPresignedPutObjectUrl({
    storageKey: stagingKey,
    contentType: declared.canonicalContentType,
    expiresInSeconds: EVIDENCE_UPLOAD_URL_TTL_SECONDS,
  });

  const uploadToken = signEvidenceUploadToken({
    v: 1,
    orgId: options.orgId,
    auditId: auditRow.id,
    auditItemId: resolvedItemId,
    findingId: resolvedFindingId,
    evidenceRequestId: resolvedEvidenceRequestId,
    storageKey: stagingKey,
    fileName: declared.sanitizedFileName,
    canonicalContentType: declared.canonicalContentType,
    size: options.input.size,
    sha256: options.input.sha256,
    internalOnly: options.input.internalOnly,
    uploadedById: options.actorUserId,
    exp: Date.now() + UPLOAD_TOKEN_TTL_MS,
  });

  return {
    uploadUrl: presigned.url,
    uploadMethod: 'PUT',
    uploadHeaders: presigned.headers,
    uploadToken,
    canonicalContentType: declared.canonicalContentType,
    expiresInSeconds: presigned.expiresInSeconds,
  };
}

export function buildEvidenceUploadStagingKey(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly objectId: string;
  readonly storageSafeFileName: string;
}): string {
  return `uploads/orgs/${options.orgId}/audits/${options.auditId}/${options.objectId}/${options.storageSafeFileName}`;
}

/**
 * Deterministically maps an upload token's `uploads/orgs/{orgId}/audits/{auditId}/{uuid}/{safeName}`
 * staging key to the immutable final evidence key `orgs/{orgId}/audits/{auditId}/evidence/{uuid}/{safeName}`
 * so the client's 300-second presigned `PUT` URL can never overwrite confirmed evidence.
 */
export function deriveFinalEvidenceStorageKey(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly stagingKey: string;
}): string {
  const expectedPrefix = `uploads/orgs/${options.orgId}/audits/${options.auditId}/`;
  if (!options.stagingKey.startsWith(expectedPrefix)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Invalid evidence upload staging key',
      fields: { uploadToken: 'Invalid evidence upload staging key' },
    });
  }

  const suffix = options.stagingKey.slice(expectedPrefix.length);
  const slashIdx = suffix.indexOf('/');
  if (slashIdx <= 0 || slashIdx === suffix.length - 1 || suffix.indexOf('/', slashIdx + 1) !== -1) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Invalid evidence upload staging key',
      fields: { uploadToken: 'Invalid evidence upload staging key' },
    });
  }

  const objectId = suffix.slice(0, slashIdx);
  const safeFileName = suffix.slice(slashIdx + 1);
  return `orgs/${options.orgId}/audits/${options.auditId}/evidence/${objectId}/${safeFileName}`;
}

export async function confirmEvidenceUploadForOrg(options: {
  readonly orgId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: ConfirmEvidenceInput;
}): Promise<{ readonly evidence: AuditEvidenceDto }> {
  const token = verifyEvidenceUploadToken(options.input.uploadToken);
  if (token.orgId !== options.orgId) {
    throw new NotFoundError('Audit not found');
  }
  if (token.uploadedById !== options.actorUserId) {
    throw new ForbiddenError('Cannot confirm an evidence upload initiated by another user');
  }

  const stagingKey = token.storageKey;
  const finalStorageKey = deriveFinalEvidenceStorageKey({
    orgId: token.orgId,
    auditId: token.auditId,
    stagingKey,
  });
  const effectiveInternalOnly = options.input.internalOnly ?? token.internalOnly;

  const { auditRow, resolvedEvidenceRequestId } = await authorizeAuditEvidenceUpload({
    orgId: options.orgId,
    auditId: token.auditId,
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
    internalOnly: effectiveInternalOnly,
    auditItemId: token.auditItemId,
    findingId: token.findingId,
    evidenceRequestId: token.evidenceRequestId ?? null,
  });

  const repos = getRepositories();
  if (await repos.evidence.hasStorageKey(options.orgId, finalStorageKey)) {
    await deleteStoredObjectBestEffort(stagingKey);
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: 'Evidence upload has already been confirmed',
    });
  }

  // Read bounded bytes from the private staging key and verify existence, size, SHA-256, and magic bytes
  const stored = await getStoredObjectBounded(stagingKey, MAX_EVIDENCE_SIZE_BYTES);
  if (stored.status === 'not_found') {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Uploaded evidence object was not found in storage',
      fields: {
        file: 'Uploaded evidence object was not found in storage',
      },
    });
  }

  if (stored.status === 'too_large') {
    await deleteStoredObjectBestEffort(stagingKey);
    const msg = `Uploaded evidence exceeds maximum allowed size of ${MAX_EVIDENCE_SIZE_BYTES} bytes (25 MB)`;
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: msg,
      fields: { size: msg },
    });
  }

  if (stored.bytes.byteLength !== token.size) {
    await deleteStoredObjectBestEffort(stagingKey);
    const msg = `Uploaded evidence size (${stored.bytes.byteLength} bytes) does not match declared size (${token.size} bytes)`;
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: msg,
      fields: { size: msg },
    });
  }

  const actualSha256 = createHash('sha256').update(stored.bytes).digest('hex');
  if (actualSha256 !== token.sha256.toLowerCase()) {
    await deleteStoredObjectBestEffort(stagingKey);
    const msg = 'Uploaded evidence SHA-256 digest does not match declared sha256';
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: msg,
      fields: { sha256: msg },
    });
  }

  const contentVerification = verifyEvidenceMagicBytesAndContent({
    bytes: stored.bytes,
    fileName: token.fileName,
    declaredContentType: token.canonicalContentType,
  });
  if (!contentVerification.ok) {
    await deleteStoredObjectBestEffort(stagingKey);
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: contentVerification.message,
      fields: {
        [contentVerification.field]: contentVerification.message,
      },
    });
  }

  // Promote verified bytes in memory to the immutable final key using real payload SHA-256 + `If-None-Match: *`
  const putFinal = await putStoredObject({
    storageKey: finalStorageKey,
    bytes: stored.bytes,
    contentType: contentVerification.canonicalContentType,
    sha256Hex: actualSha256,
    ifNoneMatchStar: true,
  });
  if (putFinal.status === 'already_exists') {
    await deleteStoredObjectBestEffort(stagingKey);
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: 'Evidence upload has already been confirmed',
    });
  }

  let created;
  try {
    created = await repos.evidence.create(
      options.orgId,
      auditRow.id,
      {
        auditItemId: token.auditItemId,
        findingId: token.findingId,
        evidenceRequestId: resolvedEvidenceRequestId,
        storageKey: finalStorageKey,
        fileName: contentVerification.sanitizedFileName,
        contentType: contentVerification.canonicalContentType,
        size: contentVerification.size,
        sha256: actualSha256,
        internalOnly: effectiveInternalOnly,
        uploadedById: options.actorUserId,
      },
      { requireEditableAudit: true },
    );
  } catch (err) {
    await deleteStoredObjectBestEffort(stagingKey);
    const ownedByExistingRow = await repos.evidence
      .hasStorageKey(options.orgId, finalStorageKey)
      .catch(() => true);
    if (!ownedByExistingRow) {
      await deleteStoredObjectBestEffort(finalStorageKey);
    }
    throw err;
  }

  // Purge staging object best-effort now that the final evidence object and DB row are persisted
  await deleteStoredObjectBestEffort(stagingKey);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.EVIDENCE_UPLOADED,
    entityType: ActivityEntityType.EVIDENCE,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      fileName: created.fileName,
      contentType: created.contentType,
      size: created.size,
      internalOnly: created.internalOnly,
      ...(resolvedEvidenceRequestId !== null
        ? { evidenceRequestId: resolvedEvidenceRequestId }
        : {}),
      ...(created.auditItem
        ? {
            auditItemId: created.auditItem.id,
            itemKey: created.auditItem.itemKey,
            areaKey: created.auditItem.areaKey,
          }
        : {}),
      ...(created.finding
        ? {
            findingId: created.finding.id,
            findingCode: created.finding.code,
          }
        : {}),
    },
  });

  return {
    evidence: toAuditEvidenceDto(created),
  };
}

export async function updateEvidenceForOrg(options: {
  readonly orgId: string;
  readonly evidenceId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateEvidenceInput;
}): Promise<{ readonly evidence: AuditEvidenceDto }> {
  const repos = getRepositories();
  const existing = await repos.evidence.getById(options.orgId, options.evidenceId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);

  if (options.actorRole === 'VIEWER' || options.actorRole === 'AUDITEE_RESPONDER') {
    const viewCtx = buildEvidenceViewPermissionContext({
      evidenceRow: existing,
      auditRow,
      actorUserId: options.actorUserId,
    });
    if (!can(options.actorRole, 'evidence.view', viewCtx)) {
      throw new NotFoundError('Evidence not found');
    }
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'evidence.upload', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot update evidence while audit is ${auditRow.status}`,
    });
  }

  const updated = await repos.evidence.update(
    options.orgId,
    existing.id,
    {
      internalOnly: options.input.internalOnly,
    },
    { requireEditableAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.EVIDENCE_UPDATED,
    entityType: ActivityEntityType.EVIDENCE,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      fileName: updated.fileName,
      internalOnly: updated.internalOnly,
      ...(updated.auditItem
        ? {
            auditItemId: updated.auditItem.id,
            itemKey: updated.auditItem.itemKey,
            areaKey: updated.auditItem.areaKey,
          }
        : {}),
      ...(updated.finding
        ? {
            findingId: updated.finding.id,
            findingCode: updated.finding.code,
          }
        : {}),
    },
  });

  return {
    evidence: toAuditEvidenceDto(updated),
  };
}

export async function createEvidenceDownloadUrlForOrg(options: {
  readonly orgId: string;
  readonly evidenceId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<EvidenceDownloadUrlDto> {
  const repos = getRepositories();
  const evidenceRow = await repos.evidence.getById(options.orgId, options.evidenceId);
  const auditRow = await repos.audits.getById(options.orgId, evidenceRow.auditId);

  const permCtx = buildEvidenceViewPermissionContext({
    evidenceRow,
    auditRow,
    actorUserId: options.actorUserId,
  });

  if (!can(options.actorRole, 'evidence.view', permCtx)) {
    // External roles (`VIEWER`, `AUDITEE_RESPONDER`) receive 404 NOT_FOUND on internalOnly
    // or unshared evidence so internal evidence IDs cannot be enumerated (PLAN 4.4 Verify).
    if (options.actorRole === 'VIEWER' || options.actorRole === 'AUDITEE_RESPONDER') {
      throw new NotFoundError('Evidence not found');
    }
    throw new ForbiddenError();
  }

  const disposition = buildAttachmentContentDisposition(evidenceRow.fileName);
  const presigned = createPresignedGetObjectUrl({
    storageKey: evidenceRow.storageKey,
    responseContentDisposition: disposition,
    responseContentType: evidenceRow.contentType,
    expiresInSeconds: EVIDENCE_DOWNLOAD_URL_TTL_SECONDS,
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.EVIDENCE_DOWNLOADED,
    entityType: ActivityEntityType.EVIDENCE,
    entityId: evidenceRow.id,
    clientIp: options.clientIp,
    meta: {
      auditId: evidenceRow.auditId,
      fileName: evidenceRow.fileName,
      contentType: evidenceRow.contentType,
      internalOnly: evidenceRow.internalOnly,
      ...(evidenceRow.auditItem
        ? {
            auditItemId: evidenceRow.auditItem.id,
            itemKey: evidenceRow.auditItem.itemKey,
            areaKey: evidenceRow.auditItem.areaKey,
          }
        : {}),
      ...(evidenceRow.finding
        ? {
            findingId: evidenceRow.finding.id,
            findingCode: evidenceRow.finding.code,
          }
        : {}),
    },
  });

  return {
    downloadUrl: presigned.url,
    fileName: evidenceRow.fileName,
    contentType: evidenceRow.contentType,
    expiresInSeconds: presigned.expiresInSeconds,
  };
}

type GeneratedEvidenceSource = 'passive_checks' | 'scanner_import' | 'scan';

interface GeneratedJsonEvidence {
  readonly orgId: string;
  readonly auditId: string;
  readonly auditItemId?: string | null;
  readonly findingId?: string | null;
  readonly fileName: string;
  readonly bytes: Uint8Array;
  readonly internalOnly: boolean;
  readonly uploadedById: string;
}

/**
 * Uploads a JSON document the server generated itself and returns the row to create for it. The
 * bytes never pass through a client, so there is no staging key; the final key is written once with
 * `If-None-Match: *`. The caller deletes the object again when it cannot create the row.
 */
export async function uploadGeneratedJsonEvidence(options: GeneratedJsonEvidence) {
  const verification = verifyEvidenceMagicBytesAndContent({
    bytes: options.bytes,
    fileName: options.fileName,
    declaredContentType: 'application/json',
  });
  if (!verification.ok) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: verification.message,
      fields: { [verification.field]: verification.message },
    });
  }
  const sha256 = createHash('sha256').update(options.bytes).digest('hex');
  const storageKey = `orgs/${options.orgId}/audits/${options.auditId}/evidence/${randomUUID()}/${verification.sanitizedFileName}`;
  const put = await putStoredObject({
    storageKey,
    bytes: options.bytes,
    contentType: verification.canonicalContentType,
    sha256Hex: sha256,
    ifNoneMatchStar: true,
  });
  if (put.status === 'already_exists') {
    throw new ApiError({ code: 'CONFLICT', status: 409, message: 'Evidence already exists' });
  }
  return {
    auditItemId: options.auditItemId ?? null,
    findingId: options.findingId ?? null,
    evidenceRequestId: null,
    storageKey,
    fileName: verification.sanitizedFileName,
    contentType: verification.canonicalContentType,
    size: verification.size,
    sha256,
    internalOnly: options.internalOnly,
    uploadedById: options.uploadedById,
  };
}

export async function logGeneratedEvidence(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly source: GeneratedEvidenceSource;
  readonly evidence: Parameters<typeof toAuditEvidenceDto>[0];
}): Promise<void> {
  const { evidence } = options;
  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.EVIDENCE_UPLOADED,
    entityType: ActivityEntityType.EVIDENCE,
    entityId: evidence.id,
    clientIp: options.clientIp,
    meta: {
      auditId: options.auditId,
      fileName: evidence.fileName,
      contentType: evidence.contentType,
      size: evidence.size,
      internalOnly: evidence.internalOnly,
      source: options.source,
      ...(evidence.auditItem
        ? { auditItemId: evidence.auditItem.id, itemKey: evidence.auditItem.itemKey }
        : {}),
      ...(evidence.finding
        ? { findingId: evidence.finding.id, findingCode: evidence.finding.code }
        : {}),
    },
  });
}

/**
 * Stores a JSON document the server generated itself (passive-check results, an imported scanner
 * file) as evidence on an audit, item or finding (PLAN 8.1 / 8.2).
 */
export async function storeGeneratedJsonEvidenceForOrg(
  options: GeneratedJsonEvidence & {
    readonly clientIp: string | null;
    readonly source: GeneratedEvidenceSource;
  },
): Promise<AuditEvidenceDto> {
  const upload = await uploadGeneratedJsonEvidence(options);
  let created;
  try {
    created = await getRepositories().evidence.create(options.orgId, options.auditId, upload, {
      requireEditableAudit: true,
    });
  } catch (err) {
    await deleteStoredObjectBestEffort(upload.storageKey);
    throw err;
  }
  await logGeneratedEvidence({
    orgId: options.orgId,
    auditId: options.auditId,
    actorId: options.uploadedById,
    clientIp: options.clientIp,
    source: options.source,
    evidence: created,
  });
  return toAuditEvidenceDto(created);
}
