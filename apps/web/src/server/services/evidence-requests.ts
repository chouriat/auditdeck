import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  canTransitionEvidenceRequest,
  computeCapDeadlineInfo,
  doesProfileIncludeAuditeeResponses,
  doesProfileIncludeEvidenceRequests,
  doesProfileSupportAuditResponders,
  isAuditAcceptingCaps,
  isAuditChecklistEditable,
  summarizeEvidenceRequests,
  type AuditObjective,
  type AuditParty,
  type AuditStatus,
  type CapDeadlineInfo,
  type CreateEvidenceRequestInput,
  type Cvss4Severity,
  type EvidenceRequestStatus,
  type EvidenceRequestSummary,
  type FindingClassification,
  type FindingLocation,
  type FindingStatus,
  type InviteAuditResponderInput,
  type PermissionContext,
  type RiskLevel,
  type Role,
  type TargetType,
  type UpdateEvidenceRequestInput,
} from '@auditdeck/core';
import { getRepositories, NotFoundError, type EvidenceRequestRecord } from '@auditdeck/db';

import { env } from '../../env';
import { recordOrgActivity } from '../activity-log';
import { INVITATION_EXPIRES_IN_SECONDS } from '../auth';
import { buildAuditResponderInviteEmail, getEmailSender } from '../email';
import { ApiError, ForbiddenError } from '../errors';
import { signInvitationToken } from '../invitation-token';
import { type AuthenticatedActor } from '../session';
import { resolveProfileForAuditRow } from './audits';
import { toCorrectiveActionPlanDto, type CorrectiveActionPlanDto } from './corrective-action-plans';
import { deriveFindingCvssSeverity } from './findings';
import { ensureSystemCatalogSeeded } from './templates';

export interface AuditResponderDto {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
}

export interface AuditResponderInvitationDto {
  readonly id: string;
  readonly email: string;
  readonly status: string;
  readonly expiresAt: string;
  readonly inviter: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  };
}

export interface AuditRespondersListDto {
  readonly auditId: string;
  readonly responders: readonly AuditResponderDto[];
  readonly pendingInvitations: readonly AuditResponderInvitationDto[];
}

export interface InviteAuditResponderDto {
  readonly kind: 'attached_existing_responder' | 'invited';
  readonly alreadyAttached?: boolean;
  readonly responder: AuditResponderDto | null;
  readonly invitation: AuditResponderInvitationDto | null;
}

export interface RemoveAuditResponderDto {
  readonly deleted: true;
  readonly kind: 'removed_responder' | 'canceled_invitation';
}

export interface EvidenceRequestEvidenceDto {
  readonly id: string;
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

export interface EvidenceRequestDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly title: string;
  readonly description: string | null;
  readonly controlRefs: readonly string[];
  readonly auditItemIds: readonly string[];
  readonly requestedFromUserId: string | null;
  readonly requestedFromUser: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  } | null;
  readonly requestedFromName: string | null;
  readonly dueDate: string | null;
  readonly status: EvidenceRequestStatus;
  readonly evidence: readonly EvidenceRequestEvidenceDto[];
  readonly createdAt: string;
}

export interface AuditEvidenceRequestsListDto {
  readonly auditId: string;
  readonly summary: EvidenceRequestSummary;
  readonly evidenceRequests: readonly EvidenceRequestDto[];
}

export interface ResponderPortalSharedFindingEvidenceDto {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly createdAt: string;
}

export interface ResponderPortalSharedFindingDto {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly description: string;
  readonly affectedAsset: string | null;
  readonly areaKey: string;
  readonly riskLevel: RiskLevel;
  readonly riskScore: number;
  readonly cvssVector: string | null;
  readonly cvssScore: number | null;
  readonly cvssSeverity: Cvss4Severity | null;
  readonly cweId: string | null;
  readonly affectedLocations: readonly FindingLocation[];
  readonly stepsToReproduce: string | null;
  readonly proofRequest: string | null;
  readonly proofResponse: string | null;
  readonly classification: FindingClassification | null;
  readonly remediation: string | null;
  readonly status: FindingStatus;
  readonly evidence: readonly ResponderPortalSharedFindingEvidenceDto[];
  readonly correctiveActionPlans: readonly CorrectiveActionPlanDto[];
  readonly createdAt: string;
}

export interface ResponderPortalAuditSummaryDto {
  readonly auditId: string;
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly auditee: {
    readonly id: string;
    readonly name: string;
  };
  readonly lead: {
    readonly id: string;
    readonly name: string;
  };
  readonly targets: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  }>;
  readonly evidenceRequestSummary: EvidenceRequestSummary;
  readonly sharedFindingsCount: number;
  readonly createdAt: string;
}

export interface ResponderPortalOverviewDto {
  readonly organizationName: string;
  readonly responder: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  };
  readonly audits: readonly ResponderPortalAuditSummaryDto[];
}

export interface ResponderPortalAuditDetailDto {
  readonly organizationName: string;
  readonly responder: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  };
  readonly audit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
    readonly party: AuditParty;
    readonly objectives: readonly AuditObjective[];
    readonly auditee: {
      readonly id: string;
      readonly name: string;
    };
    readonly lead: {
      readonly id: string;
      readonly name: string;
    };
    readonly targets: ReadonlyArray<{
      readonly id: string;
      readonly name: string;
      readonly type: TargetType;
      readonly environment: string;
    }>;
    readonly canUploadResponses: boolean;
    readonly canSubmitCaps: boolean;
    readonly capDeadline: CapDeadlineInfo | null;
  };
  readonly summary: EvidenceRequestSummary;
  readonly evidenceRequests: readonly EvidenceRequestDto[];
  readonly sharedFindings: readonly ResponderPortalSharedFindingDto[];
}

function toEvidenceRequestDto(row: EvidenceRequestRecord): EvidenceRequestDto {
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    title: row.title,
    description: row.description,
    controlRefs: [...row.controlRefs],
    auditItemIds: [...row.auditItemIds],
    requestedFromUserId: row.requestedFromUserId,
    requestedFromUser: row.requestedFromUser
      ? {
          id: row.requestedFromUser.id,
          name: row.requestedFromUser.name,
          email: row.requestedFromUser.email,
        }
      : null,
    requestedFromName: row.requestedFromName,
    dueDate: row.dueDate ? row.dueDate.toISOString() : null,
    status: row.status,
    evidence: row.evidence.map((ev) => ({
      id: ev.id,
      fileName: ev.fileName,
      contentType: ev.contentType,
      size: ev.size,
      sha256: ev.sha256,
      internalOnly: ev.internalOnly,
      uploadedBy: {
        id: ev.uploadedBy.id,
        name: ev.uploadedBy.name,
      },
      createdAt: ev.createdAt.toISOString(),
    })),
    createdAt: row.createdAt.toISOString(),
  };
}

function toResponderInvitationDto(row: {
  readonly id: string;
  readonly email: string;
  readonly status: string;
  readonly expiresAt: Date;
  readonly inviter: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  };
}): AuditResponderInvitationDto {
  return {
    id: row.id,
    email: row.email,
    status: row.status,
    expiresAt: row.expiresAt.toISOString(),
    inviter: {
      id: row.inviter.id,
      name: row.inviter.name,
      email: row.inviter.email,
    },
  };
}

export async function resolveAuditRespondersPermissionContextForOrg(options: {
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
    return { isResponderOnAudit: true };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function resolveAuditEvidenceRequestsPermissionContextForOrg(options: {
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
      isAddressedToResponder: true,
    };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function resolveEvidenceRequestUpdatePermissionContextForOrg(options: {
  readonly orgId: string;
  readonly evidenceRequestId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  const repos = getRepositories();

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    await repos.evidenceRequests.getById(options.orgId, options.evidenceRequestId, {
      responderUserId: options.actorUserId,
    });
    return {
      isResponderOnAudit: true,
      isAddressedToResponder: true,
    };
  }

  const reqRow = await repos.evidenceRequests.getById(options.orgId, options.evidenceRequestId);
  const auditRow = await repos.audits.getById(options.orgId, reqRow.auditId);
  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function listAuditRespondersForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditRespondersListDto> {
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

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'audit.view', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  const listed = await repos.audits.listResponders(options.orgId, auditRow.id);
  return {
    auditId: auditRow.id,
    responders: listed.responders.map((entry) => ({
      userId: entry.userId,
      name: entry.name,
      email: entry.email,
    })),
    pendingInvitations: listed.pendingInvitations.map(toResponderInvitationDto),
  };
}

export async function inviteAuditResponderForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actor: AuthenticatedActor;
  readonly clientIp: string | null;
  readonly input: InviteAuditResponderInput;
}): Promise<InviteAuditResponderDto> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);

  if (!can(options.actor.membership.role, 'audit.assign')) {
    throw new ForbiddenError();
  }

  const profile = resolveProfileForAuditRow(auditRow);
  if (!doesProfileSupportAuditResponders(profile)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Auditee responders are not enabled for this audit profile',
    });
  }

  const expiresAt = new Date(Date.now() + INVITATION_EXPIRES_IN_SECONDS * 1_000);
  const expiresInDays = Math.round(INVITATION_EXPIRES_IN_SECONDS / (60 * 60 * 24));

  const result = await repos.members.inviteAuditResponder(options.orgId, auditRow.id, {
    email: options.input.email,
    inviterId: options.actor.user.id,
    expiresAt,
  });

  if (result.kind === 'invited') {
    const signedToken = signInvitationToken({
      orgId: result.invitation.orgId,
      invitationId: result.invitation.id,
    });
    const baseAppUrl = env.APP_URL.replace(/\/+$/, '');
    const acceptUrl = `${baseAppUrl}/accept-invite?token=${encodeURIComponent(signedToken)}`;

    const emailMessage = buildAuditResponderInviteEmail({
      appName: env.APP_NAME,
      recipientEmail: result.invitation.email,
      organizationName: result.invitation.org.name,
      auditTitle: result.audit.title,
      inviterName: options.actor.user.name,
      acceptUrl,
      expiresInDays,
    });
    await getEmailSender().send(emailMessage);

    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actor.user.id,
      action: ActivityAction.AUDIT_RESPONDER_INVITED,
      entityType: ActivityEntityType.AUDIT_RESPONDER,
      entityId: result.invitation.id,
      clientIp: options.clientIp,
      meta: {
        auditId: auditRow.id,
      },
    });

    return {
      kind: 'invited',
      responder: null,
      invitation: toResponderInvitationDto(result.invitation),
    };
  }

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actor.user.id,
    action: ActivityAction.AUDIT_RESPONDER_ADDED,
    entityType: ActivityEntityType.AUDIT_RESPONDER,
    entityId: result.responder.userId,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      responderName: result.responder.name,
    },
  });

  return {
    kind: 'attached_existing_responder',
    alreadyAttached: false,
    responder: {
      userId: result.responder.userId,
      name: result.responder.name,
      email: result.responder.email,
    },
    invitation: null,
  };
}

export async function removeAuditResponderForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly userOrInvitationId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<RemoveAuditResponderDto> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);

  if (!can(options.actorRole, 'audit.assign')) {
    throw new ForbiddenError();
  }

  const profile = resolveProfileForAuditRow(auditRow);
  if (!doesProfileSupportAuditResponders(profile)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Auditee responders are not enabled for this audit profile',
    });
  }

  const result = await repos.audits.revokeResponderOrInvitation(
    options.orgId,
    auditRow.id,
    options.userOrInvitationId,
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.AUDIT_RESPONDER_REMOVED,
    entityType: ActivityEntityType.AUDIT_RESPONDER,
    entityId: options.userOrInvitationId,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      removalKind: result.kind,
      ...(result.kind === 'removed_responder' ? { responderName: result.responderName } : {}),
    },
  });

  return {
    deleted: true,
    kind: result.kind,
  };
}

export async function listAuditEvidenceRequestsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditEvidenceRequestsListDto> {
  const permCtx = await resolveAuditEvidenceRequestsPermissionContextForOrg(options);
  if (!can(options.actorRole, 'evidenceRequest.view', permCtx)) {
    throw new ForbiddenError();
  }

  const rows = await getRepositories().evidenceRequests.listByAudit(
    options.orgId,
    options.auditId,
    options.actorRole === 'AUDITEE_RESPONDER'
      ? { responderUserId: options.actorUserId }
      : undefined,
  );

  const summary = summarizeEvidenceRequests(rows);
  return {
    auditId: options.auditId,
    summary,
    evidenceRequests: rows.map(toEvidenceRequestDto),
  };
}

export async function createAuditEvidenceRequestForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: CreateEvidenceRequestInput;
}): Promise<{ readonly evidenceRequest: EvidenceRequestDto }> {
  await ensureSystemCatalogSeeded();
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

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'evidenceRequest.manage', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  const profile = resolveProfileForAuditRow(auditRow);
  if (!doesProfileIncludeEvidenceRequests(profile)) {
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: 'Evidence requests are not enabled for this audit profile',
    });
  }

  const parsedDueDate =
    options.input.dueDate === undefined || options.input.dueDate === null
      ? null
      : new Date(options.input.dueDate);

  const created = await repos.evidenceRequests.create(
    options.orgId,
    auditRow.id,
    {
      title: options.input.title,
      description: options.input.description ?? null,
      controlRefs: options.input.controlRefs,
      auditItemIds: options.input.auditItemIds,
      requestedFromUserId: options.input.requestedFromUserId ?? null,
      requestedFromName: options.input.requestedFromName ?? null,
      dueDate: parsedDueDate,
    },
    { requireEditableAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.EVIDENCE_REQUEST_CREATED,
    entityType: ActivityEntityType.EVIDENCE_REQUEST,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      title: created.title,
    },
  });

  return {
    evidenceRequest: toEvidenceRequestDto(created),
  };
}

export async function updateEvidenceRequestForOrg(options: {
  readonly orgId: string;
  readonly evidenceRequestId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateEvidenceRequestInput;
}): Promise<{ readonly evidenceRequest: EvidenceRequestDto }> {
  const permCtx = await resolveEvidenceRequestUpdatePermissionContextForOrg(options);
  const isResponder = options.actorRole === 'AUDITEE_RESPONDER';

  if (isResponder) {
    if (!can(options.actorRole, 'evidenceRequest.respond', permCtx)) {
      throw new ForbiddenError();
    }
    const hasAuditorOnlyFields =
      options.input.title !== undefined ||
      options.input.description !== undefined ||
      options.input.controlRefs !== undefined ||
      options.input.auditItemIds !== undefined ||
      options.input.requestedFromUserId !== undefined ||
      options.input.requestedFromName !== undefined ||
      options.input.dueDate !== undefined;
    if (hasAuditorOnlyFields) {
      throw new ForbiddenError(
        'Auditee responders can only attach evidence and submit evidence request responses',
      );
    }
  } else {
    if (!can(options.actorRole, 'evidenceRequest.manage', permCtx)) {
      throw new ForbiddenError();
    }
  }

  const parsedDueDate =
    options.input.dueDate !== undefined
      ? options.input.dueDate === null
        ? null
        : new Date(options.input.dueDate)
      : undefined;

  const updated = await getRepositories().evidenceRequests.update(
    options.orgId,
    options.evidenceRequestId,
    {
      ...(options.input.title !== undefined ? { title: options.input.title } : {}),
      ...(options.input.description !== undefined
        ? { description: options.input.description }
        : {}),
      ...(options.input.controlRefs !== undefined
        ? { controlRefs: options.input.controlRefs }
        : {}),
      ...(options.input.auditItemIds !== undefined
        ? { auditItemIds: options.input.auditItemIds }
        : {}),
      ...(options.input.requestedFromUserId !== undefined
        ? { requestedFromUserId: options.input.requestedFromUserId }
        : {}),
      ...(options.input.requestedFromName !== undefined
        ? { requestedFromName: options.input.requestedFromName }
        : {}),
      ...(parsedDueDate !== undefined ? { dueDate: parsedDueDate } : {}),
      ...(options.input.status !== undefined ? { status: options.input.status } : {}),
      ...(options.input.evidenceIds !== undefined
        ? { evidenceIds: options.input.evidenceIds }
        : {}),
    },
    {
      requireEditableAudit: true,
      ...(isResponder ? { responderUserId: options.actorUserId } : {}),
      validateInTx: (existing, nextPublicEvidenceCount) => {
        if (isResponder && existing.status === 'ACCEPTED') {
          throw new ApiError({
            code: 'CONFLICT',
            status: 409,
            message: 'Accepted evidence requests are locked and cannot be modified by responders',
          });
        }

        if (options.input.status !== undefined) {
          const transition = canTransitionEvidenceRequest(
            existing.status,
            options.input.status,
            options.actorRole,
          );
          if (!transition.allowed) {
            if (transition.reasonCode === 'FORBIDDEN_ROLE') {
              throw new ForbiddenError(
                transition.message ??
                  'You do not have permission to perform this evidence request transition',
              );
            }
            throw new ApiError({
              code: 'CONFLICT',
              status: 409,
              message:
                transition.message ??
                `Cannot transition evidence request from ${existing.status} to ${options.input.status}`,
            });
          }

          if (
            (options.input.status === 'PROVIDED' || options.input.status === 'ACCEPTED') &&
            nextPublicEvidenceCount < 1
          ) {
            const msg =
              'At least one non-internal evidence file must be attached before marking an evidence request as provided or accepted';
            throw new ApiError({
              code: 'VALIDATION_ERROR',
              status: 422,
              message: msg,
              fields: {
                evidenceIds: msg,
              },
            });
          }
        }
      },
    },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: isResponder
      ? ActivityAction.EVIDENCE_REQUEST_RESPONDED
      : ActivityAction.EVIDENCE_REQUEST_UPDATED,
    entityType: ActivityEntityType.EVIDENCE_REQUEST,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.auditId,
      title: updated.title,
      status: updated.status,
    },
  });

  return {
    evidenceRequest: toEvidenceRequestDto(updated),
  };
}

export async function getResponderPortalOverviewForOrg(options: {
  readonly orgId: string;
  readonly actor: AuthenticatedActor;
}): Promise<ResponderPortalOverviewDto> {
  if (options.actor.membership.role !== 'AUDITEE_RESPONDER') {
    throw new ForbiddenError();
  }

  const assignedAudits = await getRepositories().audits.listForResponder(
    options.orgId,
    options.actor.user.id,
  );

  return {
    organizationName: options.actor.organization.name,
    responder: {
      id: options.actor.user.id,
      name: options.actor.user.name,
      email: options.actor.user.email,
    },
    audits: assignedAudits.map((audit) => ({
      auditId: audit.id,
      title: audit.title,
      status: audit.status,
      party: audit.party,
      objectives: [...audit.objectives],
      auditee: {
        id: audit.auditee.id,
        name: audit.auditee.name,
      },
      lead: {
        id: audit.lead.id,
        name: audit.lead.name,
      },
      targets: audit.targets.map((entry) => ({
        id: entry.target.id,
        name: entry.target.name,
        type: entry.target.type,
        environment: entry.target.environment,
      })),
      evidenceRequestSummary: summarizeEvidenceRequests(audit.evidenceRequests),
      sharedFindingsCount: audit.findings.length,
      createdAt: audit.createdAt.toISOString(),
    })),
  };
}

export async function getResponderPortalAuditDetailForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actor: AuthenticatedActor;
}): Promise<ResponderPortalAuditDetailDto> {
  if (options.actor.membership.role !== 'AUDITEE_RESPONDER') {
    throw new ForbiddenError();
  }

  await ensureSystemCatalogSeeded();
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);
  const isResponderOnAudit = auditRow.responders.some(
    (entry) => entry.user.id === options.actor.user.id,
  );
  if (!isResponderOnAudit) {
    throw new NotFoundError('Audit not found');
  }

  const profile = resolveProfileForAuditRow(auditRow);
  const hasAuditeeResponses = doesProfileIncludeAuditeeResponses(profile);

  const [evidenceRequests, sharedFindingRows, publicAuditEvidence, capRows] = await Promise.all([
    repos.evidenceRequests.listByAudit(options.orgId, auditRow.id, {
      responderUserId: options.actor.user.id,
    }),
    repos.findings.listByAudit(options.orgId, auditRow.id, {
      responderMode: true,
    }),
    repos.evidence.listByAudit(options.orgId, auditRow.id, {
      includeInternal: false,
    }),
    hasAuditeeResponses
      ? repos.findings.listCorrectiveActionPlansByAudit(options.orgId, auditRow.id, {
          responderUserId: options.actor.user.id,
        })
      : Promise.resolve([]),
  ]);

  const capsByFindingId = new Map<string, CorrectiveActionPlanDto[]>();
  for (const cap of capRows) {
    const existing = capsByFindingId.get(cap.findingId) ?? [];
    existing.push(toCorrectiveActionPlanDto(cap));
    capsByFindingId.set(cap.findingId, existing);
  }

  const sharedFindingIds = new Set(sharedFindingRows.map((f) => f.id));
  const publicEvidenceByFindingId = new Map<string, ResponderPortalSharedFindingEvidenceDto[]>();
  for (const ev of publicAuditEvidence) {
    if (
      ev.findingId !== null &&
      !ev.internalOnly &&
      ev.finding?.internalOnly !== true &&
      sharedFindingIds.has(ev.findingId)
    ) {
      const existing = publicEvidenceByFindingId.get(ev.findingId) ?? [];
      existing.push({
        id: ev.id,
        fileName: ev.fileName,
        contentType: ev.contentType,
        size: ev.size,
        createdAt: ev.createdAt.toISOString(),
      });
      publicEvidenceByFindingId.set(ev.findingId, existing);
    }
  }

  return {
    organizationName: options.actor.organization.name,
    responder: {
      id: options.actor.user.id,
      name: options.actor.user.name,
      email: options.actor.user.email,
    },
    audit: {
      id: auditRow.id,
      title: auditRow.title,
      status: auditRow.status,
      party: auditRow.party,
      objectives: [...auditRow.objectives],
      auditee: {
        id: auditRow.auditee.id,
        name: auditRow.auditee.name,
      },
      lead: {
        id: auditRow.lead.id,
        name: auditRow.lead.name,
      },
      targets: auditRow.targets.map((entry) => ({
        id: entry.target.id,
        name: entry.target.name,
        type: entry.target.type,
        environment: entry.target.environment,
      })),
      canUploadResponses: isAuditChecklistEditable(auditRow.status),
      canSubmitCaps: hasAuditeeResponses && isAuditAcceptingCaps(auditRow.status),
      capDeadline: hasAuditeeResponses
        ? computeCapDeadlineInfo({
            publishedAt: auditRow.publishedAt,
            partyDetails: auditRow.partyDetails,
          })
        : null,
    },
    summary: summarizeEvidenceRequests(evidenceRequests),
    evidenceRequests: evidenceRequests.map(toEvidenceRequestDto),
    sharedFindings: sharedFindingRows.map((finding) => ({
      id: finding.id,
      code: finding.code,
      title: finding.title,
      description: finding.description,
      affectedAsset: finding.affectedAsset,
      areaKey: finding.areaKey,
      riskLevel: finding.riskLevel,
      riskScore: finding.riskScore,
      cvssVector: finding.cvssVector,
      cvssScore: finding.cvssScore,
      cvssSeverity: deriveFindingCvssSeverity(finding),
      cweId: finding.cweId,
      affectedLocations: finding.affectedLocations.map((loc) => ({
        url: loc.url,
        ...(loc.method !== undefined ? { method: loc.method } : {}),
        ...(loc.parameter !== undefined ? { parameter: loc.parameter } : {}),
      })),
      stepsToReproduce: finding.stepsToReproduce,
      proofRequest: finding.proofRequest,
      proofResponse: finding.proofResponse,
      classification: finding.classification,
      remediation: finding.remediation,
      status: finding.status,
      evidence: publicEvidenceByFindingId.get(finding.id) ?? [],
      correctiveActionPlans: capsByFindingId.get(finding.id) ?? [],
      createdAt: finding.createdAt.toISOString(),
    })),
  };
}

export async function getResponderPortalAuditDetailOrNullForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actor: AuthenticatedActor;
}): Promise<ResponderPortalAuditDetailDto | null> {
  try {
    return await getResponderPortalAuditDetailForOrg(options);
  } catch (err) {
    if (err instanceof NotFoundError || err instanceof ForbiddenError) {
      return null;
    }
    throw err;
  }
}
