import { z } from 'zod';

import {
  AuditStatus,
  Role,
  type AuditStatus as AuditStatusType,
  type Role as RoleType,
} from './enums.js';

/** Roles restricted exclusively to Organization Owners (SPEC §2). */
export const OWNER_ONLY_ROLES: readonly RoleType[] = Object.freeze([Role.OWNER]);

/** Roles permitted to manage audits, templates, approvals, and publication (SPEC §2, FR-31). */
export const LEAD_ONLY_ROLES: readonly RoleType[] = Object.freeze([Role.OWNER, Role.LEAD_AUDITOR]);

/** Internal audit-team roles permitted to execute assigned audit work (SPEC §2). */
export const AUDITOR_EXECUTION_ROLES: readonly RoleType[] = Object.freeze([
  Role.OWNER,
  Role.LEAD_AUDITOR,
  Role.AUDITOR,
]);

/**
 * Roles for which TOTP multi-factor authentication is unconditionally mandatory (FR-2).
 */
export function doesRoleAlwaysRequireMfa(role: RoleType): boolean {
  return LEAD_ONLY_ROLES.includes(role);
}

/**
 * Evaluates whether a member with `role` in an organization with `settings` is required
 * to have TOTP MFA enabled (FR-2 & PLAN 2.5 org MFA policy).
 */
export function doesMemberRequireMfa(
  role: RoleType,
  settings?: { readonly requireMfaForAllMembers?: boolean | undefined } | null,
): boolean {
  return doesRoleAlwaysRequireMfa(role) || settings?.requireMfaForAllMembers === true;
}

export const PermissionActionValues = [
  // Organization & members
  'org.settings.view',
  'org.settings.update',
  'org.delete',
  'member.view',
  'member.manage',
  'dashboard.view',
  // Auditees, targets & assets
  'auditee.view',
  'auditee.manage',
  'target.view',
  'target.manage',
  'asset.view',
  'asset.manage',
  // Templates & compliance frameworks
  'template.view',
  'template.edit',
  'framework.view',
  'framework.import',
  // Audits
  'audit.create',
  'audit.view',
  'audit.update',
  'audit.assign',
  'audit.transition',
  'audit.publish',
  'audit.close',
  'audit.delete',
  'audit.opinion',
  // Checklist items & comments
  'item.view',
  'item.update',
  'item.createCustom',
  'comment.view',
  'comment.create',
  // Findings
  'finding.view',
  'finding.create',
  'finding.update',
  'finding.delete',
  'finding.verify',
  'finding.shareWithAuditee',
  // Evidence
  'evidence.view',
  'evidence.upload',
  // Next-steps actions & follow-ups
  'action.view',
  'action.manage',
  'action.updateStatus',
  'followUp.manage',
  // Reports & share links
  'report.preview',
  'report.view',
  'shareLink.manage',
  // Audit-type modules (Milestone 5B)
  'control.view',
  'control.override',
  'evidenceRequest.view',
  'evidenceRequest.manage',
  'evidenceRequest.respond',
  'cap.view',
  'cap.create',
  'cap.decide',
  'attackStep.manage',
  'seCampaign.manage',
  'risk.view',
  'risk.manage',
  'risk.accept',
  'timeline.manage',
  'retest.manage',
  // Built-in scanning (Milestone 11)
  'scan.view',
  'scan.start',
  'scan.stop',
] as const;

export const PermissionActionSchema = z.enum(PermissionActionValues);
export type PermissionAction = z.infer<typeof PermissionActionSchema>;
export const PermissionAction = PermissionActionSchema.enum;

/**
 * Resource-scoped authorization context evaluated by `can(role, action, ctx)` (SPEC §2 & PLAN 1.5).
 * Context-dependent rules always **fail closed** (`false`) when a required flag is omitted.
 */
export interface PermissionContext {
  /** True when the acting `AUDITOR` is assigned to the target audit (`AuditAssignee`). */
  readonly isAssignedToAudit?: boolean;
  /** True when the target audit / report has been shared with the acting `VIEWER`. */
  readonly isSharedWithViewer?: boolean;
  /** True when the acting `AUDITEE_RESPONDER` is invited to the target audit (`AuditResponder`). */
  readonly isResponderOnAudit?: boolean;
  /** Explicit flag indicating the target audit / report is published. */
  readonly isPublished?: boolean;
  /** Current status of the target audit; `PUBLISHED` and `CLOSED` satisfy published-report checks. */
  readonly auditStatus?: AuditStatusType;
  /** True when the target finding has `sharedWithAuditee === true` (FR-94). */
  readonly sharedWithAuditee?: boolean;
  /** True when the target evidence request (or upload target) is addressed to the responder. */
  readonly isAddressedToResponder?: boolean;
  /** True when the target remediation action is assigned to the acting `VIEWER`. */
  readonly isAssignedToAction?: boolean;
  /** Must be explicitly `false` on `Finding` / `Evidence` reads for `VIEWER` and `AUDITEE_RESPONDER`. */
  readonly internalOnly?: boolean;
  /** True when an assigned `AUDITOR` supplies a verification note for `finding.verify` (PLAN 5.2). */
  readonly hasVerificationNote?: boolean;
}

export type PermissionPredicate = (ctx: PermissionContext) => boolean;
export type PermissionRule = boolean | PermissionPredicate;
export type RolePermissionRow = Readonly<Record<RoleType, PermissionRule>>;

function getOwnBool(ctx: PermissionContext, key: keyof PermissionContext): boolean {
  return Object.hasOwn(ctx, key) && ctx[key] === true;
}

function isExplicitlyPublicToExternal(ctx: PermissionContext): boolean {
  return Object.hasOwn(ctx, 'internalOnly') && ctx.internalOnly === false;
}

function isNotMarkedInternalOnUpload(ctx: PermissionContext): boolean {
  if (!Object.hasOwn(ctx, 'internalOnly') || ctx.internalOnly === undefined) {
    return true;
  }
  return ctx.internalOnly === false;
}

function isPublishedForViewer(ctx: PermissionContext): boolean {
  if (Object.hasOwn(ctx, 'isPublished')) {
    if (ctx.isPublished !== true) {
      return false;
    }
    if (Object.hasOwn(ctx, 'auditStatus') && ctx.auditStatus !== undefined) {
      return ctx.auditStatus === AuditStatus.PUBLISHED || ctx.auditStatus === AuditStatus.CLOSED;
    }
    return true;
  }
  if (Object.hasOwn(ctx, 'auditStatus')) {
    return ctx.auditStatus === AuditStatus.PUBLISHED || ctx.auditStatus === AuditStatus.CLOSED;
  }
  return false;
}

const isAssignedAuditor: PermissionPredicate = (ctx) => getOwnBool(ctx, 'isAssignedToAudit');

const isAssignedAuditorWithNote: PermissionPredicate = (ctx) =>
  getOwnBool(ctx, 'isAssignedToAudit') && getOwnBool(ctx, 'hasVerificationNote');

const isSharedPublishedViewer: PermissionPredicate = (ctx) =>
  getOwnBool(ctx, 'isSharedWithViewer') && isPublishedForViewer(ctx);

const isSharedPublishedViewerPublicEvidence: PermissionPredicate = (ctx) =>
  isSharedPublishedViewer(ctx) && isExplicitlyPublicToExternal(ctx);

const isAssignedActionViewer: PermissionPredicate = (ctx) =>
  isSharedPublishedViewer(ctx) && getOwnBool(ctx, 'isAssignedToAction');

const isResponderOnSharedPublicFinding: PermissionPredicate = (ctx) =>
  getOwnBool(ctx, 'isResponderOnAudit') &&
  getOwnBool(ctx, 'sharedWithAuditee') &&
  isExplicitlyPublicToExternal(ctx);

const isResponderOnAddressedRequest: PermissionPredicate = (ctx) =>
  getOwnBool(ctx, 'isResponderOnAudit') && getOwnBool(ctx, 'isAddressedToResponder');

const isResponderUploadingForAddressedRequest: PermissionPredicate = (ctx) =>
  isResponderOnAddressedRequest(ctx) && isNotMarkedInternalOnUpload(ctx);

const isResponderViewingPermittedEvidence: PermissionPredicate = (ctx) =>
  getOwnBool(ctx, 'isResponderOnAudit') &&
  isExplicitlyPublicToExternal(ctx) &&
  (getOwnBool(ctx, 'isAddressedToResponder') || getOwnBool(ctx, 'sharedWithAuditee'));

function staticRolesRow(allowedRoles: readonly RoleType[]): RolePermissionRow {
  return Object.freeze({
    OWNER: allowedRoles.includes(Role.OWNER),
    LEAD_AUDITOR: allowedRoles.includes(Role.LEAD_AUDITOR),
    AUDITOR: allowedRoles.includes(Role.AUDITOR),
    VIEWER: allowedRoles.includes(Role.VIEWER),
    AUDITEE_RESPONDER: allowedRoles.includes(Role.AUDITEE_RESPONDER),
  });
}

const OWNER_ONLY_ROW: RolePermissionRow = staticRolesRow(OWNER_ONLY_ROLES);
const LEAD_ONLY_ROW: RolePermissionRow = staticRolesRow(LEAD_ONLY_ROLES);
const INTERNAL_TEAM_READ_ROW: RolePermissionRow = staticRolesRow(AUDITOR_EXECUTION_ROLES);

const ASSIGNED_AUDITOR_ROW: RolePermissionRow = Object.freeze({
  OWNER: true,
  LEAD_AUDITOR: true,
  AUDITOR: isAssignedAuditor,
  VIEWER: false,
  AUDITEE_RESPONDER: false,
});

/**
 * Single declarative permission table covering all `PermissionAction × Role` pairs (SPEC §2, §7.3 & PLAN 1.5).
 */
export const PERMISSION_TABLE: Readonly<Record<PermissionAction, RolePermissionRow>> =
  Object.freeze({
    // Organization & members
    'org.settings.view': INTERNAL_TEAM_READ_ROW,
    'org.settings.update': OWNER_ONLY_ROW,
    'org.delete': OWNER_ONLY_ROW,
    'member.view': INTERNAL_TEAM_READ_ROW,
    'member.manage': OWNER_ONLY_ROW,
    'dashboard.view': INTERNAL_TEAM_READ_ROW,

    // Auditees, targets & assets
    'auditee.view': INTERNAL_TEAM_READ_ROW,
    'auditee.manage': LEAD_ONLY_ROW,
    'target.view': INTERNAL_TEAM_READ_ROW,
    'target.manage': LEAD_ONLY_ROW,
    'asset.view': ASSIGNED_AUDITOR_ROW,
    'asset.manage': ASSIGNED_AUDITOR_ROW,

    // Templates & compliance frameworks
    'template.view': INTERNAL_TEAM_READ_ROW,
    'template.edit': LEAD_ONLY_ROW,
    'framework.view': INTERNAL_TEAM_READ_ROW,
    'framework.import': LEAD_ONLY_ROW,

    // Audits
    'audit.create': LEAD_ONLY_ROW,
    'audit.view': ASSIGNED_AUDITOR_ROW,
    'audit.update': LEAD_ONLY_ROW,
    'audit.assign': LEAD_ONLY_ROW,
    'audit.transition': ASSIGNED_AUDITOR_ROW,
    'audit.publish': LEAD_ONLY_ROW,
    'audit.close': LEAD_ONLY_ROW,
    'audit.delete': LEAD_ONLY_ROW,
    'audit.opinion': LEAD_ONLY_ROW,

    // Checklist items & comments
    'item.view': ASSIGNED_AUDITOR_ROW,
    'item.update': ASSIGNED_AUDITOR_ROW,
    'item.createCustom': ASSIGNED_AUDITOR_ROW,
    'comment.view': ASSIGNED_AUDITOR_ROW,
    'comment.create': ASSIGNED_AUDITOR_ROW,

    // Findings
    'finding.view': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditor,
      VIEWER: false,
      AUDITEE_RESPONDER: isResponderOnSharedPublicFinding,
    }),
    'finding.create': ASSIGNED_AUDITOR_ROW,
    'finding.update': ASSIGNED_AUDITOR_ROW,
    'finding.delete': LEAD_ONLY_ROW,
    'finding.verify': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditorWithNote,
      VIEWER: false,
      AUDITEE_RESPONDER: false,
    }),
    'finding.shareWithAuditee': LEAD_ONLY_ROW,

    // Evidence
    'evidence.view': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditor,
      VIEWER: isSharedPublishedViewerPublicEvidence,
      AUDITEE_RESPONDER: isResponderViewingPermittedEvidence,
    }),
    'evidence.upload': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditor,
      VIEWER: false,
      AUDITEE_RESPONDER: isResponderUploadingForAddressedRequest,
    }),

    // Next-steps actions & follow-ups
    'action.view': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditor,
      VIEWER: isSharedPublishedViewer,
      AUDITEE_RESPONDER: false,
    }),
    'action.manage': LEAD_ONLY_ROW,
    'action.updateStatus': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditor,
      VIEWER: isAssignedActionViewer,
      AUDITEE_RESPONDER: false,
    }),
    'followUp.manage': LEAD_ONLY_ROW,

    // Reports & share links
    'report.preview': ASSIGNED_AUDITOR_ROW,
    'report.view': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditor,
      VIEWER: isSharedPublishedViewer,
      AUDITEE_RESPONDER: false,
    }),
    'shareLink.manage': LEAD_ONLY_ROW,

    // Audit-type modules (Milestone 5B)
    'control.view': ASSIGNED_AUDITOR_ROW,
    'control.override': LEAD_ONLY_ROW,
    'evidenceRequest.view': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditor,
      VIEWER: false,
      AUDITEE_RESPONDER: isResponderOnAddressedRequest,
    }),
    'evidenceRequest.manage': ASSIGNED_AUDITOR_ROW,
    'evidenceRequest.respond': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: false,
      AUDITOR: false,
      VIEWER: false,
      AUDITEE_RESPONDER: isResponderOnAddressedRequest,
    }),
    'cap.view': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: true,
      AUDITOR: isAssignedAuditor,
      VIEWER: false,
      AUDITEE_RESPONDER: isResponderOnSharedPublicFinding,
    }),
    'cap.create': Object.freeze({
      OWNER: true,
      LEAD_AUDITOR: false,
      AUDITOR: false,
      VIEWER: false,
      AUDITEE_RESPONDER: isResponderOnSharedPublicFinding,
    }),
    'cap.decide': LEAD_ONLY_ROW,
    'attackStep.manage': ASSIGNED_AUDITOR_ROW,
    'seCampaign.manage': ASSIGNED_AUDITOR_ROW,
    'risk.view': ASSIGNED_AUDITOR_ROW,
    'risk.manage': ASSIGNED_AUDITOR_ROW,
    'risk.accept': LEAD_ONLY_ROW,
    'timeline.manage': ASSIGNED_AUDITOR_ROW,
    'retest.manage': ASSIGNED_AUDITOR_ROW,

    // Built-in scanning (Milestone 11)
    'scan.view': ASSIGNED_AUDITOR_ROW,
    'scan.start': LEAD_ONLY_ROW,
    'scan.stop': ASSIGNED_AUDITOR_ROW,
  });

const EMPTY_CONTEXT: PermissionContext = Object.freeze({});

/**
 * Evaluates whether `role` is authorized to perform `action` under `ctx` using the single
 * `PERMISSION_TABLE` derived from SPEC §2 (PLAN 1.5).
 *
 * Unknown roles, unknown actions, prototype keys (`constructor`, `__proto__`), malformed contexts,
 * and omitted required context flags always fail closed (`false`).
 */
export function can(
  role: RoleType,
  action: PermissionAction,
  ctx: PermissionContext = EMPTY_CONTEXT,
): boolean {
  if (!Object.hasOwn(PERMISSION_TABLE, action)) {
    return false;
  }
  const row = PERMISSION_TABLE[action];
  if (!Object.hasOwn(row, role)) {
    return false;
  }
  if (typeof ctx !== 'object' || ctx === null || Array.isArray(ctx)) {
    return false;
  }
  const rule = row[role];
  return typeof rule === 'function' ? rule(ctx) : rule;
}
