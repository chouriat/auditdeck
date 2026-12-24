import { describe, expect, it } from 'vitest';

import {
  AUDITOR_EXECUTION_ROLES,
  can,
  doesMemberRequireMfa,
  doesRoleAlwaysRequireMfa,
  LEAD_ONLY_ROLES,
  OWNER_ONLY_ROLES,
  PERMISSION_TABLE,
  PermissionActionValues,
  RoleValues,
  type PermissionAction,
  type PermissionContext,
  type Role,
} from '../src/index.js';

const MAX_PERMISSIVE_CONTEXT: PermissionContext = Object.freeze({
  isAssignedToAudit: true,
  isSharedWithViewer: true,
  isResponderOnAudit: true,
  isPublished: true,
  auditStatus: 'PUBLISHED',
  sharedWithAuditee: true,
  isAddressedToResponder: true,
  isAssignedToAction: true,
  internalOnly: false,
  hasVerificationNote: true,
});

const OWNER_ONLY_ACTIONS: ReadonlySet<PermissionAction> = new Set([
  'org.settings.update',
  'org.delete',
  'member.manage',
]);

const RESPONDER_SUBMISSION_ACTIONS: ReadonlySet<PermissionAction> = new Set([
  'evidenceRequest.respond',
  'cap.create',
]);

const AUDITOR_ORG_READ_ACTIONS: ReadonlySet<PermissionAction> = new Set([
  'org.settings.view',
  'member.view',
  'dashboard.view',
  'auditee.view',
  'target.view',
  'template.view',
  'framework.view',
]);

const AUDITOR_ASSIGNED_ACTIONS: ReadonlySet<PermissionAction> = new Set([
  'asset.view',
  'asset.manage',
  'audit.view',
  'audit.transition',
  'item.view',
  'item.update',
  'item.createCustom',
  'comment.view',
  'comment.create',
  'finding.view',
  'finding.create',
  'finding.update',
  'evidence.view',
  'evidence.upload',
  'action.view',
  'action.updateStatus',
  'report.preview',
  'report.view',
  'control.view',
  'evidenceRequest.view',
  'evidenceRequest.manage',
  'cap.view',
  'attackStep.manage',
  'seCampaign.manage',
  'risk.view',
  'risk.manage',
  'timeline.manage',
  'retest.manage',
  'scan.view',
  'scan.stop',
]);

const VIEWER_ALLOWED_ACTIONS: ReadonlySet<PermissionAction> = new Set([
  'evidence.view',
  'action.view',
  'action.updateStatus',
  'report.view',
]);

const RESPONDER_ALLOWED_ACTIONS: ReadonlySet<PermissionAction> = new Set([
  'finding.view',
  'evidence.view',
  'evidence.upload',
  'evidenceRequest.view',
  'evidenceRequest.respond',
  'cap.view',
  'cap.create',
]);

describe('Task 1.5: PERMISSION_TABLE structure and shared role tiers', () => {
  it('defines a deeply frozen exhaustive PermissionAction x Role table', () => {
    expect(OWNER_ONLY_ROLES).toEqual(['OWNER']);
    expect(LEAD_ONLY_ROLES).toEqual(['OWNER', 'LEAD_AUDITOR']);
    expect(AUDITOR_EXECUTION_ROLES).toEqual(['OWNER', 'LEAD_AUDITOR', 'AUDITOR']);
    expect(Object.isFrozen(OWNER_ONLY_ROLES)).toBe(true);
    expect(Object.isFrozen(LEAD_ONLY_ROLES)).toBe(true);
    expect(Object.isFrozen(AUDITOR_EXECUTION_ROLES)).toBe(true);

    expect(Object.isFrozen(PERMISSION_TABLE)).toBe(true);
    expect(Object.keys(PERMISSION_TABLE).sort()).toEqual([...PermissionActionValues].sort());

    for (const action of PermissionActionValues) {
      const row = PERMISSION_TABLE[action];
      expect(Object.isFrozen(row)).toBe(true);
      expect(Object.keys(row).sort()).toEqual([...RoleValues].sort());
    }
  });

  it('includes every action named explicitly in PLAN 1.5', () => {
    const planExamples: readonly PermissionAction[] = [
      'audit.create',
      'audit.publish',
      'item.update',
      'finding.verify',
      'template.edit',
      'member.manage',
      'report.view',
      'action.updateStatus',
    ];
    for (const action of planExamples) {
      expect(PermissionActionValues).toContain(action);
    }
  });
});

describe('Task 1.5: exhaustive Role x PermissionAction matrix (SPEC §2)', () => {
  it('matches SPEC §2 across all 5 roles x 63 actions (315 cells) under empty context {}', () => {
    expect(PermissionActionValues).toHaveLength(63);
    let checked = 0;

    for (const action of PermissionActionValues) {
      for (const role of RoleValues) {
        checked += 1;
        let expected = false;

        switch (role) {
          case 'OWNER':
            expected = true;
            break;
          case 'LEAD_AUDITOR':
            expected = !OWNER_ONLY_ACTIONS.has(action) && !RESPONDER_SUBMISSION_ACTIONS.has(action);
            break;
          case 'AUDITOR':
            // Unassigned auditor can only read org-level directories, never an unassigned audit
            expected = AUDITOR_ORG_READ_ACTIONS.has(action);
            break;
          case 'VIEWER':
          case 'AUDITEE_RESPONDER':
            // Without explicit sharing / responder context, external roles get zero access
            expected = false;
            break;
        }

        expect(can(role, action), `${role} on ${action} with empty ctx`).toBe(expected);
      }
    }

    expect(checked).toBe(315);
  });

  it('matches SPEC §2 across all 5 roles x 63 actions (315 cells) under maximal permissive context', () => {
    let checked = 0;

    for (const action of PermissionActionValues) {
      for (const role of RoleValues) {
        checked += 1;
        let expected = false;

        switch (role) {
          case 'OWNER':
            expected = true;
            break;
          case 'LEAD_AUDITOR':
            expected = !OWNER_ONLY_ACTIONS.has(action) && !RESPONDER_SUBMISSION_ACTIONS.has(action);
            break;
          case 'AUDITOR':
            expected =
              AUDITOR_ORG_READ_ACTIONS.has(action) ||
              AUDITOR_ASSIGNED_ACTIONS.has(action) ||
              action === 'finding.verify';
            break;
          case 'VIEWER':
            expected = VIEWER_ALLOWED_ACTIONS.has(action);
            break;
          case 'AUDITEE_RESPONDER':
            expected = RESPONDER_ALLOWED_ACTIONS.has(action);
            break;
        }

        expect(
          can(role, action, MAX_PERMISSIVE_CONTEXT),
          `${role} on ${action} with permissive ctx`,
        ).toBe(expected);
      }
    }

    expect(checked).toBe(315);
  });
});

describe('Task 1.5: context boundaries and fail-closed security rules', () => {
  it('enforces AUDITOR assignment and manual verification note requirements (SPEC §2, PLAN 5.2)', () => {
    expect(can('AUDITOR', 'audit.view', { isAssignedToAudit: false })).toBe(false);
    expect(can('AUDITOR', 'audit.view', { isAssignedToAudit: true })).toBe(true);

    expect(can('AUDITOR', 'item.update', { isAssignedToAudit: false })).toBe(false);
    expect(can('AUDITOR', 'item.update', { isAssignedToAudit: true })).toBe(true);

    // finding.verify requires BOTH assignment AND verification note for AUDITOR, but not for LEAD/OWNER
    expect(can('AUDITOR', 'finding.verify', { isAssignedToAudit: true })).toBe(false);
    expect(
      can('AUDITOR', 'finding.verify', { isAssignedToAudit: false, hasVerificationNote: true }),
    ).toBe(false);
    expect(
      can('AUDITOR', 'finding.verify', { isAssignedToAudit: true, hasVerificationNote: true }),
    ).toBe(true);
    expect(can('LEAD_AUDITOR', 'finding.verify', {})).toBe(true);
    expect(can('OWNER', 'finding.verify', {})).toBe(true);

    // Assigned auditor still cannot publish, close, edit templates, manage members, override controls, or accept risk
    for (const forbidden of [
      'audit.create',
      'audit.publish',
      'audit.close',
      'template.edit',
      'framework.import',
      'control.override',
      'member.manage',
      'risk.accept',
      'finding.shareWithAuditee',
      'cap.decide',
    ] as const) {
      expect(can('AUDITOR', forbidden, MAX_PERMISSIVE_CONTEXT)).toBe(false);
    }
  });

  it('enforces VIEWER sharing, published status, internalOnly=false, and action ownership', () => {
    // Omitting publication status fails closed even when shared with viewer
    expect(can('VIEWER', 'report.view', { isSharedWithViewer: true })).toBe(false);
    expect(can('VIEWER', 'action.view', { isSharedWithViewer: true })).toBe(false);

    // Unpublished audit statuses deny VIEWER access
    for (const status of ['DRAFT', 'IN_PROGRESS', 'IN_REVIEW', 'ARCHIVED'] as const) {
      expect(can('VIEWER', 'report.view', { isSharedWithViewer: true, auditStatus: status })).toBe(
        false,
      );
      // Contradictory isPublished: true + DRAFT still fails closed
      expect(
        can('VIEWER', 'report.view', {
          isSharedWithViewer: true,
          isPublished: true,
          auditStatus: status,
        }),
      ).toBe(false);
    }

    // PUBLISHED and CLOSED allow shared VIEWER access
    for (const status of ['PUBLISHED', 'CLOSED'] as const) {
      expect(can('VIEWER', 'report.view', { isSharedWithViewer: true, auditStatus: status })).toBe(
        true,
      );
      expect(can('VIEWER', 'action.view', { isSharedWithViewer: true, auditStatus: status })).toBe(
        true,
      );
    }

    // Unshared published report denies VIEWER
    expect(
      can('VIEWER', 'report.view', { isSharedWithViewer: false, auditStatus: 'PUBLISHED' }),
    ).toBe(false);

    // action.updateStatus requires isAssignedToAction: true
    expect(
      can('VIEWER', 'action.updateStatus', {
        isSharedWithViewer: true,
        isPublished: true,
      }),
    ).toBe(false);
    expect(
      can('VIEWER', 'action.updateStatus', {
        isSharedWithViewer: true,
        isPublished: true,
        isAssignedToAction: true,
      }),
    ).toBe(true);

    // evidence.view fails closed when internalOnly is true OR omitted
    expect(can('VIEWER', 'evidence.view', { isSharedWithViewer: true, isPublished: true })).toBe(
      false,
    );
    expect(
      can('VIEWER', 'evidence.view', {
        isSharedWithViewer: true,
        isPublished: true,
        internalOnly: true,
      }),
    ).toBe(false);
    expect(
      can('VIEWER', 'evidence.view', {
        isSharedWithViewer: true,
        isPublished: true,
        internalOnly: false,
      }),
    ).toBe(true);
  });

  it('restricts AUDITEE_RESPONDER strictly to their audit, shared public findings, and addressed requests', () => {
    // 1. Findings & CAPs require isResponderOnAudit && sharedWithAuditee && internalOnly === false
    for (const action of ['finding.view', 'cap.view', 'cap.create'] as const) {
      // Missing internalOnly fails closed
      expect(
        can('AUDITEE_RESPONDER', action, { isResponderOnAudit: true, sharedWithAuditee: true }),
      ).toBe(false);
      // internalOnly: true denied even if sharedWithAuditee: true
      expect(
        can('AUDITEE_RESPONDER', action, {
          isResponderOnAudit: true,
          sharedWithAuditee: true,
          internalOnly: true,
        }),
      ).toBe(false);
      // Unshared finding denied
      expect(
        can('AUDITEE_RESPONDER', action, {
          isResponderOnAudit: true,
          sharedWithAuditee: false,
          internalOnly: false,
        }),
      ).toBe(false);
      // Responder on another audit denied
      expect(
        can('AUDITEE_RESPONDER', action, {
          isResponderOnAudit: false,
          sharedWithAuditee: true,
          internalOnly: false,
        }),
      ).toBe(false);
      // Valid shared public finding on their audit allowed
      expect(
        can('AUDITEE_RESPONDER', action, {
          isResponderOnAudit: true,
          sharedWithAuditee: true,
          internalOnly: false,
        }),
      ).toBe(true);
    }

    // 2. Evidence requests & uploads require isResponderOnAudit && isAddressedToResponder
    for (const action of [
      'evidenceRequest.view',
      'evidenceRequest.respond',
      'evidence.upload',
    ] as const) {
      expect(can('AUDITEE_RESPONDER', action, { isResponderOnAudit: true })).toBe(false);
      expect(
        can('AUDITEE_RESPONDER', action, {
          isResponderOnAudit: false,
          isAddressedToResponder: true,
        }),
      ).toBe(false);
      expect(
        can('AUDITEE_RESPONDER', action, {
          isResponderOnAudit: true,
          isAddressedToResponder: true,
        }),
      ).toBe(true);
    }

    // Responder cannot upload internalOnly evidence
    expect(
      can('AUDITEE_RESPONDER', 'evidence.upload', {
        isResponderOnAudit: true,
        isAddressedToResponder: true,
        internalOnly: true,
      }),
    ).toBe(false);

    // 3. Evidence download requires internalOnly === false AND (addressed request OR shared finding)
    expect(
      can('AUDITEE_RESPONDER', 'evidence.view', {
        isResponderOnAudit: true,
        internalOnly: false,
      }),
    ).toBe(false);
    expect(
      can('AUDITEE_RESPONDER', 'evidence.view', {
        isResponderOnAudit: true,
        isAddressedToResponder: true,
        internalOnly: true,
      }),
    ).toBe(false);
    expect(
      can('AUDITEE_RESPONDER', 'evidence.view', {
        isResponderOnAudit: true,
        isAddressedToResponder: true,
        internalOnly: false,
      }),
    ).toBe(true);
    expect(
      can('AUDITEE_RESPONDER', 'evidence.view', {
        isResponderOnAudit: true,
        sharedWithAuditee: true,
        internalOnly: false,
      }),
    ).toBe(true);
  });

  it('fails closed without throwing on unknown roles, prototype keys, or inherited context properties', () => {
    for (const badKey of ['constructor', 'toString', '__proto__', 'SUPERADMIN']) {
      expect(can(badKey as Role, 'audit.view', MAX_PERMISSIVE_CONTEXT)).toBe(false);
      expect(can('OWNER', badKey as PermissionAction, MAX_PERMISSIVE_CONTEXT)).toBe(false);
    }

    // Inherited prototype properties on ctx must never grant access
    const inheritedCtx = Object.create(MAX_PERMISSIVE_CONTEXT) as PermissionContext;
    expect(can('AUDITOR', 'item.update', inheritedCtx)).toBe(false);
    expect(can('VIEWER', 'report.view', inheritedCtx)).toBe(false);
    expect(can('AUDITEE_RESPONDER', 'finding.view', inheritedCtx)).toBe(false);

    // Malformed runtime ctx values fail closed
    expect(can('OWNER', 'audit.create', null as unknown as PermissionContext)).toBe(false);
    expect(can('OWNER', 'audit.create', [] as unknown as PermissionContext)).toBe(false);
  });

  it('evaluates role-based and org-policy MFA requirements (FR-2 & PLAN 2.5)', () => {
    expect(doesRoleAlwaysRequireMfa('OWNER')).toBe(true);
    expect(doesRoleAlwaysRequireMfa('LEAD_AUDITOR')).toBe(true);
    expect(doesRoleAlwaysRequireMfa('AUDITOR')).toBe(false);
    expect(doesRoleAlwaysRequireMfa('VIEWER')).toBe(false);
    expect(doesRoleAlwaysRequireMfa('AUDITEE_RESPONDER')).toBe(false);

    for (const role of RoleValues) {
      expect(doesMemberRequireMfa(role, { requireMfaForAllMembers: true })).toBe(true);
    }

    expect(doesMemberRequireMfa('OWNER', { requireMfaForAllMembers: false })).toBe(true);
    expect(doesMemberRequireMfa('LEAD_AUDITOR', { requireMfaForAllMembers: false })).toBe(true);
    expect(doesMemberRequireMfa('AUDITOR', { requireMfaForAllMembers: false })).toBe(false);
    expect(doesMemberRequireMfa('VIEWER', null)).toBe(false);
  });
});
