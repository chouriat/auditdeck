import { z } from 'zod';

/**
 * Canonical `ActivityLog.action` identifiers across auth, membership, audit, report,
 * share-link, and evidence events (SPEC §7.3, FR-36, NFR-1 & PLAN 2.4).
 */
export const ActivityAction = Object.freeze({
  // Authentication, MFA & rate limiting (Task 2.4)
  AUTH_SIGN_UP: 'auth.sign_up',
  AUTH_LOGIN_SUCCEEDED: 'auth.login.succeeded',
  AUTH_LOGIN_FAILED: 'auth.login.failed',
  AUTH_LOGOUT: 'auth.logout',
  AUTH_MFA_CHALLENGE_PASSED: 'auth.mfa.challenge_passed',
  AUTH_MFA_CHALLENGE_FAILED: 'auth.mfa.challenge_failed',
  AUTH_MFA_ENABLED: 'auth.mfa.enabled',
  AUTH_MFA_DISABLED: 'auth.mfa.disabled',
  AUTH_MFA_BACKUP_CODES_REGENERATED: 'auth.mfa.backup_codes_regenerated',
  AUTH_PASSWORD_RESET_REQUESTED: 'auth.password_reset.requested',
  AUTH_PASSWORD_RESET_COMPLETED: 'auth.password_reset.completed',
  AUTH_RATE_LIMITED: 'auth.rate_limited',

  // Organization & memberships (Task 2.5)
  MEMBER_INVITED: 'member.invited',
  MEMBER_INVITE_CANCELED: 'member.invite_canceled',
  MEMBER_JOINED: 'member.joined',
  MEMBER_ROLE_CHANGED: 'member.role_changed',
  MEMBER_REMOVED: 'member.removed',
  ORG_SETTINGS_UPDATED: 'org.settings_updated',

  // Auditees, targets & assets (Tasks 3.1 & 5.10)
  AUDITEE_CREATED: 'auditee.created',
  AUDITEE_UPDATED: 'auditee.updated',
  AUDITEE_DELETED: 'auditee.deleted',
  TARGET_CREATED: 'target.created',
  TARGET_UPDATED: 'target.updated',
  TARGET_DELETED: 'target.deleted',
  ASSET_CREATED: 'asset.created',
  ASSET_UPDATED: 'asset.updated',
  ASSET_DELETED: 'asset.deleted',

  // Templates & frameworks (Tasks 3.2 & 5.5)
  TEMPLATE_CLONED: 'template.cloned',
  TEMPLATE_IMPORTED: 'template.imported',
  TEMPLATE_VERSION_CREATED: 'template.version_created',
  TEMPLATE_VERSION_UPDATED: 'template.version_updated',
  FRAMEWORK_IMPORTED: 'framework.imported',

  // Audits, items, findings, controls & actions (Milestones 4–6)
  AUDIT_CREATED: 'audit.created',
  AUDIT_UPDATED: 'audit.updated',
  AUDIT_STATUS_CHANGED: 'audit.status_changed',
  AUDIT_ASSIGNED: 'audit.assigned',
  AUDIT_OPINION_RECORDED: 'audit.opinion_recorded',
  AUDIT_VIEWERS_UPDATED: 'audit.viewers_updated',
  AUDIT_RESPONDER_INVITED: 'audit.responder_invited',
  AUDIT_RESPONDER_ADDED: 'audit.responder_added',
  AUDIT_RESPONDER_REMOVED: 'audit.responder_removed',
  AUDIT_DELETED: 'audit.deleted',
  ITEM_RESULT_UPDATED: 'item.result_updated',
  ITEM_CUSTOM_CREATED: 'item.custom_created',
  CONTROL_STATUS_OVERRIDDEN: 'control.overridden',
  EVIDENCE_REQUEST_CREATED: 'evidence_request.created',
  EVIDENCE_REQUEST_UPDATED: 'evidence_request.updated',
  EVIDENCE_REQUEST_RESPONDED: 'evidence_request.responded',
  CAP_SUBMITTED: 'cap.submitted',
  CAP_DECIDED: 'cap.decided',
  ATTACK_STEP_CREATED: 'attack_step.created',
  ATTACK_STEP_UPDATED: 'attack_step.updated',
  ATTACK_STEP_DELETED: 'attack_step.deleted',
  SE_CAMPAIGN_CREATED: 'se_campaign.created',
  SE_CAMPAIGN_UPDATED: 'se_campaign.updated',
  SE_CAMPAIGN_DELETED: 'se_campaign.deleted',
  RISK_CREATED: 'risk.created',
  RISK_UPDATED: 'risk.updated',
  RISK_DELETED: 'risk.deleted',
  RISK_ACTIONS_CREATED: 'risk.actions_created',
  TIMELINE_ENTRY_CREATED: 'timeline.created',
  TIMELINE_ENTRY_UPDATED: 'timeline.updated',
  TIMELINE_ENTRY_DELETED: 'timeline.deleted',
  COMMENT_CREATED: 'comment.created',
  FINDING_CREATED: 'finding.created',
  FINDING_UPDATED: 'finding.updated',
  FINDING_DELETED: 'finding.deleted',
  FINDING_VERIFIED: 'finding.verified',
  FINDING_RETESTED: 'finding.retested',
  RETEST_ITEM_UPDATED: 'retest_item.updated',
  ACTION_CREATED: 'action.created',
  ACTION_UPDATED: 'action.updated',
  ACTION_DELETED: 'action.deleted',
  ACTION_GENERATED: 'action.generated',
  FOLLOW_UP_UPDATED: 'follow_up.updated',

  // Reports, share links & evidence (Milestones 4 & 6 / SPEC §7.3)
  REPORT_PUBLISHED: 'report.published',
  SHARE_LINK_CREATED: 'share_link.created',
  SHARE_LINK_REVOKED: 'share_link.revoked',
  EVIDENCE_UPLOADED: 'evidence.uploaded',
  EVIDENCE_UPDATED: 'evidence.updated',
  EVIDENCE_DOWNLOADED: 'evidence.downloaded',

  // Phase 2 automation (Milestone 8)
  PASSIVE_CHECKS_RUN: 'passive_checks.run',
  SCANNER_IMPORTED: 'scanner.imported',
  AI_DRAFT_GENERATED: 'ai_draft.generated',

  // Built-in scanning (Milestone 11)
  SCAN_QUEUED: 'scan.queued',
  SCAN_STARTED: 'scan.started',
  SCAN_STOP_REQUESTED: 'scan.stop_requested',
  SCAN_ENDED: 'scan.ended',
} as const);

export const ActivityActionValues = Object.values(ActivityAction) as [
  (typeof ActivityAction)[keyof typeof ActivityAction],
  ...(typeof ActivityAction)[keyof typeof ActivityAction][],
];

export const ActivityActionSchema = z.enum(ActivityActionValues);
export type ActivityActionName = z.infer<typeof ActivityActionSchema>;

export const ActivityEntityType = Object.freeze({
  USER: 'User',
  ORGANIZATION: 'Organization',
  MEMBERSHIP: 'Membership',
  INVITATION: 'Invitation',
  AUDITEE: 'Auditee',
  TARGET: 'Target',
  ASSET: 'Asset',
  TEMPLATE: 'Template',
  FRAMEWORK: 'Framework',
  AUDIT: 'Audit',
  AUDIT_RESPONDER: 'AuditResponder',
  AUDIT_ITEM: 'AuditItem',
  AUDIT_CONTROL_STATUS: 'AuditControlStatus',
  EVIDENCE_REQUEST: 'EvidenceRequest',
  CORRECTIVE_ACTION_PLAN: 'CorrectiveActionPlan',
  ATTACK_STEP: 'AttackStep',
  SE_CAMPAIGN: 'SocialEngineeringCampaign',
  RISK_ENTRY: 'RiskEntry',
  TIMELINE_ENTRY: 'TimelineEntry',
  COMMENT: 'Comment',
  FINDING: 'Finding',
  RETEST_ITEM: 'RetestItem',
  ACTION: 'Action',
  SCHEDULED_AUDIT: 'ScheduledAudit',
  EVIDENCE: 'Evidence',
  REPORT_SNAPSHOT: 'ReportSnapshot',
  SHARE_LINK: 'ShareLink',
  SCAN_RUN: 'ScanRun',
} as const);

export type ActivityEntityTypeName = (typeof ActivityEntityType)[keyof typeof ActivityEntityType];

const FORENSIC_IP_DIGEST_KEYS: ReadonlySet<string> = new Set(['iphash', 'clientiphash']);

/**
 * Strips security-forensics IP digests (`ipHash`) from `ActivityLog.meta` before returning
 * audit activity feed DTOs to auditors, while keeping `ActivityLog` DB rows intact for
 * incident triage (FR-36, NFR-1).
 */
export function stripActivityMetaForensicDigests(
  rawMeta: unknown,
): Readonly<Record<string, unknown>> {
  if (typeof rawMeta !== 'object' || rawMeta === null || Array.isArray(rawMeta)) {
    return Object.freeze({});
  }

  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(rawMeta as Record<string, unknown>)) {
    if (FORENSIC_IP_DIGEST_KEYS.has(key.toLowerCase()) || value === undefined) {
      continue;
    }
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      const nested = stripActivityMetaForensicDigests(value);
      if (Object.keys(nested).length > 0) {
        cleaned[key] = nested;
      }
    } else {
      cleaned[key] = value;
    }
  }

  return Object.freeze(cleaned);
}
