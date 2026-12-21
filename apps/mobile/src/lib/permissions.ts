import { can, isAuditChecklistEditable } from '@auditdeck/core';

import type { AuditDetailResponse, MeResponse } from '@auditdeck/api-client';

/** Same rule as the web workspace: `item.update` permission and an editable audit status. */
export function canEditChecklist(audit: AuditDetailResponse, me: MeResponse | null): boolean {
  if (!me) {
    return false;
  }
  const isAssignedToAudit =
    audit.lead.id === me.user.id || audit.assignees.some((a) => a.id === me.user.id);
  return (
    can(me.membership.role, 'item.update', { isAssignedToAudit }) &&
    isAuditChecklistEditable(audit.status)
  );
}

export function canUploadEvidence(audit: AuditDetailResponse, me: MeResponse | null): boolean {
  if (!me) {
    return false;
  }
  const isAssignedToAudit =
    audit.lead.id === me.user.id || audit.assignees.some((a) => a.id === me.user.id);
  return (
    can(me.membership.role, 'evidence.upload', { isAssignedToAudit }) &&
    isAuditChecklistEditable(audit.status)
  );
}

/** Evidence file name the server stores: check ID, then a timestamp; no device paths. */
export function evidenceFileName(itemKey: string, takenAt: Date, extension: 'jpg' | 'png'): string {
  const stamp = takenAt
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d+Z$/, 'Z');
  const safeKey = itemKey.replace(/[^A-Za-z0-9-]/g, '');
  return `${safeKey || 'check'}-photo-${stamp}.${extension}`;
}
