import { describe, expect, it } from 'vitest';

import { canEditChecklist, canUploadEvidence, evidenceFileName } from '../src/lib/permissions';

import type { AuditDetailResponse, MeResponse } from '@auditdeck/api-client';

function me(role: MeResponse['membership']['role'], id = 'user_1'): MeResponse {
  return {
    user: { id, email: 'a@b.test', name: 'A', mfaEnabled: true, mfaRequired: false },
    organization: { id: 'org_1', name: 'Org', slug: 'org' },
    membership: { id: 'm_1', role },
  };
}

function audit(
  status: AuditDetailResponse['status'],
  assignees: string[] = [],
): AuditDetailResponse {
  return {
    status,
    lead: { id: 'lead_1', name: 'Lead' },
    assignees: assignees.map((id) => ({ id, name: id, email: `${id}@b.test` })),
  } as unknown as AuditDetailResponse;
}

describe('checklist permissions on the device (same rule as the web)', () => {
  it('lets an assigned auditor edit an audit in progress, not an unassigned one', () => {
    expect(canEditChecklist(audit('IN_PROGRESS', ['user_1']), me('AUDITOR'))).toBe(true);
    expect(canEditChecklist(audit('IN_PROGRESS'), me('AUDITOR'))).toBe(false);
    expect(canUploadEvidence(audit('IN_PROGRESS', ['user_1']), me('AUDITOR'))).toBe(true);
  });

  it('blocks viewers, and everyone once the audit is published', () => {
    expect(canEditChecklist(audit('IN_PROGRESS', ['user_1']), me('VIEWER'))).toBe(false);
    expect(canEditChecklist(audit('PUBLISHED'), me('OWNER'))).toBe(false);
    expect(canEditChecklist(audit('DRAFT'), me('LEAD_AUDITOR', 'lead_1'))).toBe(true);
    expect(canEditChecklist(audit('DRAFT'), null)).toBe(false);
  });

  it('names evidence files after the check and the time, with no device path', () => {
    expect(evidenceFileName('SC-07', new Date('2026-12-21T10:04:05.123Z'), 'jpg')).toBe(
      'SC-07-photo-20261221T100405Z.jpg',
    );
    expect(evidenceFileName('../x', new Date('2026-12-21T10:04:05Z'), 'png')).toBe(
      'x-photo-20261221T100405Z.png',
    );
  });
});
