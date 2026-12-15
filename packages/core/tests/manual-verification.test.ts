import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  describeAuditActivityEntry,
  doesFindingEditInvalidateVerification,
  formatManualVerificationCommentBody,
  VerifyFindingInputSchema,
  type FindingVerificationClaimSnapshot,
} from '../src/index.js';

describe('Task 5.2: Manual verification schemas, RBAC, invalidation & activity (FR-43)', () => {
  it('validates VerifyFindingInputSchema with optional trimmed note and rejects unknown fields', () => {
    expect(VerifyFindingInputSchema.parse({})).toEqual({});
    expect(
      VerifyFindingInputSchema.parse({
        note: '  Reproduced vertical bypass against /admin/roles with non-admin session.  ',
      }),
    ).toEqual({
      note: 'Reproduced vertical bypass against /admin/roles with non-admin session.',
    });
    expect(VerifyFindingInputSchema.safeParse({ extra: true }).success).toBe(false);
  });

  it('enforces can(role, "finding.verify", ctx) for Owner/Lead without note and assigned Auditor with note', () => {
    expect(can('OWNER', 'finding.verify', {})).toBe(true);
    expect(can('LEAD_AUDITOR', 'finding.verify', {})).toBe(true);
    expect(
      can('AUDITOR', 'finding.verify', { isAssignedToAudit: true, hasVerificationNote: false }),
    ).toBe(false);
    expect(
      can('AUDITOR', 'finding.verify', { isAssignedToAudit: false, hasVerificationNote: true }),
    ).toBe(false);
    expect(
      can('AUDITOR', 'finding.verify', { isAssignedToAudit: true, hasVerificationNote: true }),
    ).toBe(true);
    expect(can('VIEWER', 'finding.verify', { hasVerificationNote: true })).toBe(false);
    expect(
      can('AUDITEE_RESPONDER', 'finding.verify', {
        isResponderOnAudit: true,
        sharedWithAuditee: true,
        internalOnly: false,
        hasVerificationNote: true,
      }),
    ).toBe(false);
  });

  it('invalidates manual verification when core finding claims or risk coordinates change, while preserving it when unchanged', () => {
    const base: FindingVerificationClaimSnapshot = {
      title: 'Role and permission enforcement (vertical access control)',
      description: 'Standard user session can invoke POST /admin/roles.',
      affectedAsset: 'https://portal.example.test/admin/roles',
      areaKey: 'AC',
      likelihood: 4,
      impact: 4,
      stepsToReproduce: '1. Log in as standard user.\n2. POST /admin/roles.',
    };

    expect(doesFindingEditInvalidateVerification(base, { ...base })).toBe(false);
    expect(doesFindingEditInvalidateVerification(base, { ...base, likelihood: 5 })).toBe(true);
    expect(doesFindingEditInvalidateVerification(base, { ...base, impact: 5 })).toBe(true);
    expect(
      doesFindingEditInvalidateVerification(base, { ...base, title: 'Altered finding title' }),
    ).toBe(true);
    expect(
      doesFindingEditInvalidateVerification(base, { ...base, description: 'Altered description' }),
    ).toBe(true);
    expect(doesFindingEditInvalidateVerification(base, { ...base, affectedAsset: null })).toBe(
      true,
    );
    expect(doesFindingEditInvalidateVerification(base, { ...base, areaKey: 'SM' })).toBe(true);
    expect(
      doesFindingEditInvalidateVerification(base, {
        ...base,
        stepsToReproduce: '1. Different reproduction steps.',
      }),
    ).toBe(true);
  });

  it('formats manual verification comment bodies and activity entries cleanly', () => {
    expect(formatManualVerificationCommentBody('  Confirmed on production target.  ')).toBe(
      '[Manual verification] Confirmed on production target.',
    );

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.FINDING_VERIFIED,
        entityType: ActivityEntityType.FINDING,
        actorName: 'Lina Lead',
        meta: { code: 'F-001' },
      }),
    ).toBe('Lina Lead manually verified finding F-001');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.FINDING_VERIFIED,
        entityType: ActivityEntityType.FINDING,
        actorName: 'Sami Auditor',
        meta: { code: 'F-001', hasNote: true },
      }),
    ).toBe('Sami Auditor manually verified finding F-001 with a verification note');
  });
});
