import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  ActivityEntityType,
  CreateActionInputSchema,
  defaultActionDueDate,
  describeAuditActivityEntry,
  draftActionsFromFindings,
  OrgSettingsSchema,
  selectUncoveredFindingsForDrafting,
  UpdateActionInputSchema,
} from '../src/index.js';

const DEFAULT_SETTINGS = OrgSettingsSchema.parse({});
const BASE_NOW = new Date('2026-12-15T10:00:00.000Z');

describe('Task 6.1: Actions schemas, SLA due-date defaults, idempotent generation & activity descriptors (FR-50, FR-51)', () => {
  it('computes defaultActionDueDate from highest linked finding SLA and falls back to MEDIUM when empty', () => {
    expect(defaultActionDueDate([], DEFAULT_SETTINGS, BASE_NOW)).toEqual(
      new Date('2027-03-15T10:00:00.000Z'), // +90 days (MEDIUM)
    );

    expect(
      defaultActionDueDate(
        [
          { likelihood: 2, impact: 2 }, // LOW (180d)
          { likelihood: 4, impact: 4 }, // HIGH (30d)
          { likelihood: 3, impact: 3 }, // MEDIUM (90d)
        ],
        DEFAULT_SETTINGS,
        BASE_NOW,
      ),
    ).toEqual(new Date('2027-01-14T10:00:00.000Z')); // +30 days (HIGH)

    const customSettings = OrgSettingsSchema.parse({ slaDays: { CRITICAL: 5, HIGH: 14 } });
    expect(
      defaultActionDueDate(
        [{ riskLevel: 'HIGH' }, { riskLevel: 'CRITICAL' }],
        customSettings,
        BASE_NOW,
      ),
    ).toEqual(new Date('2026-12-20T10:00:00.000Z')); // +5 days (custom CRITICAL SLA)
  });

  it('filters already-covered findings in selectUncoveredFindingsForDrafting before draftActionsFromFindings', () => {
    const findings = [
      {
        id: 'f1',
        code: 'F-001',
        title: 'IDOR in invoices endpoint',
        likelihood: 5,
        impact: 5,
        status: 'OPEN' as const,
        remediation: 'Enforce orgId scoping on invoice queries.',
      },
      {
        id: 'f2',
        code: 'F-002',
        title: 'Missing HSTS header',
        likelihood: 4,
        impact: 4,
        status: 'OPEN' as const,
        remediation: 'Add Strict-Transport-Security header.',
      },
      {
        id: 'f3',
        code: 'F-003',
        title: 'Cookie missing Secure flag',
        likelihood: 3,
        impact: 3,
        status: 'IN_REMEDIATION' as const,
        remediation: 'Set Secure; HttpOnly; SameSite=Lax on session cookie.',
      },
    ];

    const uncovered = selectUncoveredFindingsForDrafting(findings, ['f1']);
    expect(uncovered.map((f) => f.id)).toEqual(['f2', 'f3']);

    const drafted = draftActionsFromFindings(uncovered, DEFAULT_SETTINGS, BASE_NOW);
    expect(drafted).toHaveLength(2);
    expect(drafted[0]?.linkedFindingIds).toEqual(['f2']);
    expect(drafted[1]?.linkedFindingIds).toEqual(['f3']);
  });

  it('validates CreateActionInputSchema and UpdateActionInputSchema owner and dueDate constraints', () => {
    // Omitted dueDate allowed when linkedFindingIds is non-empty
    const withLinked = CreateActionInputSchema.parse({
      title: 'Enforce orgId on invoice queries',
      linkedFindingIds: ['finding_1'],
      ownerUserId: 'user_1',
    });
    expect(withLinked.dueDate).toBeUndefined();
    expect(withLinked.linkedFindingIds).toEqual(['finding_1']);

    // Omitted dueDate rejected when linkedFindingIds is empty
    expect(
      CreateActionInputSchema.safeParse({
        title: 'Standalone action without due date',
      }).success,
    ).toBe(false);

    // Conflicting owners rejected on create
    expect(
      CreateActionInputSchema.safeParse({
        title: 'Conflicting owners',
        dueDate: '2027-01-15',
        ownerUserId: 'user_1',
        ownerExternal: { name: 'External Ops' },
      }).success,
    ).toBe(false);

    // Switching from member owner to external owner via explicit null + object succeeds on update
    const switchedOwner = UpdateActionInputSchema.parse({
      ownerUserId: null,
      ownerExternal: { name: 'External Ops', email: 'ops@vendor.example' },
      status: 'IN_PROGRESS',
    });
    expect(switchedOwner.ownerUserId).toBeNull();
    expect(switchedOwner.ownerExternal).toEqual({
      name: 'External Ops',
      email: 'ops@vendor.example',
    });

    // Empty update or simultaneously non-null member + external owner rejected
    expect(UpdateActionInputSchema.safeParse({}).success).toBe(false);
    expect(
      UpdateActionInputSchema.safeParse({
        ownerUserId: 'user_1',
        ownerExternal: { name: 'External Ops' },
      }).success,
    ).toBe(false);
  });

  it('describes action.created, action.updated, action.deleted, and action.generated activity entries', () => {
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.ACTION_CREATED,
        entityType: ActivityEntityType.ACTION,
        actorName: 'Claire Lead',
        meta: { title: 'Patch upload parser' },
      }),
    ).toBe('Claire Lead created remediation action "Patch upload parser"');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.ACTION_UPDATED,
        entityType: ActivityEntityType.ACTION,
        actorName: 'Sam Auditor',
        meta: {
          title: 'Patch upload parser',
          status: 'IN_PROGRESS',
          updatedFields: ['status'],
        },
      }),
    ).toBe('Sam Auditor updated action "Patch upload parser" status to IN_PROGRESS');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.ACTION_UPDATED,
        entityType: ActivityEntityType.ACTION,
        actorName: 'Claire Lead',
        meta: {
          title: 'Patch upload parser',
          status: 'TODO',
          updatedFields: ['ownerExternal', 'dueDate'],
        },
      }),
    ).toBe('Claire Lead updated remediation action "Patch upload parser"');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.ACTION_DELETED,
        entityType: ActivityEntityType.ACTION,
        actorName: 'Claire Lead',
        meta: { title: 'Patch upload parser' },
      }),
    ).toBe('Claire Lead deleted remediation action "Patch upload parser"');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.ACTION_GENERATED,
        entityType: ActivityEntityType.AUDIT,
        actorName: 'Claire Lead',
        meta: { createdCount: 3 },
      }),
    ).toBe('Claire Lead generated 3 draft remediation actions from open findings');
  });
});
