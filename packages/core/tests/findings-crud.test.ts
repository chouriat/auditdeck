import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditFindingListQuerySchema,
  buildDraftFindingFromItem,
  describeAuditActivityEntry,
  FindingInputSchema,
  FindingStatus,
  RiskLevel,
  UpdateFindingInputSchema,
} from '../src/index.js';

describe('Task 5.1 Findings CRUD core helpers & schemas (FR-34, FR-40)', () => {
  it('pre-fills a draft finding from failed checklist item AC-03 with CRITICAL 5x5 (score 25), linked item ID, remediation hint, and references (PLAN 5.1 Verify)', () => {
    const draft = buildDraftFindingFromItem({
      id: 'item-ac-03-uuid',
      areaKey: 'AC',
      itemKey: 'AC-03',
      title: 'Role and permission enforcement (vertical access control)',
      notes: 'Low-privilege AUDITOR accessed /admin/users without a server-side 403.',
      guidance: {
        why: 'Users reaching admin functions is a critical breach.',
        defaultSeverity: RiskLevel.CRITICAL,
        remediationHint: 'Centralize authorization checks; deny by default.',
        references: ['ASVS 5.0 V8', 'WSTG-ATHZ-02', 'OWASP Top 10 A01'],
      },
    });

    expect(draft).toEqual({
      title: 'Role and permission enforcement (vertical access control)',
      description: 'Low-privilege AUDITOR accessed /admin/users without a server-side 403.',
      areaKey: 'AC',
      linkedItemIds: ['item-ac-03-uuid'],
      likelihood: 5,
      impact: 5,
      riskScore: 25,
      riskLevel: RiskLevel.CRITICAL,
      remediation: 'Centralize authorization checks; deny by default.',
      references: ['ASVS 5.0 V8', 'WSTG-ATHZ-02', 'OWASP Top 10 A01'],
    });
  });

  it('falls back to guidance.why when item notes are empty and maps HIGH->4x4, MEDIUM->3x3, LOW->2x2', () => {
    const highDraft = buildDraftFindingFromItem({
      id: 'item-ac-02',
      areaKey: 'AC',
      itemKey: 'AC-02',
      title: 'Brute-force protection',
      notes: '   ',
      guidance: {
        why: 'Without throttling, attackers can guess passwords at scale.',
        defaultSeverity: RiskLevel.HIGH,
        remediationHint: 'Rate-limit per account and per IP.',
        references: ['ASVS 5.0 V6'],
      },
    });
    expect(highDraft.likelihood).toBe(4);
    expect(highDraft.impact).toBe(4);
    expect(highDraft.riskScore).toBe(16);
    expect(highDraft.riskLevel).toBe(RiskLevel.HIGH);
    expect(highDraft.description).toBe(
      'Without throttling, attackers can guess passwords at scale.',
    );

    const medDraft = buildDraftFindingFromItem({
      id: 'item-sm-02',
      areaKey: 'SM',
      itemKey: 'SM-02',
      title: 'Session expiry',
      guidance: {
        why: 'Long-lived sessions extend exposure.',
        defaultSeverity: RiskLevel.MEDIUM,
        remediationHint: 'Invalidate server-side.',
        references: [],
      },
    });
    expect(medDraft.likelihood).toBe(3);
    expect(medDraft.impact).toBe(3);
    expect(medDraft.riskScore).toBe(9);
    expect(medDraft.riskLevel).toBe(RiskLevel.MEDIUM);

    const lowDraft = buildDraftFindingFromItem({
      id: 'item-sm-05',
      areaKey: 'SM',
      itemKey: 'SM-05',
      title: 'Session listing',
      guidance: {
        why: '',
        defaultSeverity: RiskLevel.LOW,
        remediationHint: 'List active sessions.',
        references: [],
      },
    });
    expect(lowDraft.likelihood).toBe(2);
    expect(lowDraft.impact).toBe(2);
    expect(lowDraft.riskScore).toBe(4);
    expect(lowDraft.riskLevel).toBe(RiskLevel.LOW);
    expect(lowDraft.description).toBe('Failed check SM-05: Session listing');
  });

  it('validates FindingInputSchema, UpdateFindingInputSchema, CVSS 4.0 regex,AuditFindingListQuerySchema, and FINDING_DELETED activity formatting', () => {
    const validCreate = FindingInputSchema.safeParse({
      title: 'Vertical privilege escalation on /api/v1/org/settings',
      description: 'AUDITOR role was able to update SLA policy.',
      areaKey: 'AC',
      linkedItemIds: ['item-ac-03'],
      likelihood: 5,
      impact: 5,
      cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
      cvssScore: 8.7,
      references: ['ASVS 5.0 V8'],
    });
    expect(validCreate.success).toBe(true);

    expect(
      FindingInputSchema.safeParse({
        title: 'Bad CVSS',
        description: 'Malformed CVSS 3.1 vector.',
        areaKey: 'AC',
        likelihood: 4,
        impact: 4,
        cvssVector: 'CVSS:3.1/AV:N/AC:L',
      }).success,
    ).toBe(false);

    expect(UpdateFindingInputSchema.safeParse({}).success).toBe(false);

    expect(
      UpdateFindingInputSchema.safeParse({
        cvssVector: null,
        cvssScore: 7.5,
      }).success,
    ).toBe(false);

    const validPatch = UpdateFindingInputSchema.safeParse({
      likelihood: 4,
      impact: 3,
      status: FindingStatus.IN_REMEDIATION,
      cvssVector: null,
      cvssScore: null,
    });
    expect(validPatch.success).toBe(true);

    expect(
      AuditFindingListQuerySchema.parse({
        riskLevel: 'CRITICAL',
        status: 'OPEN',
        areaKey: 'AC',
      }),
    ).toEqual({
      riskLevel: 'CRITICAL',
      status: 'OPEN',
      areaKey: 'AC',
    });

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.FINDING_DELETED,
        entityType: 'Finding',
        actorName: 'Lina Owner',
        meta: { code: 'F-002' },
      }),
    ).toBe('Lina Owner deleted finding F-002');
  });
});
