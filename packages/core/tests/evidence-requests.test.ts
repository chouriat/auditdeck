import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  canTransitionEvidenceRequest,
  CreateEvidenceRequestInputSchema,
  describeAuditActivityEntry,
  doesProfileIncludeEvidenceRequests,
  doesProfileSupportAuditResponders,
  InviteAuditResponderInputSchema,
  isEvidenceRequestAddressedToResponder,
  summarizeEvidenceRequests,
  UpdateEvidenceRequestInputSchema,
} from '../src/index.js';

describe('Task 5.6: Evidence requests, responder addressing, transitions & schemas (FR-94, FR-97)', () => {
  it('checks profile capabilities strictly from ResolvedProfile.modules (zero hardcoded party/objective checks)', () => {
    expect(
      doesProfileIncludeEvidenceRequests({ modules: ['control_mapping', 'evidence_requests'] }),
    ).toBe(true);
    expect(doesProfileIncludeEvidenceRequests({ modules: ['auditee_responses'] })).toBe(false);

    expect(doesProfileSupportAuditResponders({ modules: ['evidence_requests'] })).toBe(true);
    expect(doesProfileSupportAuditResponders({ modules: ['auditee_responses'] })).toBe(true);
    expect(doesProfileSupportAuditResponders({ modules: ['scanner_import'] })).toBe(false);
  });

  it('evaluates responder addressing for specific vs audit-open evidence requests', () => {
    expect(
      isEvidenceRequestAddressedToResponder({ requestedFromUserId: 'u_resp_1' }, 'u_resp_1'),
    ).toBe(true);
    expect(
      isEvidenceRequestAddressedToResponder({ requestedFromUserId: 'u_resp_1' }, 'u_resp_2'),
    ).toBe(false);
    expect(isEvidenceRequestAddressedToResponder({ requestedFromUserId: null }, 'u_resp_2')).toBe(
      true,
    );
    expect(isEvidenceRequestAddressedToResponder({ requestedFromUserId: null }, '   ')).toBe(false);
  });

  it('enforces evidence request status transitions across AUDITEE_RESPONDER, auditors, and VIEWER', () => {
    // Responder may move REQUESTED / PROVIDED / REJECTED -> PROVIDED
    expect(canTransitionEvidenceRequest('REQUESTED', 'PROVIDED', 'AUDITEE_RESPONDER')).toEqual({
      allowed: true,
    });
    expect(canTransitionEvidenceRequest('REJECTED', 'PROVIDED', 'AUDITEE_RESPONDER')).toEqual({
      allowed: true,
    });
    expect(canTransitionEvidenceRequest('PROVIDED', 'PROVIDED', 'AUDITEE_RESPONDER')).toEqual({
      allowed: true,
    });

    // Responder cannot modify an already ACCEPTED request or set ACCEPTED / REJECTED / REQUESTED
    expect(canTransitionEvidenceRequest('ACCEPTED', 'PROVIDED', 'AUDITEE_RESPONDER')).toMatchObject(
      {
        allowed: false,
        reasonCode: 'INVALID_TRANSITION',
      },
    );
    for (const forbidden of ['ACCEPTED', 'REJECTED', 'REQUESTED'] as const) {
      expect(
        canTransitionEvidenceRequest('PROVIDED', forbidden, 'AUDITEE_RESPONDER'),
      ).toMatchObject({
        allowed: false,
        reasonCode: 'FORBIDDEN_ROLE',
      });
    }

    // Internal audit team may transition across all valid statuses; VIEWER is always forbidden
    for (const role of ['OWNER', 'LEAD_AUDITOR', 'AUDITOR'] as const) {
      expect(canTransitionEvidenceRequest('PROVIDED', 'ACCEPTED', role).allowed).toBe(true);
      expect(canTransitionEvidenceRequest('PROVIDED', 'REJECTED', role).allowed).toBe(true);
    }
    expect(canTransitionEvidenceRequest('PROVIDED', 'ACCEPTED', 'VIEWER')).toMatchObject({
      allowed: false,
      reasonCode: 'FORBIDDEN_ROLE',
    });
  });

  it('summarizes counts by status and flags overdue REQUESTED / REJECTED requests', () => {
    const summary = summarizeEvidenceRequests(
      [
        { status: 'REQUESTED', dueDate: '2026-12-10' },
        { status: 'REJECTED', dueDate: '2026-12-15' },
        { status: 'PROVIDED', dueDate: '2026-12-01' },
        { status: 'ACCEPTED', dueDate: '2026-12-01' },
        { status: 'REQUESTED', dueDate: '2026-12-20' },
      ],
      new Date('2026-12-16T12:00:00.000Z'),
    );

    expect(summary).toEqual({
      total: 5,
      byStatus: {
        REQUESTED: 2,
        PROVIDED: 1,
        ACCEPTED: 1,
        REJECTED: 1,
      },
      overdueCount: 2,
    });
  });

  it('validates InviteAuditResponderInputSchema, CreateEvidenceRequestInputSchema, UpdateEvidenceRequestInputSchema, and activity formatting', () => {
    expect(InviteAuditResponderInputSchema.parse({ email: '  CISO@Supplier.Example ' })).toEqual({
      email: 'ciso@supplier.example',
    });
    expect(InviteAuditResponderInputSchema.safeParse({ email: 'not-an-email' }).success).toBe(
      false,
    );

    const created = CreateEvidenceRequestInputSchema.parse({
      title: '  Provide annual penetration test executive summary  ',
      controlRefs: ['ISO27001-2022/A.8.8', 'SOC2/CC7.1'],
      dueDate: '2026-12-25',
    });
    expect(created.title).toBe('Provide annual penetration test executive summary');
    expect(created.auditItemIds).toEqual([]);

    expect(UpdateEvidenceRequestInputSchema.safeParse({}).success).toBe(false);
    expect(
      UpdateEvidenceRequestInputSchema.safeParse({
        status: 'PROVIDED',
        evidenceIds: ['ev_1'],
      }).success,
    ).toBe(true);

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_RESPONDER_INVITED,
        entityType: 'AuditResponder',
        actorName: 'Lead Ada',
        meta: {},
      }),
    ).toBe('Lead Ada invited an auditee responder to this audit');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.EVIDENCE_REQUEST_RESPONDED,
        entityType: 'EvidenceRequest',
        actorName: 'Supplier CISO',
        meta: { title: 'SOC 2 Type 2 bridge letter' },
      }),
    ).toBe('Supplier CISO submitted requested evidence for "SOC 2 Type 2 bridge letter"');
  });
});
