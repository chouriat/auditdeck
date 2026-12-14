import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AssignAuditInputSchema,
  AuditStatus,
  describeAuditActivityEntry,
  getPermittedNextAuditStatuses,
  Role,
  TransitionAuditInputSchema,
  UpdateAuditInputSchema,
} from '../src/index.js';

describe('Task 4.5 Audit assignment, update & status-transition schemas and helpers (FR-31)', () => {
  it('filters next reachable audit statuses by role so AUDITOR never sees PUBLISHED/CLOSED/ARCHIVED', () => {
    expect(getPermittedNextAuditStatuses(AuditStatus.DRAFT, Role.OWNER)).toEqual(['IN_PROGRESS']);
    expect(getPermittedNextAuditStatuses(AuditStatus.DRAFT, Role.AUDITOR)).toEqual(['IN_PROGRESS']);
    expect(getPermittedNextAuditStatuses(AuditStatus.DRAFT, Role.VIEWER)).toEqual([]);

    expect(getPermittedNextAuditStatuses(AuditStatus.IN_PROGRESS, Role.AUDITOR)).toEqual([
      'IN_REVIEW',
    ]);

    expect(getPermittedNextAuditStatuses(AuditStatus.IN_REVIEW, Role.OWNER)).toEqual([
      'IN_PROGRESS',
      'PUBLISHED',
    ]);
    expect(getPermittedNextAuditStatuses(AuditStatus.IN_REVIEW, Role.LEAD_AUDITOR)).toEqual([
      'IN_PROGRESS',
      'PUBLISHED',
    ]);
    expect(getPermittedNextAuditStatuses(AuditStatus.IN_REVIEW, Role.AUDITOR)).toEqual([
      'IN_PROGRESS',
    ]);

    expect(getPermittedNextAuditStatuses(AuditStatus.PUBLISHED, Role.LEAD_AUDITOR)).toEqual([
      'CLOSED',
    ]);
    expect(getPermittedNextAuditStatuses(AuditStatus.PUBLISHED, Role.AUDITOR)).toEqual([]);

    expect(getPermittedNextAuditStatuses(AuditStatus.CLOSED, Role.OWNER)).toEqual(['ARCHIVED']);
    expect(getPermittedNextAuditStatuses(AuditStatus.CLOSED, Role.AUDITOR)).toEqual([]);
    expect(getPermittedNextAuditStatuses(AuditStatus.ARCHIVED, Role.OWNER)).toEqual([]);
  });

  it('validates AssignAuditInputSchema, TransitionAuditInputSchema, and UpdateAuditInputSchema', () => {
    expect(AssignAuditInputSchema.parse({ assigneeIds: ['usr_1', 'usr_2'] })).toEqual({
      assigneeIds: ['usr_1', 'usr_2'],
    });
    expect(AssignAuditInputSchema.parse({ assigneeIds: [] })).toEqual({
      assigneeIds: [],
    });

    expect(TransitionAuditInputSchema.parse({ status: 'IN_PROGRESS' })).toEqual({
      status: 'IN_PROGRESS',
    });
    expect(TransitionAuditInputSchema.safeParse({ status: 'UNKNOWN' }).success).toBe(false);

    // UpdateAuditInputSchema requires at least one field
    expect(UpdateAuditInputSchema.safeParse({}).success).toBe(false);
    expect(
      UpdateAuditInputSchema.parse({
        authorization: {
          name: 'Claire Martin',
          role: 'CISO',
          date: '2026-12-13',
        },
      }),
    ).toEqual({
      authorization: {
        name: 'Claire Martin',
        role: 'CISO',
        date: '2026-12-13',
      },
    });
  });

  it('formats audit.updated, audit.assigned, and audit.status_changed activity descriptions', () => {
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_UPDATED,
        entityType: 'Audit',
        actorName: 'Elena',
        meta: { updatedFields: ['authorization'] },
      }),
    ).toBe('Elena recorded engagement authorization');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_UPDATED,
        entityType: 'Audit',
        actorName: 'Elena',
        meta: { updatedFields: ['title', 'methodology'] },
      }),
    ).toBe('Elena updated audit settings');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_ASSIGNED,
        entityType: 'Audit',
        actorName: 'Elena',
      }),
    ).toBe('Elena updated audit assignees');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_STATUS_CHANGED,
        entityType: 'Audit',
        actorName: 'Elena',
        meta: { fromStatus: 'IN_REVIEW', toStatus: 'PUBLISHED' },
      }),
    ).toBe('Elena changed audit status from IN_REVIEW to PUBLISHED');
  });
});
