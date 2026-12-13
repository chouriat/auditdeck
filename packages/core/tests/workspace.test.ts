import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditActivityListQuerySchema,
  AuditCommentListQuerySchema,
  AuditObjective,
  AuditParty,
  AuditStatus,
  countWorkspaceFilterMatches,
  CreateAuditCommentInputSchema,
  DeadlineStatus,
  describeAuditActivityEntry,
  enqueueItemPatch,
  extractProfileDeadlineInfo,
  filterWorkspaceItems,
  isAuditChecklistEditable,
  ItemResult,
  removeDeliveredItemPatch,
  resolveCustomItemTargetArea,
  resolveProfile,
  resolveWorkspaceKeyAction,
  selectAdjacentItemId,
  UpdateAuditItemInputSchema,
  WorkspaceItemFilter,
  type ItemPatchQueueEntry,
} from '../src/index.js';
import { getRealLoadedContent } from './fixtures/report-fixtures.js';

describe('Audit workspace pure domain helpers & schemas (FR-32, FR-33, FR-37 / PLAN 4.2)', () => {
  const loaded = getRealLoadedContent();

  it('validates UpdateAuditItemInputSchema requiring at least one of result or notes', () => {
    expect(UpdateAuditItemInputSchema.safeParse({}).success).toBe(false);
    expect(UpdateAuditItemInputSchema.safeParse({ result: 'UNKNOWN' }).success).toBe(false);
    expect(
      UpdateAuditItemInputSchema.safeParse({ extraField: 'nope', result: 'PASS' }).success,
    ).toBe(false);

    expect(UpdateAuditItemInputSchema.parse({ result: 'PASS' })).toEqual({ result: 'PASS' });
    expect(UpdateAuditItemInputSchema.parse({ notes: 'Verified TLS 1.3 handshake.' })).toEqual({
      notes: 'Verified TLS 1.3 handshake.',
    });
    expect(UpdateAuditItemInputSchema.parse({ notes: null })).toEqual({ notes: null });
    expect(UpdateAuditItemInputSchema.parse({ result: 'FAIL', notes: 'Weak cipher.' })).toEqual({
      result: 'FAIL',
      notes: 'Weak cipher.',
    });
  });

  it('filters and counts checklist items across ALL, NOT_STARTED, FAILED, NEEDS_REVIEW, and ASSIGNED_TO_ME', () => {
    const sampleItems = [
      { id: '1', result: ItemResult.NOT_STARTED, testedBy: null },
      { id: '2', result: ItemResult.PASS, testedBy: { id: 'user-a' } },
      { id: '3', result: ItemResult.FAIL, testedBy: { id: 'user-b' } },
      { id: '4', result: ItemResult.PARTIAL, testedBy: { id: 'user-a' } },
      { id: '5', result: ItemResult.NEEDS_REVIEW, testedBy: null },
    ] as const;

    const unassignedCtx = { currentUserId: 'user-a', isAssignedToAudit: false };
    expect(countWorkspaceFilterMatches(sampleItems, unassignedCtx)).toEqual({
      ALL: 5,
      NOT_STARTED: 1,
      FAILED: 1,
      NEEDS_REVIEW: 1,
      ASSIGNED_TO_ME: 2,
    });
    expect(
      filterWorkspaceItems(sampleItems, WorkspaceItemFilter.NOT_STARTED, unassignedCtx).map(
        (i) => i.id,
      ),
    ).toEqual(['1']);
    expect(
      filterWorkspaceItems(sampleItems, WorkspaceItemFilter.FAILED, unassignedCtx).map((i) => i.id),
    ).toEqual(['3']);
    expect(
      filterWorkspaceItems(sampleItems, WorkspaceItemFilter.NEEDS_REVIEW, unassignedCtx).map(
        (i) => i.id,
      ),
    ).toEqual(['5']);
    expect(
      filterWorkspaceItems(sampleItems, WorkspaceItemFilter.ASSIGNED_TO_ME, unassignedCtx).map(
        (i) => i.id,
      ),
    ).toEqual(['2', '4']);

    const assignedCtx = { currentUserId: 'user-a', isAssignedToAudit: true };
    expect(countWorkspaceFilterMatches(sampleItems, assignedCtx).ASSIGNED_TO_ME).toBe(5);
  });

  it('maps P/F/R/N/J/K shortcuts while suppressing shortcuts inside editable inputs or with modifiers', () => {
    expect(resolveWorkspaceKeyAction({ key: 'p' })).toEqual({
      kind: 'set_result',
      result: ItemResult.PASS,
    });
    expect(resolveWorkspaceKeyAction({ key: 'F' })).toEqual({
      kind: 'set_result',
      result: ItemResult.FAIL,
    });
    expect(resolveWorkspaceKeyAction({ key: 'r' })).toEqual({
      kind: 'set_result',
      result: ItemResult.PARTIAL,
    });
    expect(resolveWorkspaceKeyAction({ key: 'N' })).toEqual({
      kind: 'set_result',
      result: ItemResult.NA,
    });
    expect(resolveWorkspaceKeyAction({ key: 'j' })).toEqual({
      kind: 'navigate',
      direction: 'next',
    });
    expect(resolveWorkspaceKeyAction({ key: 'K' })).toEqual({
      kind: 'navigate',
      direction: 'prev',
    });

    expect(resolveWorkspaceKeyAction({ key: 'p', isEditableTarget: true })).toBeNull();
    expect(resolveWorkspaceKeyAction({ key: 'f', metaKey: true })).toBeNull();
    expect(resolveWorkspaceKeyAction({ key: 'r', ctrlKey: true })).toBeNull();
    expect(resolveWorkspaceKeyAction({ key: 'n', altKey: true })).toBeNull();
    expect(resolveWorkspaceKeyAction({ key: 'Escape' })).toBeNull();
    expect(resolveWorkspaceKeyAction({ key: 'x' })).toBeNull();
  });

  it('navigates adjacent visible items with clamping and fallback', () => {
    const ids = ['item-1', 'item-2', 'item-3'];
    expect(selectAdjacentItemId([], 'item-1', 'next')).toBeNull();
    expect(selectAdjacentItemId(ids, null, 'next')).toBe('item-1');
    expect(selectAdjacentItemId(ids, 'unknown', 'prev')).toBe('item-1');
    expect(selectAdjacentItemId(ids, 'item-1', 'prev')).toBe('item-1');
    expect(selectAdjacentItemId(ids, 'item-1', 'next')).toBe('item-2');
    expect(selectAdjacentItemId(ids, 'item-2', 'next')).toBe('item-3');
    expect(selectAdjacentItemId(ids, 'item-3', 'next')).toBe('item-3');
    expect(selectAdjacentItemId(ids, 'item-3', 'prev')).toBe('item-2');
  });

  it('coalesces per-field offline retry patches without clobbering newer in-flight edits (FR-37)', () => {
    let queue: readonly ItemPatchQueueEntry[] = [];
    queue = enqueueItemPatch(queue, 'item-1', { result: ItemResult.PASS });
    queue = enqueueItemPatch(queue, 'item-2', { result: ItemResult.FAIL });
    queue = enqueueItemPatch(queue, 'item-1', { notes: 'First draft note' });

    expect(queue).toEqual([
      { itemId: 'item-1', patch: { result: ItemResult.PASS, notes: 'First draft note' } },
      { itemId: 'item-2', patch: { result: ItemResult.FAIL } },
    ]);

    // User types newer note while `result: PASS, notes: 'First draft note'` was being sent
    queue = enqueueItemPatch(queue, 'item-1', { notes: 'Updated second draft note' });
    const afterAck = removeDeliveredItemPatch(queue, 'item-1', {
      result: ItemResult.PASS,
      notes: 'First draft note',
    });

    // `result` was delivered, while the newer `notes` remains queued for delivery!
    expect(afterAck).toEqual([
      { itemId: 'item-1', patch: { notes: 'Updated second draft note' } },
      { itemId: 'item-2', patch: { result: ItemResult.FAIL } },
    ]);

    const afterSecondAck = removeDeliveredItemPatch(afterAck, 'item-1', {
      notes: 'Updated second draft note',
    });
    expect(afterSecondAck).toEqual([{ itemId: 'item-2', patch: { result: ItemResult.FAIL } }]);
  });

  it('checks checklist editability by audit status and extracts profile-driven event deadline status', () => {
    expect(isAuditChecklistEditable(AuditStatus.DRAFT)).toBe(true);
    expect(isAuditChecklistEditable(AuditStatus.IN_PROGRESS)).toBe(true);
    expect(isAuditChecklistEditable(AuditStatus.IN_REVIEW)).toBe(true);
    expect(isAuditChecklistEditable(AuditStatus.PUBLISHED)).toBe(false);
    expect(isAuditChecklistEditable(AuditStatus.CLOSED)).toBe(false);
    expect(isAuditChecklistEditable(AuditStatus.ARCHIVED)).toBe(false);

    const vulnProfile = resolveProfile(loaded.auditProfiles, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);
    expect(extractProfileDeadlineInfo(vulnProfile, {}, {})).toBeNull();

    const eventProfile = resolveProfile(loaded.auditProfiles, AuditParty.INTERNAL, [
      AuditObjective.EVENT_DRIVEN,
    ]);
    const now = new Date('2026-12-13T10:00:00.000Z');
    expect(
      extractProfileDeadlineInfo(
        eventProfile,
        {},
        { EVENT_DRIVEN: { deadline: '2026-12-10' } },
        now,
      ),
    ).toEqual({
      deadline: '2026-12-10',
      status: DeadlineStatus.OVERDUE,
    });
    expect(
      extractProfileDeadlineInfo(
        eventProfile,
        {},
        { EVENT_DRIVEN: { deadline: '2026-12-15' } },
        now,
      ),
    ).toEqual({
      deadline: '2026-12-15',
      status: DeadlineStatus.DUE_SOON,
    });
    expect(
      extractProfileDeadlineInfo(
        eventProfile,
        {},
        { EVENT_DRIVEN: { deadline: '2026-12-25' } },
        now,
      ),
    ).toEqual({
      deadline: '2026-12-25',
      status: DeadlineStatus.ON_TRACK,
    });
  });

  it('validates custom item target areas, comment schemas, and formats audit activity feed entries (Task 4.3)', () => {
    const webTpl = loaded.templates.find((tpl) => tpl.key === 'web-app-security-audit')!;
    const complianceTpl = loaded.templates.find(
      (tpl) => tpl.key === 'security-program-compliance',
    )!;

    // Auto-resolves unique owning templateKey when omitted
    expect(resolveCustomItemTargetArea([webTpl, complianceTpl], { areaKey: 'IG' })).toEqual({
      ok: true,
      templateKey: 'web-app-security-audit',
      areaKey: 'IG',
    });

    // Explicit valid templateKey + areaKey
    expect(
      resolveCustomItemTargetArea([webTpl, complianceTpl], {
        templateKey: 'security-program-compliance',
        areaKey: 'GOV',
      }),
    ).toEqual({
      ok: true,
      templateKey: 'security-program-compliance',
      areaKey: 'GOV',
    });

    // Rejects unknown areaKey or unattached templateKey
    expect(resolveCustomItemTargetArea([webTpl], { areaKey: 'NON_EXISTENT' })).toEqual({
      ok: false,
      field: 'areaKey',
      message: 'Area "NON_EXISTENT" does not exist in any template attached to this audit',
    });
    expect(
      resolveCustomItemTargetArea([webTpl], {
        templateKey: 'security-program-compliance',
        areaKey: 'GOV',
      }),
    ).toEqual({
      ok: false,
      field: 'templateKey',
      message: 'Template "security-program-compliance" is not attached to this audit',
    });

    // Comment & activity query schemas
    expect(CreateAuditCommentInputSchema.safeParse({ body: '   ' }).success).toBe(false);
    expect(
      CreateAuditCommentInputSchema.safeParse({
        body: 'Both targets invalid',
        auditItemId: 'item-1',
        findingId: 'finding-1',
      }).success,
    ).toBe(false);
    expect(
      CreateAuditCommentInputSchema.parse({
        body: '  Confirm CSP nonce on /login  ',
        auditItemId: 'item-1',
      }),
    ).toEqual({
      body: 'Confirm CSP nonce on /login',
      auditItemId: 'item-1',
    });
    expect(AuditCommentListQuerySchema.parse({ auditItemId: 'item-1' })).toEqual({
      auditItemId: 'item-1',
    });
    expect(AuditActivityListQuerySchema.parse({})).toEqual({ limit: 100 });
    expect(AuditActivityListQuerySchema.parse({ limit: '25' })).toEqual({ limit: 25 });

    // Activity entry human-readable formatter
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_CREATED,
        entityType: 'Audit',
        actorName: 'Lina Owner',
      }),
    ).toBe('Lina Owner created the audit');
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.ITEM_RESULT_UPDATED,
        entityType: 'AuditItem',
        actorName: 'Lucas Meyer',
        meta: {
          itemKey: 'IG-01',
          updatedFields: ['result'],
          previousResult: 'NOT_STARTED',
          result: 'FAIL',
        },
      }),
    ).toBe('Lucas Meyer marked item IG-01 as FAIL (was NOT_STARTED)');
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.ITEM_RESULT_UPDATED,
        entityType: 'AuditItem',
        actorName: 'Lucas Meyer',
        meta: {
          itemKey: 'IG-01',
          updatedFields: ['notes'],
          notesCleared: false,
        },
      }),
    ).toBe('Lucas Meyer updated notes on item IG-01');
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.ITEM_CUSTOM_CREATED,
        entityType: 'AuditItem',
        actorName: 'Lina Owner',
        meta: { itemKey: 'CUST-01', areaKey: 'IG' },
      }),
    ).toBe('Lina Owner added custom item CUST-01 in area IG');
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.COMMENT_CREATED,
        entityType: 'Comment',
        actorName: 'Lucas Meyer',
        meta: { itemKey: 'CUST-01' },
      }),
    ).toBe('Lucas Meyer commented on item CUST-01');
  });
});
