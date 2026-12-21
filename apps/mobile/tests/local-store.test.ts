import { describe, expect, it } from 'vitest';

import { applyQueuedEdits } from '../src/lib/local-store';
import { createStore, item } from './helpers';

describe('LocalStore (PLAN 9.3)', () => {
  it('migrates twice without error and caches items per audit in order', async () => {
    const store = await createStore();
    await store.migrate();
    await store.cacheItems(
      'audit_1',
      [item({ id: 'i_02', sortOrder: 2 }), item({ id: 'i_01', sortOrder: 1 })],
      '2026-12-21T10:00:00Z',
    );
    expect((await store.getCachedItems('audit_1')).map((i) => i.id)).toEqual(['i_01', 'i_02']);
    expect(await store.getCachedItems('audit_2')).toEqual([]);
  });

  it('queues edits, hides an item while it waits for back-off or is parked', async () => {
    const store = await createStore();
    const a = await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: '2026-12-21T10:00:00Z',
    });
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_02',
      field: 'notes',
      value: 'note',
      baseValue: null,
      editedAt: '2026-12-21T10:00:01Z',
    });
    expect((await store.listDueItemEdits(0)).length).toBe(2);

    await store.markItemEditsFailed([a], {
      rejected: false,
      error: 'offline',
      nextAttemptAt: 5_000,
    });
    expect((await store.listDueItemEdits(1_000)).map((e) => e.itemId)).toEqual(['i_02']);
    expect((await store.listDueItemEdits(6_000)).length).toBe(2);

    // A newer edit to the same item waits with it, so edits stay in order.
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'PASS',
      baseValue: 'NOT_STARTED',
      editedAt: '2026-12-21T10:00:02Z',
    });
    expect((await store.listDueItemEdits(1_000)).map((e) => e.itemId)).toEqual(['i_02']);

    await store.markItemEditsFailed([a], { rejected: true, error: 'gone', nextAttemptAt: 0 });
    expect((await store.listDueItemEdits(10_000)).map((e) => e.itemId)).toEqual(['i_02']);
    expect(await store.counts()).toMatchObject({ pendingEdits: 2, rejected: 1 });

    await store.discardRejectedEdits('audit_1', 'i_01');
    expect(await store.counts()).toMatchObject({ pendingEdits: 1, rejected: 0 });
  });

  it('wipes every cached and queued row but keeps the schema', async () => {
    const store = await createStore();
    await store.setOwnerUserId('user_1');
    await store.cacheItems('audit_1', [item({ id: 'i_01' })], 'now');
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: 'now',
    });
    await store.enqueueEvidence({
      id: 'ev_1',
      auditId: 'audit_1',
      itemId: 'i_01',
      fileUri: 'file:///x.jpg',
      fileName: 'x.jpg',
      contentType: 'image/jpeg',
      size: 10,
      sha256: 'a'.repeat(64),
      internalOnly: true,
      createdAt: 'now',
    });
    await store.wipe();
    expect(await store.getOwnerUserId()).toBeNull();
    expect(await store.getCachedItems('audit_1')).toEqual([]);
    expect(await store.counts()).toEqual({
      pendingEdits: 0,
      pendingUploads: 0,
      rejected: 0,
      unacknowledgedConflicts: 0,
    });
    await store.migrate();
  });

  it('lays queued values over cached items', () => {
    const items = [item({ id: 'i_01' }), item({ id: 'i_02', notes: 'server' })];
    const shown = applyQueuedEdits(items, [
      {
        seq: 2,
        auditId: 'audit_1',
        itemId: 'i_01',
        field: 'result',
        value: 'PASS',
        baseValue: 'FAIL',
        editedAt: 't',
      },
      {
        seq: 1,
        auditId: 'audit_1',
        itemId: 'i_01',
        field: 'result',
        value: 'FAIL',
        baseValue: 'NOT_STARTED',
        editedAt: 't',
      },
      {
        seq: 3,
        auditId: 'audit_1',
        itemId: 'i_02',
        field: 'notes',
        value: null,
        baseValue: 'server',
        editedAt: 't',
      },
    ]);
    expect(shown[0]?.result).toBe('PASS');
    expect(shown[1]?.notes).toBeNull();
    expect(items[0]?.result).toBe('NOT_STARTED');
  });
});
