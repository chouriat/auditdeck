import { describe, expect, it } from 'vitest';

import {
  classifySyncFailure,
  coalesceItemEdits,
  nextSyncRetryDelayMs,
  planItemSync,
  SYNC_RETRY_MAX_MS,
  syncIndicatorState,
  type QueuedItemEdit,
} from '../src/index.js';

function edit(partial: Partial<QueuedItemEdit> & Pick<QueuedItemEdit, 'seq'>): QueuedItemEdit {
  return {
    auditId: 'audit_1',
    itemId: 'item_1',
    field: 'result',
    value: 'PASS',
    baseValue: 'NOT_STARTED',
    editedAt: `2026-12-21T10:00:0${partial.seq}.000Z`,
    ...partial,
  };
}

describe('coalesceItemEdits (PLAN 9.3)', () => {
  it('keeps the latest value per field and the earliest base value', () => {
    const [only, ...rest] = coalesceItemEdits([
      edit({ seq: 1, value: 'FAIL', baseValue: 'NOT_STARTED' }),
      edit({ seq: 3, value: 'PASS', baseValue: 'FAIL' }),
      edit({ seq: 2, field: 'notes', value: 'Cookie lacks Secure', baseValue: null }),
    ]);
    expect(rest).toEqual([]);
    expect(only?.values).toEqual({ result: 'PASS', notes: 'Cookie lacks Secure' });
    expect(only?.baseValues).toEqual({ result: 'NOT_STARTED', notes: null });
    expect(only?.seqs).toEqual([1, 2, 3]);
    expect(only?.lastEditedAt).toBe('2026-12-21T10:00:03.000Z');
  });

  it('keeps items apart and in queue order', () => {
    const result = coalesceItemEdits([
      edit({ seq: 2, itemId: 'item_b' }),
      edit({ seq: 1, itemId: 'item_a' }),
      edit({ seq: 3, itemId: 'item_a', auditId: 'audit_2' }),
    ]);
    expect(result.map((r) => `${r.auditId}/${r.itemId}`)).toEqual([
      'audit_1/item_a',
      'audit_1/item_b',
      'audit_2/item_a',
    ]);
  });

  it('returns nothing for an empty queue', () => {
    expect(coalesceItemEdits([])).toEqual([]);
  });
});

describe('planItemSync: last write wins per field (FR-37)', () => {
  it('sends the queued values when the server has not moved', () => {
    const [coalesced] = coalesceItemEdits([
      edit({ seq: 1, value: 'FAIL' }),
      edit({ seq: 2, field: 'notes', value: 'Missing HSTS', baseValue: null }),
    ]);
    const plan = planItemSync(coalesced!, { result: 'NOT_STARTED', notes: null });
    expect(plan.patch).toEqual({ result: 'FAIL', notes: 'Missing HSTS' });
    expect(plan.conflicts).toEqual([]);
  });

  it('still writes the queued value but reports a conflict when someone else changed the field', () => {
    const [coalesced] = coalesceItemEdits([edit({ seq: 1, value: 'FAIL' })]);
    const plan = planItemSync(coalesced!, { result: 'PASS', notes: 'Checked on web' });
    expect(plan.patch).toEqual({ result: 'FAIL' });
    expect(plan.conflicts).toEqual([
      { field: 'result', baseValue: 'NOT_STARTED', serverValue: 'PASS', localValue: 'FAIL' },
    ]);
  });

  it('only touches fields the device edited', () => {
    const [coalesced] = coalesceItemEdits([
      edit({ seq: 1, field: 'notes', value: 'From the field', baseValue: null }),
    ]);
    const plan = planItemSync(coalesced!, { result: 'PASS', notes: null });
    expect(plan.patch).toEqual({ notes: 'From the field' });
    expect(plan.conflicts).toEqual([]);
  });

  it('skips a field whose queued value the server already holds', () => {
    const [coalesced] = coalesceItemEdits([
      edit({ seq: 1, value: 'PASS' }),
      edit({ seq: 2, field: 'notes', value: '  ', baseValue: 'old' }),
    ]);
    const plan = planItemSync(coalesced!, { result: 'PASS', notes: null });
    expect(plan.patch).toBeNull();
    expect(plan.conflicts).toEqual([]);
  });

  it('sends blank notes as null', () => {
    const [coalesced] = coalesceItemEdits([
      edit({ seq: 1, field: 'notes', value: '   ', baseValue: 'Old note' }),
    ]);
    expect(planItemSync(coalesced!, { result: 'PASS', notes: 'Old note' }).patch).toEqual({
      notes: null,
    });
  });
});

describe('classifySyncFailure and back-off', () => {
  it.each([
    [null, 'retry'],
    [408, 'retry'],
    [429, 'retry'],
    [500, 'retry'],
    [503, 'retry'],
    [401, 'reauthenticate'],
    [400, 'rejected'],
    [403, 'rejected'],
    [404, 'rejected'],
    [409, 'rejected'],
    [422, 'rejected'],
  ] as const)('status %s → %s', (status, kind) => {
    expect(classifySyncFailure(status)).toBe(kind);
  });

  it('doubles the delay and caps it at five minutes', () => {
    expect(nextSyncRetryDelayMs(0)).toBe(5_000);
    expect(nextSyncRetryDelayMs(1)).toBe(10_000);
    expect(nextSyncRetryDelayMs(3)).toBe(40_000);
    expect(nextSyncRetryDelayMs(50)).toBe(SYNC_RETRY_MAX_MS);
    expect(nextSyncRetryDelayMs(-4)).toBe(5_000);
  });
});

describe('syncIndicatorState', () => {
  it('maps queue state to Saved / Saving / Offline / Needs attention', () => {
    const base = { online: true, pendingCount: 0, syncing: false, rejectedCount: 0 };
    expect(syncIndicatorState(base)).toBe('saved');
    expect(syncIndicatorState({ ...base, pendingCount: 2, syncing: true })).toBe('saving');
    expect(syncIndicatorState({ ...base, pendingCount: 2, online: false })).toBe('offline');
    expect(syncIndicatorState({ ...base, rejectedCount: 1 })).toBe('needs_attention');
  });
});
