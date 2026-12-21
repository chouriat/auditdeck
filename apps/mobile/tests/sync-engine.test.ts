import { describe, expect, it } from 'vitest';

import { createSyncEngine, type SyncApi } from '../src/lib/sync-engine';
import { createStore, item } from './helpers';

import type { AuditItemResponse } from '@auditdeck/api-client';
import type { UpdateAuditItemInput } from '@auditdeck/core';

class HttpError extends Error {
  public constructor(public readonly status: number) {
    super(`HTTP ${status}`);
  }
}

function fakeServer(initial: AuditItemResponse[]) {
  const items = new Map(initial.map((i) => [i.id, i]));
  const patches: Array<{ itemId: string; input: UpdateAuditItemInput }> = [];
  const confirmed: string[] = [];
  let failNext: number | 'network' | null = null;
  const api: SyncApi = {
    async listItems() {
      if (failNext !== null) {
        const f = failNext;
        failNext = null;
        if (f === 'network') throw new TypeError('Network request failed');
        throw new HttpError(f);
      }
      return { items: [...items.values()] };
    },
    async updateItem(_auditId, itemId, input) {
      patches.push({ itemId, input });
      const current = items.get(itemId)!;
      const next = { ...current, ...input } as AuditItemResponse;
      items.set(itemId, next);
      return { item: next };
    },
    async presignEvidence(input) {
      return {
        uploadUrl: `https://s3.test/${input.fileName}`,
        uploadMethod: 'PUT',
        uploadHeaders: { 'Content-Type': input.contentType ?? 'image/jpeg' },
        uploadToken: `tok-${input.sha256.slice(0, 4)}`,
        canonicalContentType: 'image/jpeg',
        expiresInSeconds: 300,
      };
    },
    async confirmEvidence(input) {
      confirmed.push(input.uploadToken);
      return {};
    },
  };
  return {
    api,
    items,
    patches,
    confirmed,
    failListOnce(f: number | 'network') {
      failNext = f;
    },
  };
}

const noFiles = {
  async exists() {
    return true;
  },
  async remove() {},
};

describe('sync engine (PLAN 9.3, FR-37)', () => {
  it('sends one coalesced PATCH per item and clears the queue', async () => {
    const store = await createStore();
    const server = fakeServer([item({ id: 'i_01' })]);
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: noFiles,
      upload: async () => 200,
    });
    for (const [field, value, base] of [
      ['result', 'FAIL', 'NOT_STARTED'],
      ['notes', 'Cookie lacks Secure', null],
      ['result', 'PARTIAL', 'NOT_STARTED'],
    ] as const) {
      await store.enqueueItemEdit({
        auditId: 'audit_1',
        itemId: 'i_01',
        field,
        value,
        baseValue: base,
        editedAt: 't',
      });
    }
    const report = await engine.sync();
    expect(server.patches).toEqual([
      { itemId: 'i_01', input: { result: 'PARTIAL', notes: 'Cookie lacks Secure' } },
    ]);
    expect(report).toMatchObject({ sentEdits: 3, conflicts: 0, needsSignIn: false });
    expect(await store.listItemEdits()).toEqual([]);
    expect((await store.getCachedItem('i_01'))?.result).toBe('PARTIAL');
  });

  it('writes over a newer server value and records the conflict (last write wins per field)', async () => {
    const store = await createStore();
    const server = fakeServer([item({ id: 'i_01', result: 'PASS' })]);
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: noFiles,
      upload: async () => 200,
    });
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: 't',
    });
    const report = await engine.sync();
    expect(report.conflicts).toBe(1);
    expect(server.items.get('i_01')?.result).toBe('FAIL');
    const [conflict] = await store.listUnacknowledgedConflicts();
    expect(conflict).toMatchObject({
      field: 'result',
      serverValue: 'PASS',
      localValue: 'FAIL',
      baseValue: 'NOT_STARTED',
    });
    await store.acknowledgeConflicts();
    expect(await store.listUnacknowledgedConflicts()).toEqual([]);
  });

  it('keeps edits and backs off when the network fails, then sends them', async () => {
    let clock = 1_000_000;
    const store = await createStore();
    const server = fakeServer([item({ id: 'i_01' })]);
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: noFiles,
      upload: async () => 200,
      now: () => new Date(clock),
    });
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: 't',
    });
    server.failListOnce('network');
    expect(await engine.sync()).toMatchObject({ retryLater: 1, sentEdits: 0 });
    expect(await store.listDueItemEdits(clock)).toEqual([]);
    clock += 5_000;
    expect(await engine.sync()).toMatchObject({ sentEdits: 1 });
  });

  it('stops and asks for sign-in on 401, keeping the queue', async () => {
    const store = await createStore();
    const server = fakeServer([item({ id: 'i_01' })]);
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: noFiles,
      upload: async () => 200,
    });
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: 't',
    });
    server.failListOnce(401);
    expect((await engine.sync()).needsSignIn).toBe(true);
    expect((await store.listDueItemEdits(Date.now())).length).toBe(1);
  });

  it('parks an edit for a check that no longer exists, or one the server refuses', async () => {
    const store = await createStore();
    const server = fakeServer([item({ id: 'i_01' })]);
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: noFiles,
      upload: async () => 200,
    });
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'gone',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: 't',
    });
    expect((await engine.sync()).rejected).toBe(1);
    server.failListOnce(403);
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: 't',
    });
    expect((await engine.sync()).rejected).toBe(1);
    expect((await store.counts()).rejected).toBe(2);
  });

  it('skips the PATCH when the server already holds the queued value', async () => {
    const store = await createStore();
    const server = fakeServer([item({ id: 'i_01', result: 'FAIL' })]);
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: noFiles,
      upload: async () => 200,
    });
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: 't',
    });
    await engine.sync();
    expect(server.patches).toEqual([]);
    expect(await store.listItemEdits()).toEqual([]);
  });

  it('uploads queued photos through presign, PUT and confirm, then deletes the local copy', async () => {
    const store = await createStore();
    const server = fakeServer([]);
    const removed: string[] = [];
    const puts: Array<{ url: string; fileUri: string }> = [];
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: { exists: noFiles.exists, remove: async (uri) => void removed.push(uri) },
      upload: async (url, _headers, fileUri) => {
        puts.push({ url, fileUri });
        return 200;
      },
    });
    await store.enqueueEvidence({
      id: 'ev_1',
      auditId: 'audit_1',
      itemId: 'i_01',
      fileUri: 'file:///evidence/ev_1.jpg',
      fileName: 'SC-01-photo.jpg',
      contentType: 'image/jpeg',
      size: 3,
      sha256: 'ab'.repeat(32),
      internalOnly: true,
      createdAt: '2026-12-21T10:00:00Z',
    });
    const report = await engine.sync();
    expect(report.uploadedEvidence).toBe(1);
    expect(puts).toEqual([
      { url: 'https://s3.test/SC-01-photo.jpg', fileUri: 'file:///evidence/ev_1.jpg' },
    ]);
    expect(server.confirmed).toEqual(['tok-abab']);
    expect(removed).toEqual(['file:///evidence/ev_1.jpg']);
    expect(await store.listEvidenceUploads()).toEqual([]);
  });

  it('retries a refused PUT later and parks an upload whose file is gone', async () => {
    const store = await createStore();
    const server = fakeServer([]);
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: {
        exists: async (uri) => !uri.includes('missing'),
        remove: async () => {},
      },
      upload: async () => 403,
    });
    const base = {
      auditId: 'audit_1',
      itemId: 'i_01',
      fileName: 'p.jpg',
      contentType: 'image/jpeg',
      size: 1,
      sha256: 'cd'.repeat(32),
      internalOnly: true,
    };
    await store.enqueueEvidence({ ...base, id: 'ev_a', fileUri: 'file:///a.jpg', createdAt: '1' });
    await store.enqueueEvidence({
      ...base,
      id: 'ev_b',
      fileUri: 'file:///missing.jpg',
      createdAt: '2',
    });
    const report = await engine.sync();
    expect(report).toMatchObject({ uploadedEvidence: 0, retryLater: 1, rejected: 1 });
    const [a, b] = await store.listEvidenceUploads();
    expect(a).toMatchObject({ id: 'ev_a', rejected: false, attempts: 1 });
    expect(b).toMatchObject({ id: 'ev_b', rejected: true });
    expect(server.confirmed).toEqual([]);
  });

  it('shares one pass between concurrent sync calls', async () => {
    const store = await createStore();
    const server = fakeServer([item({ id: 'i_01' })]);
    const engine = createSyncEngine({
      store,
      api: server.api,
      files: noFiles,
      upload: async () => 200,
    });
    await store.enqueueItemEdit({
      auditId: 'audit_1',
      itemId: 'i_01',
      field: 'result',
      value: 'FAIL',
      baseValue: 'NOT_STARTED',
      editedAt: 't',
    });
    const [a, b] = await Promise.all([engine.sync(), engine.sync()]);
    expect(a).toBe(b);
    expect(server.patches.length).toBe(1);
  });
});
