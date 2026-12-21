import { DatabaseSync } from 'node:sqlite';

import { LocalStore, type SqlDatabase, type SqlValue } from '../src/lib/local-store';

import type { AuditItemResponse } from '@auditdeck/api-client';

/** `node:sqlite` behind the same interface `expo-sqlite` gives the app. */
export function createNodeSqlite(): SqlDatabase {
  const db = new DatabaseSync(':memory:');
  return {
    async execAsync(source) {
      db.exec(source);
    },
    async runAsync(source, params: SqlValue[]) {
      const result = db.prepare(source).run(...params);
      return { lastInsertRowId: Number(result.lastInsertRowid), changes: Number(result.changes) };
    },
    async getAllAsync<T>(source: string, params: SqlValue[]) {
      return db.prepare(source).all(...params) as T[];
    },
    async getFirstAsync<T>(source: string, params: SqlValue[]) {
      return (db.prepare(source).get(...params) as T | undefined) ?? null;
    },
  };
}

export async function createStore(): Promise<LocalStore> {
  const store = new LocalStore(createNodeSqlite());
  await store.migrate();
  return store;
}

export function item(
  partial: Partial<AuditItemResponse> & Pick<AuditItemResponse, 'id'>,
): AuditItemResponse {
  return {
    auditId: 'audit_1',
    templateKey: 'web-app-security-audit',
    areaKey: 'SC',
    itemKey: `SC-${partial.id.slice(-2)}`,
    title: `Check ${partial.id}`,
    guidance: {
      why: 'Why',
      howToTest: ['Step'],
      passCriteria: 'Pass',
      tools: [],
      references: [],
      defaultSeverity: 'HIGH',
      appliesTo: [],
      remediationHint: 'Fix',
      controls: [],
    },
    isCustom: false,
    result: 'NOT_STARTED',
    notes: null,
    testedBy: null,
    testedAt: null,
    sortOrder: 0,
    evidenceCount: 0,
    commentCount: 0,
    findingCount: 0,
    ...partial,
  };
}
