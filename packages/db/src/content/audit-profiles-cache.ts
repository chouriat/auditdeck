import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parse } from 'yaml';

import { AuditProfilesConfigSchema, type AuditProfilesConfig } from '@auditdeck/core';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_CONTENT_DIR = path.resolve(currentDir, '../../../../content');

const profilesCache = new Map<string, AuditProfilesConfig>();

function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object' || Object.isFrozen(value)) {
    return value;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      deepFreeze(entry);
    }
    return Object.freeze(value);
  }
  for (const child of Object.values(value as Record<string, unknown>)) {
    deepFreeze(child);
  }
  return Object.freeze(value);
}

/**
 * Reads, Zod-validates, deep-freezes, and caches `content/audit-profiles.yaml` in memory
 * (PLAN 2.2: "Audit profiles are read from content/audit-profiles.yaml at startup
 * (validated, cached), not stored in the DB").
 */
export function getAuditProfiles(contentDir: string = DEFAULT_CONTENT_DIR): AuditProfilesConfig {
  const resolvedDir = path.resolve(contentDir);
  const cached = profilesCache.get(resolvedDir);
  if (cached !== undefined) {
    return cached;
  }

  const raw = parse(readFileSync(path.join(resolvedDir, 'audit-profiles.yaml'), 'utf8'));
  const validated = deepFreeze(AuditProfilesConfigSchema.parse(raw));
  profilesCache.set(resolvedDir, validated);
  return validated;
}

export function clearAuditProfilesCache(): void {
  profilesCache.clear();
}
