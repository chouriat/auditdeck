import { describe, expect, it } from 'vitest';

import { clearAuditProfilesCache, DEFAULT_CONTENT_DIR, getAuditProfiles } from '../src/index.js';

describe('getAuditProfiles startup loader and cache (Task 2.2)', () => {
  it('loads, validates, deep-freezes, and caches content/audit-profiles.yaml in memory', () => {
    clearAuditProfilesCache();

    const first = getAuditProfiles(DEFAULT_CONTENT_DIR);
    const second = getAuditProfiles();

    expect(first).toBe(second);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.parties)).toBe(true);
    expect(Object.isFrozen(first.objectives)).toBe(true);
    expect(first.parties.map((p) => p.key)).toEqual(['INTERNAL', 'SECOND_PARTY', 'EXTERNAL']);
    expect(first.objectives).toHaveLength(5);

    clearAuditProfilesCache();
    const reloaded = getAuditProfiles();
    expect(reloaded).not.toBe(first);
    expect(reloaded).toEqual(first);
  });
});
