import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  ActivityActionSchema,
  ActivityActionValues,
  ActivityEntityType,
} from '../src/index.js';

describe('ActivityAction & ActivityEntityType constants (SPEC §7.3 / PLAN 2.4)', () => {
  it('defines unique action names covering all SPEC §7.3 security-relevant events', () => {
    const uniqueValues = new Set(ActivityActionValues);
    expect(uniqueValues.size).toBe(ActivityActionValues.length);

    // Every SPEC §7.3 + NFR-1 category is represented as a reusable constant
    expect(ActivityAction.AUTH_LOGIN_SUCCEEDED).toBe('auth.login.succeeded');
    expect(ActivityAction.AUTH_LOGIN_FAILED).toBe('auth.login.failed');
    expect(ActivityAction.AUTH_MFA_ENABLED).toBe('auth.mfa.enabled');
    expect(ActivityAction.AUTH_MFA_DISABLED).toBe('auth.mfa.disabled');
    expect(ActivityAction.AUTH_RATE_LIMITED).toBe('auth.rate_limited');
    expect(ActivityAction.MEMBER_ROLE_CHANGED).toBe('member.role_changed');
    expect(ActivityAction.REPORT_PUBLISHED).toBe('report.published');
    expect(ActivityAction.SHARE_LINK_CREATED).toBe('share_link.created');
    expect(ActivityAction.SHARE_LINK_REVOKED).toBe('share_link.revoked');
    expect(ActivityAction.EVIDENCE_DOWNLOADED).toBe('evidence.downloaded');

    for (const action of ActivityActionValues) {
      expect(ActivityActionSchema.safeParse(action).success).toBe(true);
    }
    expect(ActivityActionSchema.safeParse('unknown.action').success).toBe(false);
    expect(ActivityEntityType.USER).toBe('User');
  });
});
