import { describe, expect, it } from 'vitest';

import {
  ActionInputSchema,
  ActionStatus,
  addUtcMonths,
  attachActionDueDatesToFindings,
  DEFAULT_SLA_DAYS,
  draftActionsFromFindings,
  MAX_ACTION_TITLE_LENGTH,
  OrgSettingsSchema,
  proposeFollowUps,
  ScheduledAuditKind,
} from '../src/index.js';

const DEFAULT_SETTINGS = OrgSettingsSchema.parse({});
const BASE_NOW = new Date('2026-12-09T09:00:00.000Z');

describe('Task 1.6: draftActionsFromFindings (FR-50, FR-51)', () => {
  it('creates 3 actions with 7/90/90-day due dates for one Critical + two Medium findings', () => {
    const actions = draftActionsFromFindings(
      [
        {
          id: 'f_crit',
          code: 'F-001',
          title: 'Unauthenticated RCE in upload worker',
          likelihood: 5,
          impact: 5,
          status: 'OPEN',
          remediation: 'Isolate upload parser and patch CVE-2026-0001 immediately.',
        },
        {
          id: 'f_med_1',
          code: 'F-002',
          title: 'Missing Content-Security-Policy header',
          likelihood: 3,
          impact: 3,
          status: 'OPEN',
          remediation: 'Deploy nonce-based Content-Security-Policy.',
        },
        {
          id: 'f_med_2',
          code: 'F-003',
          title: 'Session cookie lacks SameSite attribute',
          likelihood: 3,
          impact: 2,
          status: 'IN_REMEDIATION',
        },
      ],
      DEFAULT_SETTINGS,
      BASE_NOW,
    );

    expect(actions).toHaveLength(3);

    expect(actions[0]).toMatchObject({
      title: 'Remediate F-001: Unauthenticated RCE in upload worker',
      description: 'Isolate upload parser and patch CVE-2026-0001 immediately.',
      linkedFindingIds: ['f_crit'],
      highestRiskLevel: 'CRITICAL',
      dueDate: new Date('2026-12-16T09:00:00.000Z'), // +7 days
      status: ActionStatus.TODO,
      ownerUserId: null,
      ownerExternal: null,
      resources: null,
    });

    expect(actions[1]).toMatchObject({
      title: 'Remediate F-002: Missing Content-Security-Policy header',
      description: 'Deploy nonce-based Content-Security-Policy.',
      linkedFindingIds: ['f_med_1'],
      highestRiskLevel: 'MEDIUM',
      dueDate: new Date('2027-03-09T09:00:00.000Z'), // +90 days
      status: ActionStatus.TODO,
    });

    expect(actions[2]).toMatchObject({
      title: 'Remediate F-003: Session cookie lacks SameSite attribute',
      description: null,
      linkedFindingIds: ['f_med_2'],
      highestRiskLevel: 'MEDIUM',
      dueDate: new Date('2027-03-09T09:00:00.000Z'), // +90 days
      status: ActionStatus.TODO,
    });

    // Every generated draft action satisfies ActionInputSchema bounds
    for (const action of actions) {
      expect(Object.isFrozen(action)).toBe(true);
      expect(Object.isFrozen(action.linkedFindingIds)).toBe(true);
      expect(
        ActionInputSchema.safeParse({
          title: action.title,
          ...(action.description !== null ? { description: action.description } : {}),
          linkedFindingIds: [...action.linkedFindingIds],
          dueDate: action.dueDate.toISOString(),
        }).success,
      ).toBe(true);
    }
  });

  it('groups open findings sharing identical trimmed remediation text and uses the highest SLA', () => {
    const sharedRemediation =
      '- Enforce HSTS with max-age=63072000; includeSubDomains; preload.\n- Redirect HTTP to HTTPS.';

    const actions = draftActionsFromFindings(
      [
        {
          id: 'f_low',
          code: 'F-001',
          title: 'Missing HSTS on docs subdomain',
          likelihood: 2,
          impact: 2, // LOW (180d)
          remediation: `  ${sharedRemediation}  `,
        },
        {
          id: 'f_no_rem_1',
          code: 'F-002',
          title: 'Verbose stack trace on 500 error',
          likelihood: 2,
          impact: 2, // LOW (180d)
          remediation: '   ',
        },
        {
          id: 'f_high',
          code: 'F-003',
          title: 'Missing HSTS on auth portal',
          likelihood: 4,
          impact: 4, // HIGH (30d)
          remediation: sharedRemediation,
        },
        {
          id: 'f_no_rem_2',
          code: 'F-004',
          title: 'Server version banner exposed',
          likelihood: 2,
          impact: 1, // LOW (180d)
          remediation: null,
        },
      ],
      DEFAULT_SETTINGS,
      BASE_NOW,
    );

    // f_low and f_high group into 1 HIGH action (30d); the two empty-remediation findings stay separate
    expect(actions).toHaveLength(3);

    expect(actions[0]).toMatchObject({
      title: 'Enforce HSTS with max-age=63072000; includeSubDomains; preload.',
      description: sharedRemediation,
      linkedFindingIds: ['f_low', 'f_high'],
      highestRiskLevel: 'HIGH',
      dueDate: new Date('2027-01-08T09:00:00.000Z'), // +30 days
    });
    expect(actions[1]?.linkedFindingIds).toEqual(['f_no_rem_1']);
    expect(actions[2]?.linkedFindingIds).toEqual(['f_no_rem_2']);
  });

  it('skips non-open findings, recomputes stale riskLevel from coordinates, truncates long titles, and resists __proto__ keys', () => {
    const longTitle = 'A'.repeat(400);

    const actions = draftActionsFromFindings(
      [
        {
          id: 'f_fixed',
          title: 'Already fixed',
          likelihood: 5,
          impact: 5,
          status: 'FIXED',
          remediation: '__proto__',
        },
        {
          id: 'f_verified',
          title: 'Already verified',
          likelihood: 5,
          impact: 5,
          status: 'VERIFIED',
          remediation: '__proto__',
        },
        {
          id: 'f_accepted',
          title: 'Accepted risk',
          likelihood: 4,
          impact: 4,
          status: 'ACCEPTED_RISK',
        },
        {
          id: 'f_fp',
          title: 'False positive',
          likelihood: 5,
          impact: 5,
          status: 'FALSE_POSITIVE',
        },
        {
          id: 'f_stale_level',
          title: longTitle,
          likelihood: 5,
          impact: 4, // 20 -> CRITICAL, overriding stale LOW
          riskLevel: 'LOW',
          status: 'OPEN',
          remediation: '__proto__',
        },
        {
          id: 'f_proto_2',
          title: 'Second finding with __proto__ remediation',
          riskLevel: 'MEDIUM',
          status: 'OPEN',
          remediation: '__proto__',
        },
        {
          id: 'f_long_single',
          title: longTitle,
          riskLevel: 'LOW',
          status: 'OPEN',
        },
      ],
      DEFAULT_SETTINGS,
      BASE_NOW,
    );

    expect(actions).toHaveLength(2);
    expect(actions[0]?.linkedFindingIds).toEqual(['f_stale_level', 'f_proto_2']);
    expect(actions[0]?.highestRiskLevel).toBe('CRITICAL');
    expect(actions[0]?.dueDate).toEqual(new Date('2026-12-16T09:00:00.000Z'));

    expect(actions[1]?.title.length).toBe(MAX_ACTION_TITLE_LENGTH);
    expect(actions[1]?.title.endsWith('…')).toBe(true);
  });

  it('rejects invalid dates, invalid SLA settings, duplicate finding IDs, and out-of-range coordinates', () => {
    expect(() => draftActionsFromFindings([], DEFAULT_SETTINGS, new Date('invalid'))).toThrow(
      RangeError,
    );

    expect(() =>
      draftActionsFromFindings([], { slaDays: { ...DEFAULT_SLA_DAYS, CRITICAL: 0 } }, BASE_NOW),
    ).toThrow(RangeError);

    expect(() =>
      draftActionsFromFindings(
        [
          { id: 'dup', title: 'First', riskLevel: 'LOW' },
          { id: 'dup', title: 'Second', riskLevel: 'LOW' },
        ],
        DEFAULT_SETTINGS,
        BASE_NOW,
      ),
    ).toThrow(/Duplicate finding id/);

    expect(() =>
      draftActionsFromFindings(
        [{ id: 'bad_coord', title: 'Out of range', likelihood: 6, impact: 3 }],
        DEFAULT_SETTINGS,
        BASE_NOW,
      ),
    ).toThrow(RangeError);
  });
});

describe('Task 1.6: proposeFollowUps and addUtcMonths (FR-52)', () => {
  it('proposes RETEST at latest Critical/High due + 7 days and PERIODIC at publishDate + reauditMonths', () => {
    const publishDate = new Date('2026-12-09T12:00:00.000Z');

    // Critical (+7d = Dec 16) + High (+30d = Jan 8) + Medium (+90d, ignored for RETEST)
    // Latest Critical/High due = Jan 8 -> RETEST = Jan 8 + 7d = Jan 15 (+37d)
    const proposals = proposeFollowUps(
      {
        id: 'aud_01',
        targetIds: ['tgt_web', 'tgt_api', 'tgt_web'],
        publishedAt: publishDate,
      },
      [
        { id: 'f_crit', likelihood: 5, impact: 5, status: 'OPEN' },
        { id: 'f_high', likelihood: 4, impact: 4, status: 'IN_REMEDIATION' },
        { id: 'f_med', likelihood: 3, impact: 3, status: 'OPEN' },
      ],
      DEFAULT_SETTINGS,
      new Date('2026-12-10T00:00:00.000Z'),
    );

    expect(proposals).toHaveLength(2);
    expect(proposals[0]).toEqual({
      kind: ScheduledAuditKind.RETEST,
      dueDate: new Date('2027-01-15T12:00:00.000Z'), // publishDate + 30d + 7d
      sourceAuditId: 'aud_01',
      targetId: 'tgt_web',
      targetIds: ['tgt_web', 'tgt_api'],
    });
    expect(proposals[1]).toEqual({
      kind: ScheduledAuditKind.PERIODIC,
      dueDate: new Date('2027-12-09T12:00:00.000Z'), // publishDate + 12 months
      sourceAuditId: 'aud_01',
      targetId: 'tgt_web',
      targetIds: ['tgt_web', 'tgt_api'],
    });
    expect(Object.isFrozen(proposals)).toBe(true);
    expect(Object.isFrozen(proposals[0])).toBe(true);
    expect(Object.isFrozen(proposals[0]?.targetIds)).toBe(true);
  });

  it('handles Critical-only re-test (7 + 7 = 14 days), custom action dueDate overrides, and quarterly re-audits', () => {
    // Critical only -> 7d + 7d = 14d; quarterly reauditMonths = 3
    const quarterlySettings = { slaDays: DEFAULT_SLA_DAYS, reauditMonths: 3 };
    const critOnly = proposeFollowUps(
      { id: 'aud_02', targetId: 'tgt_portal' },
      [
        { id: 'f_crit', riskLevel: 'CRITICAL', status: 'OPEN' },
        { id: 'f_med_1', riskLevel: 'MEDIUM', status: 'OPEN' },
        { id: 'f_med_2', riskLevel: 'MEDIUM', status: 'OPEN' },
      ],
      quarterlySettings,
      BASE_NOW,
    );

    expect(critOnly).toEqual([
      {
        kind: ScheduledAuditKind.RETEST,
        dueDate: new Date('2026-12-23T09:00:00.000Z'), // BASE_NOW + 14d
        sourceAuditId: 'aud_02',
        targetId: 'tgt_portal',
        targetIds: ['tgt_portal'],
      },
      {
        kind: ScheduledAuditKind.PERIODIC,
        dueDate: new Date('2027-03-09T09:00:00.000Z'), // BASE_NOW + 3 months
        sourceAuditId: 'aud_02',
        targetId: 'tgt_portal',
        targetIds: ['tgt_portal'],
      },
    ]);

    // Explicit Lead-edited dueDate on a High finding overrides default 30d SLA
    const customDue = proposeFollowUps(
      { id: 'aud_03', publishedAt: '2026-12-09T00:00:00Z' },
      [{ id: 'f_high', riskLevel: 'HIGH', dueDate: '2027-02-01T00:00:00Z' }],
      DEFAULT_SETTINGS,
      BASE_NOW,
    );
    expect(customDue[0]?.dueDate).toEqual(new Date('2027-02-08T00:00:00.000Z')); // Feb 1 + 7d
  });

  it('omits RETEST when there are no open Critical/High findings', () => {
    const proposals = proposeFollowUps(
      { id: 'aud_clean' },
      [
        { id: 'f_med', likelihood: 3, impact: 3, status: 'OPEN' },
        { id: 'f_low', likelihood: 2, impact: 1, status: 'OPEN' },
        { id: 'f_crit_verified', likelihood: 5, impact: 5, status: 'VERIFIED' },
        { id: 'f_high_fp', likelihood: 4, impact: 4, status: 'FALSE_POSITIVE' },
      ],
      DEFAULT_SETTINGS,
      BASE_NOW,
    );

    expect(proposals).toHaveLength(1);
    expect(proposals[0]?.kind).toBe(ScheduledAuditKind.PERIODIC);
    expect(proposals[0]?.dueDate).toEqual(new Date('2027-12-09T09:00:00.000Z'));
  });

  it('clamps month-end and leap-day dates in UTC and rejects non-ISO date strings', () => {
    expect(addUtcMonths(new Date('2027-01-31T15:30:00.000Z'), 1)).toEqual(
      new Date('2027-02-28T15:30:00.000Z'),
    );
    expect(addUtcMonths(new Date('2026-08-31T00:00:00.000Z'), 3)).toEqual(
      new Date('2026-11-30T00:00:00.000Z'),
    );
    expect(addUtcMonths(new Date('2028-02-29T08:00:00.000Z'), 12)).toEqual(
      new Date('2029-02-28T08:00:00.000Z'),
    );

    expect(() => addUtcMonths(BASE_NOW, 0)).toThrow(RangeError);
    expect(() => addUtcMonths(BASE_NOW, 61)).toThrow(RangeError);

    // Rejects non-ISO loose V8 Date.parse strings such as "1"
    expect(() => proposeFollowUps({ publishedAt: '1' }, [], DEFAULT_SETTINGS, BASE_NOW)).toThrow(
      RangeError,
    );
    expect(() =>
      proposeFollowUps({}, [{ riskLevel: 'HIGH', dueDate: '1' }], DEFAULT_SETTINGS, BASE_NOW),
    ).toThrow(RangeError);
  });

  it('attaches latest linked remediation action dueDates onto findings for proposeFollowUps (Task 6.3)', () => {
    const publishDate = new Date('2026-12-15T10:00:00.000Z');
    const enriched = attachActionDueDatesToFindings(
      [
        { id: 'f_crit', riskLevel: 'CRITICAL', status: 'OPEN' },
        { id: 'f_high', riskLevel: 'HIGH', status: 'IN_REMEDIATION' },
      ],
      [
        {
          dueDate: '2027-01-20T00:00:00.000Z',
          linkedFindingIds: ['f_high'],
        },
        {
          dueDate: '2027-02-10T00:00:00.000Z',
          linkedFindingIds: ['f_high', 'f_other'],
        },
      ],
    );

    // f_crit has no linked action -> undefined dueDate (falls back to 7d SLA = Dec 22)
    // f_high has two linked actions -> latest dueDate (Feb 10) wins -> RETEST = Feb 17 (+7d)
    expect(enriched[0]?.dueDate).toBeUndefined();
    expect(enriched[1]?.dueDate).toEqual(new Date('2027-02-10T00:00:00.000Z'));

    const proposals = proposeFollowUps(
      { id: 'aud_fu', targetId: 'tgt_web', publishedAt: publishDate },
      enriched,
      DEFAULT_SETTINGS,
      publishDate,
    );

    expect(proposals).toEqual([
      {
        kind: ScheduledAuditKind.RETEST,
        dueDate: new Date('2027-02-17T00:00:00.000Z'),
        sourceAuditId: 'aud_fu',
        targetId: 'tgt_web',
        targetIds: ['tgt_web'],
      },
      {
        kind: ScheduledAuditKind.PERIODIC,
        dueDate: new Date('2027-12-15T10:00:00.000Z'),
        sourceAuditId: 'aud_fu',
        targetId: 'tgt_web',
        targetIds: ['tgt_web'],
      },
    ]);
  });
});
