import { randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  CreateShareLinkInputSchema,
  DEFAULT_SHARE_LINK_EXPIRY_DAYS,
  describeAuditActivityEntry,
  evaluateShareLinkStatus,
  isActionVisibleToExternalViewer,
  MAX_SHARE_LINK_EXPIRY_DAYS,
  resolveShareLinkExpiresAt,
  SHARE_LINK_TOKEN_BYTES,
  SHARE_LINK_TOKEN_HEX_LENGTH,
  ShareLinkTokenSchema,
  toExternalViewerActions,
  UpdateAuditViewersInputSchema,
} from '../src/index.js';

describe('share-links & viewer sharing domain helpers (Task 6.4 / FR-62)', () => {
  const fixedNow = new Date('2026-06-15T12:00:00.000Z');

  it('validates 32-byte random hex share-link tokens and rejects wrong-length or non-hex strings', () => {
    const validToken = randomBytes(SHARE_LINK_TOKEN_BYTES).toString('hex');
    expect(validToken).toHaveLength(SHARE_LINK_TOKEN_HEX_LENGTH);
    expect(ShareLinkTokenSchema.parse(validToken.toUpperCase())).toBe(validToken.toLowerCase());

    expect(ShareLinkTokenSchema.safeParse('short').success).toBe(false);
    expect(ShareLinkTokenSchema.safeParse('z'.repeat(64)).success).toBe(false);
    expect(ShareLinkTokenSchema.safeParse('a'.repeat(63)).success).toBe(false);
    expect(ShareLinkTokenSchema.safeParse('a'.repeat(65)).success).toBe(false);
  });

  it('enforces 1..30 day share-link expiry bounds for both expiresInDays and expiresAt', () => {
    // Default 7 days when omitted
    const defaultParsed = CreateShareLinkInputSchema.parse({});
    const defaultResolved = resolveShareLinkExpiresAt(defaultParsed, fixedNow);
    expect(defaultResolved).toEqual({
      ok: true,
      expiresAt: new Date(fixedNow.getTime() + DEFAULT_SHARE_LINK_EXPIRY_DAYS * 86_400_000),
    });

    // Exact 30 days allowed
    const maxDaysParsed = CreateShareLinkInputSchema.parse({
      expiresInDays: MAX_SHARE_LINK_EXPIRY_DAYS,
    });
    const maxDaysResolved = resolveShareLinkExpiresAt(maxDaysParsed, fixedNow);
    expect(maxDaysResolved).toEqual({
      ok: true,
      expiresAt: new Date('2026-07-15T12:00:00.000Z'),
    });

    // > 30 days rejected by schema and resolver
    expect(CreateShareLinkInputSchema.safeParse({ expiresInDays: 31 }).success).toBe(false);
    expect(CreateShareLinkInputSchema.safeParse({ expiresInDays: 0 }).success).toBe(false);
    expect(
      CreateShareLinkInputSchema.safeParse({
        expiresInDays: 7,
        expiresAt: '2026-06-22T12:00:00.000Z',
      }).success,
    ).toBe(false);

    // expiresAt exact +30d allowed; +30d + 1ms and <= now rejected
    const exactMaxIso = '2026-07-15T12:00:00.000Z';
    expect(
      resolveShareLinkExpiresAt(
        CreateShareLinkInputSchema.parse({ expiresAt: exactMaxIso }),
        fixedNow,
      ),
    ).toEqual({
      ok: true,
      expiresAt: new Date(exactMaxIso),
    });

    const overMaxResolved = resolveShareLinkExpiresAt(
      CreateShareLinkInputSchema.parse({ expiresAt: '2026-07-15T12:00:00.001Z' }),
      fixedNow,
    );
    expect(overMaxResolved.ok).toBe(false);

    const pastResolved = resolveShareLinkExpiresAt(
      CreateShareLinkInputSchema.parse({ expiresAt: '2026-06-15T12:00:00.000Z' }),
      fixedNow,
    );
    expect(pastResolved.ok).toBe(false);
  });

  it('classifies ACTIVE, EXPIRED, and REVOKED share links accurately', () => {
    expect(
      evaluateShareLinkStatus(
        {
          expiresAt: '2026-06-20T12:00:00.000Z',
          revokedAt: null,
        },
        fixedNow,
      ),
    ).toBe('ACTIVE');

    expect(
      evaluateShareLinkStatus(
        {
          expiresAt: '2026-06-15T12:00:00.000Z',
          revokedAt: null,
        },
        fixedNow,
      ),
    ).toBe('EXPIRED');

    expect(
      evaluateShareLinkStatus(
        {
          expiresAt: '2026-06-20T12:00:00.000Z',
          revokedAt: '2026-06-15T10:00:00.000Z',
        },
        fixedNow,
      ),
    ).toBe('REVOKED');
  });

  it('validates UpdateAuditViewersInputSchema and formats activity descriptions', () => {
    expect(
      UpdateAuditViewersInputSchema.parse({
        viewerUserIds: [' viewer-1 ', 'viewer-2'],
      }),
    ).toEqual({
      viewerUserIds: ['viewer-1', 'viewer-2'],
    });
    expect(UpdateAuditViewersInputSchema.safeParse({ viewerUserIds: [''] }).success).toBe(false);

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.SHARE_LINK_CREATED,
        entityType: 'ShareLink',
        actorName: 'Sofia Bernard',
        meta: { expiresAt: '2026-07-01T12:00:00.000Z' },
      }),
    ).toBe('Sofia Bernard created an expiring report share link (expires 2026-07-01)');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.SHARE_LINK_REVOKED,
        entityType: 'ShareLink',
        actorName: 'Sofia Bernard',
        meta: {},
      }),
    ).toBe('Sofia Bernard revoked a report share link');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_VIEWERS_UPDATED,
        entityType: 'Audit',
        actorName: 'Sofia Bernard',
        meta: { viewerCount: 2 },
      }),
    ).toBe('Sofia Bernard shared the published report with 2 Viewer members');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_VIEWERS_UPDATED,
        entityType: 'Audit',
        actorName: 'Sofia Bernard',
        meta: { viewerCount: 0 },
      }),
    ).toBe('Sofia Bernard removed all Viewer access from the published report');
  });

  it('filters actions for external Viewers identically to buildReportModel and strips linkedFindingIds & ownerExternal.email', () => {
    const publicFinding = {
      id: 'f-pub',
      code: 'F-001',
      title: 'Public tenant isolation gap',
      riskLevel: 'HIGH' as const,
      riskScore: 16,
      status: 'OPEN' as const,
      internalOnly: false,
    };
    const internalFinding = {
      id: 'f-int',
      code: 'F-002',
      title: 'Internal red-team lateral movement note',
      riskLevel: 'HIGH' as const,
      riskScore: 16,
      status: 'OPEN' as const,
      internalOnly: true,
    };
    const falsePositiveFinding = {
      id: 'f-fp',
      code: 'F-003',
      title: 'Dismissed scanner alert',
      riskLevel: 'LOW' as const,
      riskScore: 4,
      status: 'FALSE_POSITIVE' as const,
      internalOnly: false,
    };

    const hiddenInternalAction = {
      id: 'act-hidden-internal',
      title: 'Rotate internal jump-box key',
      linkedFindingIds: ['f-int'],
      linkedFindingCodes: ['F-002'],
      linkedFindings: [internalFinding],
      ownerExternal: { name: 'Infra Ops', email: 'infra@secret.example' },
    };
    const hiddenFalsePositiveAction = {
      id: 'act-hidden-fp',
      title: 'Close scanner noise ticket',
      linkedFindingIds: ['f-fp'],
      linkedFindingCodes: ['F-003'],
      linkedFindings: [falsePositiveFinding],
      ownerExternal: null,
    };
    const mixedAction = {
      id: 'act-mixed',
      title: 'Enforce tenant filter on export service',
      linkedFindingIds: ['f-pub', 'f-int', 'f-fp'],
      linkedFindingCodes: ['F-001', 'F-002', 'F-003'],
      linkedFindings: [publicFinding, internalFinding, falsePositiveFinding],
      ownerExternal: { name: 'Partner Billing Team', email: 'billing-ops@partner.example' },
    };
    const unlinkedAction = {
      id: 'act-unlinked',
      title: 'Schedule annual awareness training',
      linkedFindingIds: [],
      linkedFindingCodes: [],
      linkedFindings: [],
      ownerExternal: null,
    };

    expect(isActionVisibleToExternalViewer(hiddenInternalAction)).toBe(false);
    expect(isActionVisibleToExternalViewer(hiddenFalsePositiveAction)).toBe(false);
    expect(isActionVisibleToExternalViewer(mixedAction)).toBe(true);
    expect(isActionVisibleToExternalViewer(unlinkedAction)).toBe(true);

    const filtered = toExternalViewerActions([
      hiddenInternalAction,
      hiddenFalsePositiveAction,
      mixedAction,
      unlinkedAction,
    ]);

    expect(filtered.map((a) => a.id)).toEqual(['act-mixed', 'act-unlinked']);
    expect(Object.hasOwn(filtered[0]!, 'linkedFindingIds')).toBe(false);
    expect(filtered[0]!.linkedFindingCodes).toEqual(['F-001']);
    expect(filtered[0]!.linkedFindings).toEqual([
      {
        id: 'f-pub',
        code: 'F-001',
        title: 'Public tenant isolation gap',
        riskLevel: 'HIGH',
        riskScore: 16,
        status: 'OPEN',
      },
    ]);
    expect(filtered[0]!.ownerExternal).toEqual({ name: 'Partner Billing Team' });
    expect(Object.hasOwn(filtered[0]!.ownerExternal!, 'email')).toBe(false);
    expect(JSON.stringify(filtered)).not.toContain('Internal red-team lateral movement note');
    expect(JSON.stringify(filtered)).not.toContain('billing-ops@partner.example');
  });
});
