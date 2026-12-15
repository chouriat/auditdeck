import { randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  CreateShareLinkInputSchema,
  DEFAULT_SHARE_LINK_EXPIRY_DAYS,
  describeAuditActivityEntry,
  evaluateShareLinkStatus,
  MAX_SHARE_LINK_EXPIRY_DAYS,
  resolveShareLinkExpiresAt,
  SHARE_LINK_TOKEN_BYTES,
  SHARE_LINK_TOKEN_HEX_LENGTH,
  ShareLinkTokenSchema,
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
});
