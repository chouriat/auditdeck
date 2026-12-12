import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { ConflictError, NotFoundError, RepositoryValidationError } from '@auditdeck/db';

import { extractTotpSecret } from '../src/lib/auth-client';
import { buildPasswordResetEmail } from '../src/server/email';
import {
  BadRequestError,
  ForbiddenError,
  formatApiErrorResponse,
  MfaRequiredError,
  RateLimitedError,
  UnauthorizedError,
} from '../src/server/errors';
import { extractClientIp, MemoryTokenBucketRateLimiter } from '../src/server/rate-limit';

describe('Token-bucket rate limiter (FR-5 / PLAN 2.3)', () => {
  it('allows up to capacity bursts, blocks on exhaustion with Retry-After, and refills over time', async () => {
    let nowMs = 1_000_000;
    const limiter = new MemoryTokenBucketRateLimiter({
      capacity: 5,
      refillWindowMs: 15 * 60 * 1000, // 5 tokens / 15 min => 1 token every 3 minutes
      now: () => nowMs,
    });

    for (let i = 1; i <= 5; i += 1) {
      const decision = await limiter.consume('login:acct:alice@example.test');
      expect(decision.allowed).toBe(true);
      expect(decision.remaining).toBe(5 - i);
      expect(decision.retryAfterSeconds).toBe(0);
    }

    const blockedPeek = await limiter.peek('login:acct:alice@example.test');
    expect(blockedPeek.allowed).toBe(false);
    expect(blockedPeek.retryAfterSeconds).toBe(180);

    const blockedConsume = await limiter.consume('login:acct:alice@example.test');
    expect(blockedConsume.allowed).toBe(false);
    expect(blockedConsume.retryAfterSeconds).toBe(180);

    // Advance 90 seconds (half a token): still blocked with 90s remaining
    nowMs += 90_000;
    const halfRefill = await limiter.peek('login:acct:alice@example.test');
    expect(halfRefill.allowed).toBe(false);
    expect(halfRefill.retryAfterSeconds).toBe(90);

    // Advance another 90 seconds (1 full token refilled): allowed again
    nowMs += 90_000;
    const refilled = await limiter.consume('login:acct:alice@example.test');
    expect(refilled.allowed).toBe(true);
    expect(refilled.remaining).toBe(0);
  });

  it('bounds memory usage when distinct keys exceed maxBuckets', async () => {
    const nowMs = 0;
    const limiter = new MemoryTokenBucketRateLimiter({
      capacity: 2,
      refillWindowMs: 60_000,
      maxBuckets: 3,
      now: () => nowMs,
    });

    await limiter.consume('ip:1');
    await limiter.consume('ip:2');
    await limiter.consume('ip:3');
    await limiter.consume('ip:4');

    // Oldest bucket ('ip:1') was evicted so it starts fresh with full capacity
    const evictedCheck = await limiter.peek('ip:1');
    expect(evictedCheck.allowed).toBe(true);
    expect(evictedCheck.remaining).toBe(2);
  });

  it('extracts client IP safely from X-Forwarded-For and X-Real-IP headers', () => {
    // The left-most entry is client-controlled; only the proxy-appended entry is trusted.
    const forwarded = new Headers({ 'x-forwarded-for': '203.0.113.10, 10.0.0.1' });
    expect(extractClientIp(forwarded, 1)).toBe('10.0.0.1');
    expect(extractClientIp(forwarded, 2)).toBe('203.0.113.10');
    // A forged extra hop doesn't move the trusted entry.
    const forged = new Headers({ 'x-forwarded-for': '1.2.3.4, 203.0.113.10, 10.0.0.1' });
    expect(extractClientIp(forged, 1)).toBe('10.0.0.1');
    // No proxy: forwarding headers are ignored entirely.
    expect(extractClientIp(forged, 0)).toBe('unknown');

    const realIp = new Headers({ 'x-real-ip': '198.51.100.42' });
    expect(extractClientIp(realIp)).toBe('198.51.100.42');

    expect(extractClientIp(new Headers())).toBe('unknown');
  });
});

describe('SPEC §10 API error mapper and auth utilities', () => {
  it('maps auth, validation, repository, rate-limit, and unexpected errors with Cache-Control: no-store', async () => {
    const schema = z.object({ orgId: z.string().min(1, 'orgId required') }).strict();
    const zodFailure = schema.safeParse({ orgId: '', extra: true });
    expect(zodFailure.success).toBe(false);

    const cases: Array<{
      readonly err: unknown;
      readonly status: number;
      readonly code: string;
    }> = [
      { err: new BadRequestError(), status: 400, code: 'BAD_REQUEST' },
      { err: new UnauthorizedError(), status: 401, code: 'UNAUTHORIZED' },
      { err: new ForbiddenError(), status: 403, code: 'FORBIDDEN' },
      { err: new MfaRequiredError(), status: 403, code: 'MFA_REQUIRED' },
      { err: new NotFoundError('Audit not found'), status: 404, code: 'NOT_FOUND' },
      { err: new ConflictError('Version locked'), status: 409, code: 'CONFLICT' },
      {
        err: new RepositoryValidationError('Invalid target', { targetId: 'Target mismatch' }),
        status: 422,
        code: 'VALIDATION_ERROR',
      },
      { err: zodFailure.error, status: 422, code: 'VALIDATION_ERROR' },
      { err: new RateLimitedError(120), status: 429, code: 'RATE_LIMITED' },
      { err: new Error('SELECT * FROM secret_internal_sql'), status: 500, code: 'INTERNAL_ERROR' },
    ];

    for (const testCase of cases) {
      const response = formatApiErrorResponse(testCase.err);
      expect(response.status).toBe(testCase.status);
      expect(response.headers.get('cache-control')).toBe('no-store');
      const payload = (await response.json()) as {
        error: { code: string; message: string; fields?: Record<string, string> };
      };
      expect(payload.error.code).toBe(testCase.code);

      if (testCase.status === 500) {
        expect(payload.error.message).toBe('An unexpected error occurred');
        expect(payload.error.message).not.toContain('secret_internal_sql');
      }
      if (testCase.status === 429) {
        expect(response.headers.get('retry-after')).toBe('120');
      }
    }
  });

  it('escapes HTML in password-reset emails and extracts Base32 TOTP secrets safely', () => {
    const email = buildPasswordResetEmail({
      appName: 'AuditDeck <Prod>',
      recipientEmail: 'auditor@example.test',
      recipientName: '<script>alert(1)</script>',
      resetUrl: 'https://audit.example.test/reset-password?token=abc&mode=1',
      expiresInMinutes: 30,
    });

    expect(email.html).not.toContain('<script>');
    expect(email.html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(email.text).toContain('30 minutes');

    const sampleBase32 = 'A'.repeat(16);
    expect(
      extractTotpSecret(
        `otpauth://totp/AuditDeck:owner%40example.test?secret=${sampleBase32}&issuer=AuditDeck`,
      ),
    ).toBe(sampleBase32);
    expect(extractTotpSecret(`https://example.test/?secret=${sampleBase32}`)).toBeNull();
  });
});
