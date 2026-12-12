import 'server-only';

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly retryAfterSeconds: number;
}

export interface RateLimiter {
  peek(key: string): Promise<RateLimitDecision>;
  consume(key: string, cost?: number): Promise<RateLimitDecision>;
  reset(key?: string): Promise<void>;
}

export interface TokenBucketOptions {
  /** Maximum burst tokens in each bucket (default: 5 attempts, FR-5). */
  readonly capacity?: number;
  /** Time in milliseconds required to refill from 0 back to `capacity` (default: 15 minutes, FR-5). */
  readonly refillWindowMs?: number;
  /** Upper bound on tracked keys to prevent unbounded memory growth under IP churn. */
  readonly maxBuckets?: number;
  /** Clock override for deterministic unit testing. */
  readonly now?: () => number;
}

interface BucketState {
  tokens: number;
  lastRefillMs: number;
}

export const DEFAULT_AUTH_RATE_LIMIT_CAPACITY = 5;
export const DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

/**
 * Memory-backed token-bucket rate limiter implementing `RateLimiter` (FR-5 / PLAN 2.3).
 * Refills continuously at `capacity / refillWindowMs` tokens per millisecond up to `capacity`.
 */
export class MemoryTokenBucketRateLimiter implements RateLimiter {
  private readonly capacity: number;
  private readonly refillRatePerMs: number;
  private readonly maxBuckets: number;
  private readonly now: () => number;
  private readonly buckets = new Map<string, BucketState>();

  constructor(options?: TokenBucketOptions) {
    const capacity = options?.capacity ?? DEFAULT_AUTH_RATE_LIMIT_CAPACITY;
    const refillWindowMs = options?.refillWindowMs ?? DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS;
    if (!Number.isFinite(capacity) || capacity <= 0) {
      throw new Error('Token bucket capacity must be a positive number');
    }
    if (!Number.isFinite(refillWindowMs) || refillWindowMs <= 0) {
      throw new Error('Token bucket refillWindowMs must be a positive number');
    }

    this.capacity = capacity;
    this.refillRatePerMs = capacity / refillWindowMs;
    this.maxBuckets = options?.maxBuckets ?? 10_000;
    this.now = options?.now ?? (() => Date.now());
  }

  private getOrRefillBucket(key: string, nowMs: number): BucketState {
    const existing = this.buckets.get(key);
    if (!existing) {
      return {
        tokens: this.capacity,
        lastRefillMs: nowMs,
      };
    }

    const elapsedMs = Math.max(0, nowMs - existing.lastRefillMs);
    const replenished = Math.min(this.capacity, existing.tokens + elapsedMs * this.refillRatePerMs);
    return {
      tokens: replenished,
      lastRefillMs: nowMs,
    };
  }

  private pruneIfNeeded(nowMs: number): void {
    if (this.buckets.size < this.maxBuckets) {
      return;
    }

    for (const [bucketKey, state] of this.buckets) {
      const elapsedMs = Math.max(0, nowMs - state.lastRefillMs);
      if (state.tokens + elapsedMs * this.refillRatePerMs >= this.capacity) {
        this.buckets.delete(bucketKey);
      }
      if (this.buckets.size < this.maxBuckets) {
        return;
      }
    }

    const oldestKey = this.buckets.keys().next().value;
    if (oldestKey !== undefined) {
      this.buckets.delete(oldestKey);
    }
  }

  private computeRetryAfterSeconds(tokens: number, cost: number): number {
    if (tokens >= cost) {
      return 0;
    }
    const deficit = cost - tokens;
    const waitMs = deficit / this.refillRatePerMs;
    return Math.max(1, Math.ceil(waitMs / 1000));
  }

  public async peek(key: string): Promise<RateLimitDecision> {
    const nowMs = this.now();
    const state = this.getOrRefillBucket(key, nowMs);
    const allowed = state.tokens >= 1;
    return {
      allowed,
      remaining: Math.max(0, Math.floor(state.tokens)),
      retryAfterSeconds: allowed ? 0 : this.computeRetryAfterSeconds(state.tokens, 1),
    };
  }

  public async consume(key: string, cost = 1): Promise<RateLimitDecision> {
    const cleanCost = Math.max(0, cost);
    const nowMs = this.now();
    const state = this.getOrRefillBucket(key, nowMs);

    if (state.tokens < cleanCost) {
      this.pruneIfNeeded(nowMs);
      this.buckets.set(key, state);
      return {
        allowed: false,
        remaining: Math.max(0, Math.floor(state.tokens)),
        retryAfterSeconds: this.computeRetryAfterSeconds(state.tokens, cleanCost),
      };
    }

    const nextTokens = Math.max(0, state.tokens - cleanCost);
    this.pruneIfNeeded(nowMs);
    this.buckets.set(key, {
      tokens: nextTokens,
      lastRefillMs: nowMs,
    });

    return {
      allowed: true,
      remaining: Math.max(0, Math.floor(nextTokens)),
      retryAfterSeconds: 0,
    };
  }

  public async reset(key?: string): Promise<void> {
    if (key !== undefined) {
      this.buckets.delete(key);
      return;
    }
    this.buckets.clear();
  }
}

export function extractClientIp(headers: Headers): string {
  const forwardedFor = headers.get('x-forwarded-for');
  if (forwardedFor) {
    const firstHop = forwardedFor.split(',')[0]?.trim();
    if (firstHop && firstHop.length > 0) {
      return firstHop.slice(0, 64);
    }
  }
  const realIp = headers.get('x-real-ip')?.trim();
  if (realIp && realIp.length > 0) {
    return realIp.slice(0, 64);
  }
  return '127.0.0.1';
}

let loginRateLimiter: RateLimiter = new MemoryTokenBucketRateLimiter({
  capacity: DEFAULT_AUTH_RATE_LIMIT_CAPACITY,
  refillWindowMs: DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS,
});

let passwordResetRateLimiter: RateLimiter = new MemoryTokenBucketRateLimiter({
  capacity: DEFAULT_AUTH_RATE_LIMIT_CAPACITY,
  refillWindowMs: DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS,
});

export function getLoginRateLimiter(): RateLimiter {
  return loginRateLimiter;
}

export function getPasswordResetRateLimiter(): RateLimiter {
  return passwordResetRateLimiter;
}

export function setLoginRateLimiterForTesting(limiter: RateLimiter): void {
  loginRateLimiter = limiter;
}

export function setPasswordResetRateLimiterForTesting(limiter: RateLimiter): void {
  passwordResetRateLimiter = limiter;
}

export async function resetAuthRateLimitersForTesting(): Promise<void> {
  await loginRateLimiter.reset();
  await passwordResetRateLimiter.reset();
}
