import { type RateLimiter, type RateLimitResult } from '../../application/ports/rate-limiter.js';
import { type Clock } from '../../application/ports/system.js';
import { type QuotaRule } from '../../domain/quota/quota.js';

interface Bucket {
  tokens: number;
  updatedAt: number;
}

/** Token bucket en proceso. Válido para una sola réplica; en cluster usar Redis. */
export class MemoryRateLimiter implements RateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  constructor(
    private readonly clock: Clock,
    private readonly maxKeys = 100_000,
  ) {}

  consume(key: string, rule: QuotaRule, cost = 1): Promise<RateLimitResult> {
    const now = this.clock.now().getTime();
    const ratePerMs = rule.refillPerMinute / 60_000;
    const bucket = this.buckets.get(key) ?? { tokens: rule.capacity, updatedAt: now };
    bucket.tokens = Math.min(rule.capacity, bucket.tokens + (now - bucket.updatedAt) * ratePerMs);
    bucket.updatedAt = now;

    const allowed = bucket.tokens >= cost;
    if (allowed) bucket.tokens -= cost;
    this.remember(key, bucket);

    const deficit = Math.max(0, cost - bucket.tokens);
    return Promise.resolve({
      allowed,
      remaining: Math.floor(bucket.tokens),
      retryAfterMs: allowed ? 0 : ratePerMs > 0 ? Math.ceil(deficit / ratePerMs) : Number.POSITIVE_INFINITY,
    });
  }

  private remember(key: string, bucket: Bucket): void {
    this.buckets.delete(key); // reinserta al final: orden LRU aproximado
    this.buckets.set(key, bucket);
    if (this.buckets.size > this.maxKeys) {
      const oldest = this.buckets.keys().next().value;
      if (oldest !== undefined) this.buckets.delete(oldest);
    }
  }
}
