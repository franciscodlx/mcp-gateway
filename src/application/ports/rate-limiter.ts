import { type QuotaRule } from '../../domain/quota/quota.js';

export interface RateLimitResult {
  readonly allowed: boolean;
  readonly remaining: number;
  /** Cuánto esperar para que haya al menos 1 token (0 si `allowed`). */
  readonly retryAfterMs: number;
}

/** Token bucket distribuido. Debe ser atómico por llave. */
export interface RateLimiter {
  consume(key: string, rule: QuotaRule, cost?: number): Promise<RateLimitResult>;
}
