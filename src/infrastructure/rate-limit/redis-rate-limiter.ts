import { type Redis } from 'ioredis';
import { type RateLimiter, type RateLimitResult } from '../../application/ports/rate-limiter.js';
import { type QuotaRule } from '../../domain/quota/quota.js';

/**
 * Token bucket atómico en Redis (script Lua): consistente entre réplicas del gateway.
 * Usa el reloj de Redis (TIME) para no depender del reloj de cada nodo.
 */
const SCRIPT = `
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local rate_per_ms = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local state = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(state[1]) or capacity
local ts = tonumber(state[2]) or now
tokens = math.min(capacity, tokens + (now - ts) * rate_per_ms)

local allowed = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
end

redis.call('HSET', key, 'tokens', tokens, 'ts', now)
local ttl = math.ceil(capacity / rate_per_ms) + 1000
redis.call('PEXPIRE', key, ttl)

local retry = 0
if allowed == 0 then retry = math.ceil((cost - tokens) / rate_per_ms) end
return { allowed, math.floor(tokens), retry }
`;

export class RedisRateLimiter implements RateLimiter {
  constructor(
    private readonly redis: Redis,
    private readonly prefix = 'mcpgw:rl:',
  ) {}

  async consume(key: string, rule: QuotaRule, cost = 1): Promise<RateLimitResult> {
    const ratePerMs = Math.max(rule.refillPerMinute, 1e-6) / 60_000;
    const [allowed, remaining, retryAfterMs] = (await this.redis.eval(
      SCRIPT,
      1,
      this.prefix + key,
      rule.capacity,
      ratePerMs,
      cost,
    )) as [number, number, number];
    return { allowed: allowed === 1, remaining, retryAfterMs };
  }
}
