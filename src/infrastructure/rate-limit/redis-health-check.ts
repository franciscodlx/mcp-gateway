import { type Redis } from 'ioredis';
import { type HealthCheck } from '../../application/ports/system.js';

export class RedisHealthCheck implements HealthCheck {
  readonly name = 'redis';
  constructor(private readonly redis: Redis) {}
  async check(): Promise<void> {
    await this.redis.ping();
  }
}
