import { describe, expect, it } from 'vitest';
import { AuthenticationError } from '../../../src/domain/shared/errors.js';
import { JoseAccessTokenService } from '../../../src/infrastructure/crypto/jose-access-token-service.js';
import { ScryptPasswordHasher } from '../../../src/infrastructure/crypto/scrypt-password-hasher.js';
import { MemoryRateLimiter } from '../../../src/infrastructure/rate-limit/memory-rate-limiter.js';
import { FakeClock } from '../../support/fixtures.js';

describe('MemoryRateLimiter (token bucket)', () => {
  const rule = { capacity: 3, refillPerMinute: 60 }; // 1 token/s

  it('permite ráfagas hasta la capacidad y luego indica cuánto esperar', async () => {
    const limiter = new MemoryRateLimiter(new FakeClock());
    for (let i = 0; i < 3; i++) expect((await limiter.consume('k', rule)).allowed).toBe(true);
    expect(await limiter.consume('k', rule)).toEqual({ allowed: false, remaining: 0, retryAfterMs: 1000 });
  });

  it('recarga de forma continua y mantiene buckets independientes por llave', async () => {
    const clock = new FakeClock();
    const limiter = new MemoryRateLimiter(clock);
    for (let i = 0; i < 3; i++) await limiter.consume('a', rule);
    expect((await limiter.consume('b', rule)).allowed).toBe(true);
    clock.advance(1500);
    expect((await limiter.consume('a', rule)).allowed).toBe(true);
    expect((await limiter.consume('a', rule)).allowed).toBe(false);
  });
});

describe('JoseAccessTokenService', () => {
  const claims = {
    subject: 'usr_1',
    subjectKind: 'user' as const,
    tenantId: 'tnt_a',
    clientId: 'c1',
    scopes: ['tools:read' as const],
    audience: 'https://gw.test/mcp',
  };

  it('emite y verifica tokens, y publica la clave en JWKS', async () => {
    const service = await JoseAccessTokenService.create('https://gw.test');
    const verified = await service.verify(await service.issue(claims, 60));
    expect(verified).toMatchObject({ subject: 'usr_1', tenantId: 'tnt_a', scopes: ['tools:read'] });
    const { keys } = await service.jwks();
    expect(keys[0]).toMatchObject({ kty: 'EC', alg: 'ES256', use: 'sig' });
    expect(keys[0]).not.toHaveProperty('d');
  });

  it('rechaza tokens de otro emisor o con firma ajena', async () => {
    const a = await JoseAccessTokenService.create('https://gw.test');
    const b = await JoseAccessTokenService.create('https://gw.test');
    await expect(b.verify(await a.issue(claims, 60))).rejects.toBeInstanceOf(AuthenticationError);
    await expect(a.verify('no.es.jwt')).rejects.toBeInstanceOf(AuthenticationError);
  });
});

describe('ScryptPasswordHasher', () => {
  it('verifica la contraseña correcta y rechaza otras', async () => {
    const hasher = new ScryptPasswordHasher({ N: 1024, r: 8, p: 1 });
    const hash = await hasher.hash('correcta');
    expect(hash).toMatch(/^scrypt\$1024\$8\$1\$/);
    expect(await hasher.verify('correcta', hash)).toBe(true);
    expect(await hasher.verify('incorrecta', hash)).toBe(false);
    expect(await hasher.verify('x', 'formato-invalido')).toBe(false);
  });
});
