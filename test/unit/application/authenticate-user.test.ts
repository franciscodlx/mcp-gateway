import { describe, expect, it } from 'vitest';
import { AuthenticateUser } from '../../../src/application/auth/authenticate-user.js';
import { AuthenticationError, RateLimitExceededError } from '../../../src/domain/shared/errors.js';
import { ScryptPasswordHasher } from '../../../src/infrastructure/crypto/scrypt-password-hasher.js';
import { MemoryAuditLog } from '../../../src/infrastructure/persistence/memory/memory-audit-log.js';
import * as mem from '../../../src/infrastructure/persistence/memory/memory-repositories.js';
import { MemoryRateLimiter } from '../../../src/infrastructure/rate-limit/memory-rate-limiter.js';
import { anIdp, aTenant, FakeClock, SequentialIds } from '../../support/fixtures.js';

describe('AuthenticateUser', () => {
  const setup = async () => {
    const clock = new FakeClock();
    const tenants = new mem.MemoryTenantRepository();
    const users = new mem.MemoryUserRepository();
    const identityProviders = new mem.MemoryIdentityProviderRepository();
    const passwords = new ScryptPasswordHasher();
    const audit = new MemoryAuditLog(clock, new SequentialIds());
    await tenants.save(aTenant());
    const passwordHash = await passwords.hash('correcta');
    const base = { tenantId: 'tnt_a', status: 'active' as const, grants: [], passwordHash };
    await users.save({ ...base, id: 'u1', email: 'ana@a.test', displayName: 'Ana', roles: [] });
    await users.save({ ...base, id: 'u2', email: 'admin@a.test', displayName: 'Admin', roles: ['admin'] });
    await users.save({
      id: 'u3',
      tenantId: 'tnt_a',
      email: 'sso@a.test',
      displayName: 'SSO',
      status: 'active',
      roles: [],
      grants: [],
    });
    const useCase = new AuthenticateUser({
      tenants,
      users,
      identityProviders,
      passwords,
      audit,
      rateLimiter: new MemoryRateLimiter(clock),
      settings: {
        issuer: 'https://gw',
        resource: 'https://gw/mcp',
        accessTokenTtlSeconds: 60,
        refreshTokenTtlSeconds: 600,
        authorizationCodeTtlSeconds: 60,
        allowDynamicRegistration: true,
        loginQuota: { capacity: 3, refillPerMinute: 3 },
      },
    });
    const login = (email: string, password = 'correcta', ip = '10.0.0.1') =>
      useCase.execute({ tenantSlug: 'tenant-a', email, password, clientId: 'c' }, { requestId: 'r', ip });
    return { login, identityProviders, audit };
  };

  it('frena la fuerza bruta por cuenta aunque cambie la IP', async () => {
    const { login } = await setup();
    for (const ip of ['1.1.1.1', '2.2.2.2', '3.3.3.3']) {
      await expect(login('ana@a.test', 'mala', ip)).rejects.toBeInstanceOf(AuthenticationError);
    }
    await expect(login('ana@a.test', 'correcta', '4.4.4.4')).rejects.toBeInstanceOf(RateLimitExceededError);
  });

  it('un usuario solo-SSO no puede entrar con contraseña', async () => {
    const { login } = await setup();
    await expect(login('sso@a.test', '')).rejects.toThrow('Credenciales inválidas.');
  });

  it('con SSO obligatorio: rechaza contraseñas salvo el acceso de emergencia de admins', async () => {
    const { login, identityProviders, audit } = await setup();
    await identityProviders.save(anIdp({ enforceSso: true }));
    await expect(login('ana@a.test')).rejects.toThrow(/exige iniciar sesión con SSO/);
    await expect(login('ana@a.test', 'mala', '9.9.9.9')).rejects.toThrow('Credenciales inválidas.');
    await expect(login('admin@a.test')).resolves.toMatchObject({ user: { id: 'u2' } });
    expect((await audit.query({ tenantId: 'tnt_a', limit: 1 }))[0]).toMatchObject({
      outcome: 'success',
      metadata: { method: 'password', breakGlass: true },
    });
  });
});
