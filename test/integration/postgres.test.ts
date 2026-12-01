import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { hashToolArguments } from '../../src/domain/approval/approval-request.js';
import { GENESIS_HASH } from '../../src/domain/audit/hash-chain.js';
import { createPool, migrate, type Pool } from '../../src/infrastructure/persistence/postgres/database.js';
import { PostgresAuditLog } from '../../src/infrastructure/persistence/postgres/postgres-audit-log.js';
import * as pgr from '../../src/infrastructure/persistence/postgres/postgres-repositories.js';
import { aTenant, aTool, anIdp, FakeClock, silentLogger } from '../support/fixtures.js';

/**
 * Adaptadores Postgres contra una base real. Se ejecuta solo con TEST_DATABASE_URL
 * (`pnpm test:pg` usa la base de pruebas del Postgres de docker compose; la crea si no existe).
 * ⚠ Borra y recrea el esquema `public` de esa base: nunca apuntarla a datos reales.
 */
const url = process.env['TEST_DATABASE_URL'];

describe.skipIf(!url)('adaptadores Postgres', () => {
  let pool: Pool;
  const clock = new FakeClock();
  let n = 0;
  const ids = { next: () => `00000000-0000-4000-8000-${String(++n).padStart(12, '0')}` };

  beforeAll(async () => {
    await ensureDatabase(url ?? '');
    pool = createPool(url ?? '');
    await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
    expect(await migrate(pool, silentLogger)).toEqual([
      '001_initial_schema',
      '002_human_approvals',
      '003_sso_federation',
    ]);
    expect(await migrate(pool, silentLogger)).toEqual([]); // idempotente
    const tenants = new pgr.PgTenantRepository(pool);
    await tenants.save(aTenant());
    expect((await tenants.list()).map((t) => t.id)).toEqual(['tnt_a']);
  });
  afterAll(async () => {
    await pool.end();
  });

  it('usuarios con y sin contraseña, buscables por identidad externa', async () => {
    const users = new pgr.PgUserRepository(pool);
    const base = { tenantId: 'tnt_a', status: 'active' as const, roles: ['r'], grants: [] };
    await users.save({ ...base, id: 'u1', email: 'A@x.test', displayName: 'A', passwordHash: 'h' });
    await users.save({ ...base, id: 'u2', email: 'b@x.test', displayName: 'B', externalId: 'iss|sub' });
    expect(await users.findByEmail('tnt_a', 'a@x.test')).toMatchObject({ id: 'u1', passwordHash: 'h' });
    const sso = await users.findByExternalId('tnt_a', 'iss|sub');
    expect(sso).toMatchObject({ id: 'u2', externalId: 'iss|sub' });
    expect(sso).not.toHaveProperty('passwordHash');
    await expect(
      users.save({ ...base, id: 'u3', email: 'c@x.test', displayName: 'C', externalId: 'iss|sub' }),
    ).rejects.toThrow(/duplicate key/);
  });

  it('IdP por tenant y estados SSO de un solo uso', async () => {
    const idps = new pgr.PgIdentityProviderRepository(pool);
    await idps.save(anIdp());
    await idps.save(anIdp({ enforceSso: true }));
    expect(await idps.findByTenant('tnt_a')).toEqual(anIdp({ enforceSso: true }));

    const states = new pgr.PgSsoStateRepository(pool);
    const state = {
      stateHash: 'h1',
      tenantId: 'tnt_a',
      nonce: 'n',
      codeVerifier: 'v',
      authorization: { clientId: 'c', state: 'x' },
      expiresAt: new Date(Date.now() + 60_000),
    };
    await states.save(state);
    expect(await states.consume('h1', new Date())).toEqual(state);
    expect(await states.consume('h1', new Date())).toBeNull();
    await states.save({ ...state, stateHash: 'h2', expiresAt: new Date(Date.now() - 1) });
    expect(await states.consume('h2', new Date())).toBeNull();
    expect(await idps.delete('tnt_a')).toBe(true);
  });

  it('catálogo con aprobación y transiciones compare-and-set', async () => {
    await new pgr.PgUpstreamRepository(pool).save({
      id: 'ups_hr',
      tenantId: 'tnt_a',
      namespace: 'hr',
      displayName: 'HR',
      url: 'http://hr/mcp',
      enabled: true,
      headers: {},
      defaultRiskLevel: 'low',
      riskOverrides: {},
      timeoutMs: 1000,
    });
    const catalog = new pgr.PgToolCatalogRepository(pool);
    await catalog.save(aTool({ requiresApproval: true }));
    expect(await catalog.findByName('tnt_a', 'hr.search_employees')).toMatchObject({
      requiresApproval: true,
    });

    const approvals = new pgr.PgApprovalRepository(pool);
    const now = clock.now();
    const request = {
      id: 'apr_1',
      tenantId: 'tnt_a',
      toolName: 'hr.search_employees',
      argumentsHash: hashToolArguments({ q: 1 }),
      argumentsPreview: { q: 1 },
      requester: { kind: 'user' as const, subject: 'u1', clientId: 'c', displayName: 'A' },
      status: 'pending' as const,
      createdAt: now,
      expiresAt: new Date(now.getTime() + 60_000),
    };
    await approvals.save(request);
    const open = () => approvals.findOpen('tnt_a', 'u1', 'hr.search_employees', request.argumentsHash, now);
    expect((await open())?.id).toBe('apr_1');
    const approved = { ...request, status: 'approved' as const, decidedAt: now, decidedBy: 'u9' };
    expect(await approvals.transition(approved, 'pending')).toBe(true);
    expect(await approvals.transition(approved, 'pending')).toBe(false);
    expect(await approvals.transition({ ...approved, status: 'consumed', consumedAt: now }, 'approved')).toBe(
      true,
    );
    expect(await open()).toBeNull();
    expect(await approvals.list('tnt_a', { status: 'consumed', limit: 5 })).toHaveLength(1);
    expect(await approvals.findById('tnt_a', 'apr_1')).toMatchObject({ decidedBy: 'u9', consumedAt: now });
  });

  it('auditoría encadenada, cabezas por tenant y tabla append-only', async () => {
    const audit = new PostgresAuditLog(pool, clock, ids);
    const draft = {
      action: 'tool.call' as const,
      outcome: 'success' as const,
      actor: { type: 'system' as const, id: 's' },
    };
    const first = await audit.append({ ...draft, tenantId: 'tnt_a' });
    const second = await audit.append({ ...draft, tenantId: 'tnt_a' });
    await audit.append({ ...draft, tenantId: 'tnt_b' });
    expect(first.prevHash).toBe(GENESIS_HASH);
    expect(second.prevHash).toBe(first.hash);
    expect(await audit.head('tnt_a')).toEqual({ tenantId: 'tnt_a', sequence: 2, hash: second.hash });
    expect(await audit.head('tnt_nadie')).toBeNull();
    expect((await audit.listHeads()).map((h) => h.tenantId).sort()).toEqual(['tnt_a', 'tnt_b']);
    await expect(pool.query('DELETE FROM audit_events')).rejects.toThrow(/append-only/);
    await expect(pool.query("UPDATE audit_events SET outcome = 'denied'")).rejects.toThrow(/append-only/);
  });
});

/** Crea la base de pruebas si falta, conectándose a la base de mantenimiento `postgres`. */
async function ensureDatabase(connectionString: string): Promise<void> {
  const target = new URL(connectionString);
  const name = decodeURIComponent(target.pathname.slice(1));
  if (!/^[a-z0-9_]+$/.test(name)) throw new Error(`Nombre de base de pruebas inválido: ${name}`);
  const admin = new URL(connectionString);
  admin.pathname = '/postgres';
  const client = new pg.Client({ connectionString: admin.toString() });
  await client.connect();
  try {
    const { rowCount } = await client.query('SELECT 1 FROM pg_database WHERE datname = $1', [name]);
    if (!rowCount) await client.query(`CREATE DATABASE ${name}`);
  } finally {
    await client.end();
  }
}
