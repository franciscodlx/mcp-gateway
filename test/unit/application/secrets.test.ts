import { randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { SealStoredSecrets } from '../../../src/application/secrets/seal-stored-secrets.js';
import { SecretProtector } from '../../../src/application/secrets/secret-protector.js';
import {
  envPrefixFor,
  parseSecretRef,
  secretSourceOf,
  upstreamHeaderPurpose,
} from '../../../src/domain/secrets/secret-ref.js';
import { ValidationError } from '../../../src/domain/shared/errors.js';
import { MemoryAuditLog } from '../../../src/infrastructure/persistence/memory/memory-audit-log.js';
import * as mem from '../../../src/infrastructure/persistence/memory/memory-repositories.js';
import { AesGcmSealer } from '../../../src/infrastructure/secrets/aes-gcm-sealer.js';
import { CompositeSecretResolver } from '../../../src/infrastructure/secrets/composite-secret-resolver.js';
import { VaultKvClient } from '../../../src/infrastructure/secrets/vault-kv-client.js';
import { anIdp, aTenant, FakeClock, SequentialIds } from '../../support/fixtures.js';

const policy = { vaultTenantRoot: 'secret/mcp-gateway' };
const ctx = { tenantId: 'tnt_a', purpose: 'upstream:u1:header:x-key' };
const key = () => randomBytes(32);

describe('referencias de secretos (dominio)', () => {
  it('distingue vault, env, cifrado y texto plano', () => {
    expect(parseSecretRef('vault:secret/mcp-gateway/tnt_a/hr#api_key')).toEqual({
      kind: 'vault',
      mount: 'secret',
      path: 'mcp-gateway/tnt_a/hr',
      field: 'api_key',
    });
    expect(parseSecretRef('env:MCPGW_SECRET_TNT_A_X')).toEqual({ kind: 'env', name: 'MCPGW_SECRET_TNT_A_X' });
    expect(secretSourceOf('enc:v1:abc:def')).toBe('sealed');
    expect(secretSourceOf('hola')).toBe('plain');
    expect(() => parseSecretRef('vault:sin-campo')).toThrow(ValidationError);
    expect(secretSourceOf('env:minusculas')).toBe('plain');
    expect(envPrefixFor('tnt_acme')).toBe('MCPGW_SECRET_TNT_ACME_');
  });
});

describe('SecretProtector', () => {
  const sealer = new AesGcmSealer(key());
  const protector = new SecretProtector({ sealer, allowPlaintext: false, policy });

  it('cifra valores en claro y acepta referencias del propio tenant', () => {
    expect(secretSourceOf(protector.protect('s3cr3t', ctx))).toBe('sealed');
    expect(protector.protect('vault:secret/mcp-gateway/tnt_a/hr#k', ctx)).toBe(
      'vault:secret/mcp-gateway/tnt_a/hr#k',
    );
    expect(protector.protect('env:MCPGW_SECRET_TNT_A_HR', ctx)).toBe('env:MCPGW_SECRET_TNT_A_HR');
  });

  it('impide apuntar a secretos de otro tenant o del propio gateway', () => {
    for (const ref of [
      'vault:secret/mcp-gateway/tnt_b/hr#k',
      'vault:secret/mcp-gateway/tnt_a/../tnt_b/hr#k',
      'vault:otro/mcp-gateway/tnt_a/hr#k',
      'env:DATABASE_URL',
      'env:MCPGW_SECRET_TNT_B_HR',
      'enc:v1:copiado:de.otro.lado',
    ]) {
      expect(() => protector.protect(ref, ctx), ref).toThrow(ValidationError);
    }
  });

  it('sin llave maestra: texto plano solo si la política lo permite', () => {
    expect(new SecretProtector({ allowPlaintext: true, policy }).protect('x', ctx)).toBe('x');
    expect(() => new SecretProtector({ allowPlaintext: false, policy }).protect('x', ctx)).toThrow(
      /SECRETS_MASTER_KEY/,
    );
    expect(new SecretProtector({ allowPlaintext: false, policy }).canSeal).toBe(false);
  });
});

describe('AesGcmSealer', () => {
  it('descifra solo con la misma llave y el mismo contexto (AAD)', () => {
    const sealer = new AesGcmSealer(key());
    const sealed = sealer.seal('s3cr3t', ctx);
    expect(sealed).not.toContain('s3cr3t');
    const payload = sealed.slice('enc:v1:'.length);
    expect(sealer.unseal(payload, ctx)).toBe('s3cr3t');
    expect(() => sealer.unseal(payload, { ...ctx, tenantId: 'tnt_b' })).toThrow(/descifrar/);
    expect(() => sealer.unseal(payload, { ...ctx, purpose: 'idp:client_secret' })).toThrow(/descifrar/);
    expect(() => new AesGcmSealer(key()).unseal(payload, ctx)).toThrow(/llave desconocida/);
    expect(() => sealer.unseal(`${sealer.keyId}:roto`, ctx)).toThrow(/mal formado/);
  });

  it('rota la llave: la nueva cifra y la anterior sigue descifrando', () => {
    const oldKey = key();
    const before = new AesGcmSealer(oldKey).seal('x', ctx).slice('enc:v1:'.length);
    const rotated = AesGcmSealer.fromBase64(key().toString('base64'), [oldKey.toString('base64')]);
    expect(rotated.unseal(before, ctx)).toBe('x');
    expect(rotated.seal('x', ctx)).toContain(`enc:v1:${rotated.keyId}:`);
    expect(() => new AesGcmSealer(Buffer.alloc(16))).toThrow(/32 bytes/);
  });
});

describe('CompositeSecretResolver', () => {
  const clock = new FakeClock();
  const vaultFetch = vi.fn(() =>
    Promise.resolve(Response.json({ data: { data: { api_key: 'from-vault' } } })),
  );
  const resolver = (overrides: Partial<ConstructorParameters<typeof CompositeSecretResolver>[0]> = {}) =>
    new CompositeSecretResolver({
      policy,
      allowPlaintext: false,
      clock,
      env: { MCPGW_SECRET_TNT_A_HR: 'from-env', DATABASE_URL: 'postgres://secreto' },
      vault: new VaultKvClient({ address: 'http://vault:8200', token: 't', fetchFn: vaultFetch }),
      cacheTtlMs: 60_000,
      ...overrides,
    });

  it('resuelve env y Vault (con caché que expira)', async () => {
    const r = resolver();
    expect(await r.resolve('env:MCPGW_SECRET_TNT_A_HR', ctx)).toBe('from-env');
    const ref = 'vault:secret/mcp-gateway/tnt_a/hr#api_key';
    expect(await r.resolve(ref, ctx)).toBe('from-vault');
    expect(await r.resolve(ref, ctx)).toBe('from-vault');
    expect(vaultFetch).toHaveBeenCalledTimes(1);
    expect(vaultFetch.mock.calls[0]).toEqual([
      'http://vault:8200/v1/secret/data/mcp-gateway/tnt_a/hr',
      expect.objectContaining({ headers: { 'X-Vault-Token': 't' } }),
    ]);
    clock.advance(61_000);
    await r.resolve(ref, ctx);
    expect(vaultFetch).toHaveBeenCalledTimes(2);
  });

  it('vuelve a aplicar el aislamiento por tenant al resolver (defensa en profundidad)', async () => {
    await expect(resolver().resolve('env:DATABASE_URL', ctx)).rejects.toThrow(ValidationError);
    await expect(resolver().resolve('vault:secret/mcp-gateway/tnt_b/hr#api_key', ctx)).rejects.toThrow(
      ValidationError,
    );
  });

  it('falla de forma explícita si falta el backend o el valor', async () => {
    await expect(resolver().resolve('plano', ctx)).rejects.toThrow(/en claro/);
    expect(await resolver({ allowPlaintext: true }).resolve('plano', ctx)).toBe('plano');
    await expect(resolver().resolve('enc:v1:k:a.b.c', ctx)).rejects.toThrow(/SECRETS_MASTER_KEY/);
    await expect(resolver().resolve('env:MCPGW_SECRET_TNT_A_NADA', ctx)).rejects.toThrow(/no definida/);
    const noVault = new CompositeSecretResolver({ policy, allowPlaintext: false, clock });
    await expect(noVault.resolve('vault:secret/mcp-gateway/tnt_a/hr#k', ctx)).rejects.toThrow(/VAULT_ADDR/);
  });

  it('VaultKvClient traduce 404, errores y campos ausentes', async () => {
    const responses = [
      new Response(null, { status: 404 }),
      new Response(null, { status: 403 }),
      Response.json({ data: { data: {} } }),
    ];
    const fetchFn = vi.fn(() => Promise.resolve(responses.shift() ?? new Response(null, { status: 500 })));
    const vault = new VaultKvClient({ address: 'http://v', token: 't', namespace: 'ns', fetchFn });
    await expect(vault.read('secret', 'a', 'k')).rejects.toThrow(/inexistente/);
    await expect(vault.read('secret', 'a', 'k')).rejects.toThrow(/403/);
    await expect(vault.read('secret', 'a', 'k')).rejects.toThrow(/campo/);
    expect(fetchFn.mock.calls[0]).toEqual([
      'http://v/v1/secret/data/a',
      expect.objectContaining({ headers: { 'X-Vault-Token': 't', 'X-Vault-Namespace': 'ns' } }),
    ]);
    const down = new VaultKvClient({
      address: 'http://v',
      token: 't',
      fetchFn: () => Promise.reject(new Error('x')),
    });
    await expect(down.read('secret', 'a', 'k')).rejects.toThrow(/no disponible/);
  });
});

describe('SealStoredSecrets', () => {
  it('cifra en sitio las credenciales heredadas, deja las referencias y es idempotente', async () => {
    const tenants = new mem.MemoryTenantRepository();
    const upstreams = new mem.MemoryUpstreamRepository();
    const identityProviders = new mem.MemoryIdentityProviderRepository();
    const audit = new MemoryAuditLog(new FakeClock(), new SequentialIds());
    const sealer = new AesGcmSealer(key());
    await tenants.save(aTenant());
    await upstreams.save({
      id: 'u1',
      tenantId: 'tnt_a',
      namespace: 'hr',
      displayName: 'HR',
      url: 'http://hr/mcp',
      enabled: true,
      headers: { 'x-key': 'plano', 'x-ref': 'env:MCPGW_SECRET_TNT_A_X' },
      defaultRiskLevel: 'low',
      riskOverrides: {},
      timeoutMs: 1000,
    });
    await identityProviders.save(anIdp({ clientSecret: 'idp-plano' }));
    const useCase = new SealStoredSecrets({ tenants, upstreams, identityProviders, sealer, audit });

    expect(await useCase.execute()).toBe(2);
    expect(await useCase.execute()).toBe(0);
    const headers = (await upstreams.findById('tnt_a', 'u1'))?.headers ?? {};
    expect(headers['x-ref']).toBe('env:MCPGW_SECRET_TNT_A_X');
    expect(
      sealer.unseal((headers['x-key'] ?? '').slice('enc:v1:'.length), {
        tenantId: 'tnt_a',
        purpose: upstreamHeaderPurpose('u1', 'x-key'),
      }),
    ).toBe('plano');
    expect(secretSourceOf((await identityProviders.findByTenant('tnt_a'))?.clientSecret ?? '')).toBe(
      'sealed',
    );
    expect((await audit.query({ tenantId: 'tnt_a', limit: 1 }))[0]).toMatchObject({
      action: 'admin.secrets_sealed',
      metadata: { sealed: 2, keyId: sealer.keyId },
    });
  });
});
