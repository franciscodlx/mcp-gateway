import { beforeEach, describe, expect, it } from 'vitest';
import { PrincipalLoader } from '../../../src/application/auth/principal-loader.js';
import { type OAuthSettings } from '../../../src/application/oauth/oauth-settings.js';
import { OAuthError } from '../../../src/application/oauth/oauth-error.js';
import {
  ExchangeAuthorizationCode,
  RefreshAccessToken,
} from '../../../src/application/oauth/token-grants.js';
import { TokenIssuer } from '../../../src/application/oauth/token-issuer.js';
import { type OAuthClient } from '../../../src/domain/oauth/oauth-client.js';
import { computeS256Challenge } from '../../../src/domain/oauth/pkce.js';
import { JoseAccessTokenService } from '../../../src/infrastructure/crypto/jose-access-token-service.js';
import { NodeSecretGenerator } from '../../../src/infrastructure/crypto/node-secret-generator.js';
import { MemoryAuditLog } from '../../../src/infrastructure/persistence/memory/memory-audit-log.js';
import * as mem from '../../../src/infrastructure/persistence/memory/memory-repositories.js';
import { aTenant, FakeClock, SequentialIds } from '../../support/fixtures.js';

const settings: OAuthSettings = {
  issuer: 'https://gw.test',
  resource: 'https://gw.test/mcp',
  accessTokenTtlSeconds: 600,
  refreshTokenTtlSeconds: 3600,
  authorizationCodeTtlSeconds: 60,
  allowDynamicRegistration: true,
  loginQuota: { capacity: 10, refillPerMinute: 10 },
};

const client: OAuthClient = {
  clientId: 'mcp_client',
  clientName: 'Agente',
  redirectUris: ['http://127.0.0.1/cb'],
  grantTypes: ['authorization_code', 'refresh_token'],
  tokenEndpointAuthMethod: 'none',
  allowedScopes: ['tools:read', 'tools:call'],
  serviceRoles: [],
  createdAt: new Date(),
};

describe('grants de token', () => {
  const verifier = 'v'.repeat(50);
  const ctx = { requestId: 'r1' };
  let clock: FakeClock;
  let secrets: NodeSecretGenerator;
  let codes: mem.MemoryAuthorizationCodeRepository;
  let refreshTokens: mem.MemoryRefreshTokenRepository;
  let audit: MemoryAuditLog;
  let exchange: ExchangeAuthorizationCode;
  let refresh: RefreshAccessToken;

  beforeEach(async () => {
    clock = new FakeClock(new Date());
    secrets = new NodeSecretGenerator();
    codes = new mem.MemoryAuthorizationCodeRepository();
    refreshTokens = new mem.MemoryRefreshTokenRepository();
    audit = new MemoryAuditLog(clock, new SequentialIds());
    const tenants = new mem.MemoryTenantRepository();
    const users = new mem.MemoryUserRepository();
    const clients = new mem.MemoryOAuthClientRepository();
    await tenants.save(aTenant());
    await users.save({
      id: 'usr_1',
      tenantId: 'tnt_a',
      email: 'u@a.test',
      displayName: 'U',
      passwordHash: 'x',
      status: 'active',
      roles: [],
      grants: [],
    });
    await clients.save(client);
    const tokens = await JoseAccessTokenService.create(settings.issuer);
    const issuer = new TokenIssuer({ tokens, refreshTokens, secrets, clock, settings });
    const deps = {
      codes,
      refreshTokens,
      tenants,
      principals: new PrincipalLoader({ tenants, users, clients }),
      issuer,
      secrets,
      ids: new SequentialIds(),
      clock,
      audit,
      settings,
    };
    exchange = new ExchangeAuthorizationCode(deps);
    refresh = new RefreshAccessToken(deps);
  });

  async function issueCode(code = 'the-code') {
    await codes.save({
      codeHash: secrets.hash(code),
      clientId: client.clientId,
      tenantId: 'tnt_a',
      userId: 'usr_1',
      redirectUri: 'http://127.0.0.1/cb',
      codeChallenge: computeS256Challenge(verifier),
      scopes: ['tools:read', 'tools:call'],
      resource: settings.resource,
      expiresAt: new Date(clock.now().getTime() + 60_000),
      familyId: 'fam-1',
    });
    return { client, code, redirectUri: 'http://127.0.0.1/cb', codeVerifier: verifier };
  }

  it('canjea un código válido por access + refresh token', async () => {
    const response = await exchange.execute(await issueCode(), ctx);
    expect(response).toMatchObject({ token_type: 'Bearer', expires_in: 600, scope: 'tools:read tools:call' });
    expect(response.refresh_token).toBeTypeOf('string');
  });

  it('rechaza un code_verifier incorrecto (PKCE)', async () => {
    const input = { ...(await issueCode()), codeVerifier: 'w'.repeat(50) };
    await expect(exchange.execute(input, ctx)).rejects.toMatchObject({ error: 'invalid_grant' });
  });

  it('rechaza códigos expirados', async () => {
    const input = await issueCode();
    clock.advance(61_000);
    await expect(exchange.execute(input, ctx)).rejects.toMatchObject({ error: 'invalid_grant' });
  });

  it('al reutilizar un código revoca los refresh tokens emitidos con él', async () => {
    const input = await issueCode();
    const first = await exchange.execute(input, ctx);
    await expect(exchange.execute(input, ctx)).rejects.toBeInstanceOf(OAuthError);

    const stored = await refreshTokens.findByHash(secrets.hash(first.refresh_token!));
    expect(stored?.revokedAt).toBeDefined();
    expect((await audit.query({ tenantId: 'tnt_a', limit: 1 }))[0]?.action).toBe('oauth.code_reuse_detected');
  });

  it('rota el refresh token y detecta su reutilización revocando la familia', async () => {
    const first = await exchange.execute(await issueCode(), ctx);
    const second = await refresh.execute({ client, refreshToken: first.refresh_token! }, ctx);
    expect(second.refresh_token).not.toBe(first.refresh_token);

    await expect(refresh.execute({ client, refreshToken: first.refresh_token! }, ctx)).rejects.toMatchObject({
      error: 'invalid_grant',
    });
    await expect(refresh.execute({ client, refreshToken: second.refresh_token! }, ctx)).rejects.toMatchObject(
      {
        error: 'invalid_grant',
      },
    );
  });

  it('permite reducir scopes al refrescar pero no ampliarlos', async () => {
    const first = await exchange.execute(await issueCode(), ctx);
    const narrowed = await refresh.execute(
      { client, refreshToken: first.refresh_token!, scope: 'tools:read' },
      ctx,
    );
    expect(narrowed.scope).toBe('tools:read');
    await expect(
      refresh.execute({ client, refreshToken: narrowed.refresh_token!, scope: 'tools:read audit:read' }, ctx),
    ).rejects.toMatchObject({ error: 'invalid_scope' });
  });
});
