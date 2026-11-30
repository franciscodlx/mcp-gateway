import { Redis } from 'ioredis';
import { ManageApprovals } from '../application/approvals/manage-approvals.js';
import { AuditAnchoring } from '../application/audit/audit-anchoring.js';
import { AuditQueries } from '../application/audit/audit-queries.js';
import { ManageAccess } from '../application/admin/manage-access.js';
import { ManageCatalog } from '../application/admin/manage-catalog.js';
import { ManageIdentityProvider } from '../application/admin/manage-identity-provider.js';
import { AuthenticateUser } from '../application/auth/authenticate-user.js';
import { CompleteSsoLogin, StartSsoLogin } from '../application/auth/sso-login.js';
import { SealStoredSecrets } from '../application/secrets/seal-stored-secrets.js';
import { SecretProtector } from '../application/secrets/secret-protector.js';
import { AuthorizationCodeIssuer } from '../application/oauth/authorization-code-issuer.js';
import { PrincipalLoader } from '../application/auth/principal-loader.js';
import { ResolvePrincipal } from '../application/auth/resolve-principal.js';
import { SyncUpstreamCatalog } from '../application/catalog/sync-upstream-catalog.js';
import { CompleteAuthorization, ValidateAuthorizationRequest } from '../application/oauth/authorize.js';
import { ClientAuthenticator } from '../application/oauth/client-authenticator.js';
import { type OAuthSettings } from '../application/oauth/oauth-settings.js';
import { RegisterClient } from '../application/oauth/register-client.js';
import { RevokeToken } from '../application/oauth/revoke-token.js';
import {
  ClientCredentialsGrant,
  ExchangeAuthorizationCode,
  RefreshAccessToken,
} from '../application/oauth/token-grants.js';
import { TokenIssuer } from '../application/oauth/token-issuer.js';
import { type AuditLog } from '../application/ports/audit-log.js';
import { type RateLimiter } from '../application/ports/rate-limiter.js';
import { type AnchorSink } from '../application/ports/checkpoints.js';
import {
  type ApprovalRepository,
  type AuthorizationCodeRepository,
  type IdentityProviderRepository,
  type SsoStateRepository,
  type OAuthClientRepository,
  type RefreshTokenRepository,
  type RoleRepository,
  type TenantRepository,
  type ToolCatalogRepository,
  type UpstreamRepository,
  type UserRepository,
} from '../application/ports/repositories.js';
import { type HealthCheck, type Logger } from '../application/ports/system.js';
import { InvokeTool } from '../application/tools/invoke-tool.js';
import { ListAuthorizedTools } from '../application/tools/list-authorized-tools.js';
import { FileAnchorSink, WebhookAnchorSink } from '../infrastructure/anchoring/anchor-sinks.js';
import { JoseAccessTokenService } from '../infrastructure/crypto/jose-access-token-service.js';
import { JoseCheckpointSigner } from '../infrastructure/crypto/jose-checkpoint-signer.js';
import { NodeSecretGenerator } from '../infrastructure/crypto/node-secret-generator.js';
import { ScryptPasswordHasher } from '../infrastructure/crypto/scrypt-password-hasher.js';
import { loadSigningKeys } from '../infrastructure/crypto/signing-keys.js';
import { createPino, PinoLogger } from '../infrastructure/logging/pino-logger.js';
import { McpUpstreamInvoker } from '../infrastructure/mcp/mcp-upstream-invoker.js';
import { HttpOidcClient } from '../infrastructure/oidc/http-oidc-client.js';
import { AesGcmSealer } from '../infrastructure/secrets/aes-gcm-sealer.js';
import { CompositeSecretResolver } from '../infrastructure/secrets/composite-secret-resolver.js';
import { VaultHealthCheck, VaultKvClient } from '../infrastructure/secrets/vault-kv-client.js';
import { MemoryAuditLog } from '../infrastructure/persistence/memory/memory-audit-log.js';
import * as mem from '../infrastructure/persistence/memory/memory-repositories.js';
import { createPool, migrate, PostgresHealthCheck } from '../infrastructure/persistence/postgres/database.js';
import { PostgresAuditLog } from '../infrastructure/persistence/postgres/postgres-audit-log.js';
import * as pgr from '../infrastructure/persistence/postgres/postgres-repositories.js';
import { MemoryRateLimiter } from '../infrastructure/rate-limit/memory-rate-limiter.js';
import { RedisHealthCheck } from '../infrastructure/rate-limit/redis-health-check.js';
import { RedisRateLimiter } from '../infrastructure/rate-limit/redis-rate-limiter.js';
import { SystemClock, UuidGenerator } from '../infrastructure/system/system.js';
import { type HttpDependencies } from '../presentation/http/dependencies.js';
import { type AppConfig } from './config.js';

export const SERVER_INFO = { name: 'mcp-gateway', version: '0.4.0' } as const;

export interface Repositories {
  tenants: TenantRepository;
  users: UserRepository;
  roles: RoleRepository;
  clients: OAuthClientRepository;
  codes: AuthorizationCodeRepository;
  refreshTokens: RefreshTokenRepository;
  upstreams: UpstreamRepository;
  catalog: ToolCatalogRepository;
  approvals: ApprovalRepository;
  identityProviders: IdentityProviderRepository;
  ssoStates: SsoStateRepository;
  audit: AuditLog;
}

export interface Container {
  readonly config: AppConfig;
  readonly logger: Logger;
  readonly repos: Repositories;
  readonly http: HttpDependencies;
  readonly passwords: ScryptPasswordHasher;
  readonly secrets: NodeSecretGenerator;
  readonly sync: SyncUpstreamCatalog;
  readonly anchoring: AuditAnchoring;
  /** Cifra credenciales heredadas en claro (solo si hay llave maestra). */
  readonly sealSecrets?: SealStoredSecrets;
  close(): Promise<void>;
}

/**
 * Raíz de composición: el único lugar que conoce las implementaciones concretas.
 * Elegir memoria/Postgres o memoria/Redis es una decisión de configuración, no de código.
 */
export async function buildContainer(
  config: AppConfig,
  overrides: { logger?: Logger } = {},
): Promise<Container> {
  const logger = overrides.logger ?? new PinoLogger(createPino(config.LOG_LEVEL, config.LOG_PRETTY));
  const clock = new SystemClock();
  const ids = new UuidGenerator();
  const secrets = new NodeSecretGenerator();
  const passwords = new ScryptPasswordHasher();
  const closers: (() => Promise<unknown>)[] = [];
  const healthChecks: HealthCheck[] = [];

  // --- Persistencia ---------------------------------------------------------------
  let repos: Repositories;
  if (config.STORAGE_DRIVER === 'postgres') {
    const pool = createPool(required(config.DATABASE_URL, 'DATABASE_URL'));
    closers.push(() => pool.end());
    healthChecks.push(new PostgresHealthCheck(pool));
    await migrate(pool, logger);
    repos = {
      tenants: new pgr.PgTenantRepository(pool),
      users: new pgr.PgUserRepository(pool),
      roles: new pgr.PgRoleRepository(pool),
      clients: new pgr.PgOAuthClientRepository(pool),
      codes: new pgr.PgAuthorizationCodeRepository(pool),
      refreshTokens: new pgr.PgRefreshTokenRepository(pool),
      upstreams: new pgr.PgUpstreamRepository(pool),
      catalog: new pgr.PgToolCatalogRepository(pool),
      approvals: new pgr.PgApprovalRepository(pool),
      identityProviders: new pgr.PgIdentityProviderRepository(pool),
      ssoStates: new pgr.PgSsoStateRepository(pool),
      audit: new PostgresAuditLog(pool, clock, ids),
    };
  } else {
    repos = {
      tenants: new mem.MemoryTenantRepository(),
      users: new mem.MemoryUserRepository(),
      roles: new mem.MemoryRoleRepository(),
      clients: new mem.MemoryOAuthClientRepository(),
      codes: new mem.MemoryAuthorizationCodeRepository(),
      refreshTokens: new mem.MemoryRefreshTokenRepository(),
      upstreams: new mem.MemoryUpstreamRepository(),
      catalog: new mem.MemoryToolCatalogRepository(),
      approvals: new mem.MemoryApprovalRepository(),
      identityProviders: new mem.MemoryIdentityProviderRepository(),
      ssoStates: new mem.MemorySsoStateRepository(),
      audit: new MemoryAuditLog(clock, ids),
    };
  }

  // --- Rate limiting --------------------------------------------------------------
  let rateLimiter: RateLimiter;
  if (config.RATE_LIMIT_DRIVER === 'redis') {
    const redis = new Redis(required(config.REDIS_URL, 'REDIS_URL'), {
      maxRetriesPerRequest: 2,
      enableOfflineQueue: false,
      lazyConnect: true,
    });
    await redis.connect();
    closers.push(() => redis.quit());
    healthChecks.push(new RedisHealthCheck(redis));
    rateLimiter = new RedisRateLimiter(redis);
  } else {
    rateLimiter = new MemoryRateLimiter(clock);
  }

  // --- Seguridad y upstreams ------------------------------------------------------
  const signingKeys = await loadSigningKeys(config.jwtPrivateKeyPem);
  const tokens = new JoseAccessTokenService(config.issuer, signingKeys);
  if (!config.jwtPrivateKeyPem) {
    logger.warn('Usando clave de firma efímera: los tokens se invalidan al reiniciar (solo desarrollo).');
  }
  // --- Secretos -------------------------------------------------------------------
  const sealer = config.secretsMasterKey
    ? AesGcmSealer.fromBase64(
        config.secretsMasterKey,
        (config.SECRETS_PREVIOUS_MASTER_KEYS ?? '').split(',').filter(Boolean),
      )
    : undefined;
  const vault =
    config.VAULT_ADDR && config.vaultToken
      ? new VaultKvClient({
          address: config.VAULT_ADDR,
          token: config.vaultToken,
          ...(config.VAULT_NAMESPACE ? { namespace: config.VAULT_NAMESPACE } : {}),
        })
      : undefined;
  if (vault && config.VAULT_ADDR) healthChecks.push(new VaultHealthCheck(config.VAULT_ADDR));
  const secretPolicy = { vaultTenantRoot: config.VAULT_TENANT_ROOT };
  const secretResolver = new CompositeSecretResolver({
    policy: secretPolicy,
    allowPlaintext: config.allowPlaintextSecrets,
    clock,
    cacheTtlMs: config.SECRETS_CACHE_TTL_SECONDS * 1000,
    ...(sealer ? { sealer } : {}),
    ...(vault ? { vault } : {}),
  });
  const secretProtector = new SecretProtector({
    allowPlaintext: config.allowPlaintextSecrets,
    policy: secretPolicy,
    ...(sealer ? { sealer } : {}),
  });
  if (!sealer && !config.allowPlaintextSecrets) {
    logger.warn(
      'Sin SECRETS_MASTER_KEY: las credenciales nuevas solo se aceptan como referencias vault:/env:.',
    );
  }

  const invoker = new McpUpstreamInvoker(logger, SERVER_INFO, secretResolver);
  closers.push(() => invoker.close());

  const settings: OAuthSettings = {
    issuer: config.issuer,
    resource: config.resource,
    accessTokenTtlSeconds: config.ACCESS_TOKEN_TTL_SECONDS,
    refreshTokenTtlSeconds: config.REFRESH_TOKEN_TTL_SECONDS,
    authorizationCodeTtlSeconds: config.AUTH_CODE_TTL_SECONDS,
    allowDynamicRegistration: config.ALLOW_DYNAMIC_CLIENT_REGISTRATION,
    loginQuota: {
      capacity: config.LOGIN_ATTEMPTS_BURST,
      refillPerMinute: Math.max(1, Math.floor(config.LOGIN_ATTEMPTS_BURST / 2)),
    },
  };

  // --- Casos de uso ---------------------------------------------------------------
  const { audit } = repos;
  const principals = new PrincipalLoader(repos);
  const validateAuthorization = new ValidateAuthorizationRequest({ clients: repos.clients, settings });
  const authenticate = new AuthenticateUser({ ...repos, passwords, rateLimiter, audit, settings });
  const issuer = new TokenIssuer({ tokens, refreshTokens: repos.refreshTokens, secrets, clock, settings });
  const oidc = new HttpOidcClient({ secrets: secretResolver });
  const codeIssuer = new AuthorizationCodeIssuer({ codes: repos.codes, secrets, ids, clock, settings });
  const ssoDeps = { ...repos, validate: validateAuthorization, secrets, clock, settings };
  const grantDeps = { ...repos, principals, issuer, secrets, ids, clock, audit, settings };
  const sync = new SyncUpstreamCatalog({ ...repos, invoker, audit });
  const anchorSink = buildAnchorSink(config);
  const anchoring = new AuditAnchoring({
    audit,
    signer: new JoseCheckpointSigner(config.issuer, signingKeys),
    clock,
    logger,
    ...(anchorSink ? { sink: anchorSink } : {}),
  });

  const http: HttpDependencies = {
    settings,
    serverInfo: SERVER_INFO,
    logger,
    healthChecks,
    rateLimiter,
    tokens,
    trustProxy: config.TRUST_PROXY,
    corsAllowedOrigins: config.CORS_ALLOWED_ORIGINS,
    ...(config.SEED_DEMO ? { demoHint: DEMO_HINT } : {}),
    useCases: {
      resolvePrincipal: new ResolvePrincipal({ tokens, principals }),
      registerClient: new RegisterClient({ clients: repos.clients, secrets, ids, clock, audit, settings }),
      validateAuthorization,
      completeAuthorization: new CompleteAuthorization({
        validate: validateAuthorization,
        authenticate,
        codeIssuer,
      }),
      startSso: new StartSsoLogin(ssoDeps),
      completeSso: new CompleteSsoLogin({ ...ssoDeps, oidc, codeIssuer, ids, audit }),
      manageIdentityProvider: new ManageIdentityProvider({ ...repos, oidc, audit, secretProtector }),
      clientAuthenticator: new ClientAuthenticator({ clients: repos.clients, secrets }),
      exchangeCode: new ExchangeAuthorizationCode(grantDeps),
      refreshToken: new RefreshAccessToken(grantDeps),
      clientCredentials: new ClientCredentialsGrant(grantDeps),
      revokeToken: new RevokeToken({ refreshTokens: repos.refreshTokens, secrets, clock, audit }),
      listTools: new ListAuthorizedTools({ ...repos, audit }),
      invokeTool: new InvokeTool({
        ...repos,
        rateLimiter,
        invoker,
        audit,
        clock,
        ids,
        logger,
        approvalTtlSeconds: config.APPROVAL_TTL_SECONDS,
      }),
      manageApprovals: new ManageApprovals({ approvals: repos.approvals, audit, clock }),
      manageAccess: new ManageAccess({ ...repos, audit }),
      manageCatalog: new ManageCatalog({ ...repos, sync, ids, audit, secretProtector }),
      auditQueries: new AuditQueries({ audit }),
      auditAnchoring: anchoring,
    },
  };

  return {
    config,
    logger,
    repos,
    http,
    passwords,
    secrets,
    sync,
    anchoring,
    ...(sealer ? { sealSecrets: new SealStoredSecrets({ ...repos, sealer, audit }) } : {}),
    async close() {
      for (const close of closers.reverse()) await close().catch(() => undefined);
    },
  };
}

function buildAnchorSink(config: AppConfig): AnchorSink | undefined {
  switch (config.AUDIT_ANCHOR_SINK) {
    case 'file':
      return new FileAnchorSink(config.AUDIT_ANCHOR_FILE);
    case 'webhook':
      return new WebhookAnchorSink(required(config.AUDIT_ANCHOR_WEBHOOK_URL, 'AUDIT_ANCHOR_WEBHOOK_URL'), {
        ...(config.AUDIT_ANCHOR_WEBHOOK_TOKEN ? { token: config.AUDIT_ANCHOR_WEBHOOK_TOKEN } : {}),
      });
    case 'none':
      return undefined;
  }
}

function required(value: string | undefined, name: string): string {
  if (!value) throw new Error(`${name} es requerido.`);
  return value;
}

const DEMO_HINT = `<strong>Entorno demo</strong> · contraseña <code>Passw0rd!</code><br>
<code>acme</code>: alice@acme.test (admin), bob@acme.test (analista), carol@acme.test (pagos), olga@acme.test (aprobadora)<br>
SSO (<code>acme</code> → «Entrar con SSO»): nina@acme.test (alta automática), olga@acme.test<br>
<code>globex</code>: eve@globex.test (admin), frank@globex.test (lector)`;
