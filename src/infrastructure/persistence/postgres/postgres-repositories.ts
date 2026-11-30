import {
  type ApprovalRepository,
  type AuthorizationCodeRepository,
  type ConsumeCodeResult,
  type IdentityProviderRepository,
  type SsoState,
  type SsoStateRepository,
  type OAuthClientRepository,
  type RefreshTokenRepository,
  type RoleRepository,
  type TenantRepository,
  type ToolCatalogRepository,
  type UpstreamRepository,
  type UserRepository,
} from '../../../application/ports/repositories.js';
import { type Role, type ToolGrant } from '../../../domain/access/role.js';
import {
  type ApprovalRequest,
  type ApprovalRequester,
  type ApprovalStatus,
} from '../../../domain/approval/approval-request.js';
import { type Scope } from '../../../domain/access/scopes.js';
import { type RiskLevel, type ToolDefinition } from '../../../domain/catalog/tool.js';
import { type Upstream } from '../../../domain/catalog/upstream.js';
import { type IdentityProvider } from '../../../domain/identity/identity-provider.js';
import { normalizeEmail, type User, type UserStatus } from '../../../domain/identity/user.js';
import { type AuthorizationParams } from '../../../application/oauth/authorize.js';
import { type AuthorizationCode, type RefreshToken } from '../../../domain/oauth/grants.js';
import {
  type ClientAuthMethod,
  type GrantType,
  type OAuthClient,
} from '../../../domain/oauth/oauth-client.js';
import { type Tenant, type TenantQuotas, type TenantStatus } from '../../../domain/tenancy/tenant.js';
import { type PrincipalKind } from '../../../domain/access/principal.js';
import { type Pool, withTransaction } from './database.js';

type Row = Record<string, unknown>;

/* --- helpers de mapeo -------------------------------------------------------- */
const str = (v: unknown) => v as string;
const optStr = (v: unknown) => (v === null || v === undefined ? undefined : (v as string));
const optDate = (v: unknown) => (v === null || v === undefined ? undefined : (v as Date));
const withOpt = <K extends string, V>(key: K, value: V | undefined) =>
  (value === undefined ? {} : { [key]: value }) as Partial<Record<K, V>>;

async function one(pool: Pool, sql: string, params: unknown[]): Promise<Row | null> {
  const { rows } = await pool.query<Row>(sql, params);
  return rows[0] ?? null;
}

/* --- Tenants ----------------------------------------------------------------- */
const toTenant = (r: Row): Tenant => ({
  id: str(r['id']),
  slug: str(r['slug']),
  name: str(r['name']),
  status: r['status'] as TenantStatus,
  quotas: r['quotas'] as TenantQuotas,
  createdAt: r['created_at'] as Date,
});

export class PgTenantRepository implements TenantRepository {
  constructor(private readonly pool: Pool) {}
  async list() {
    const { rows } = await this.pool.query<Row>('SELECT * FROM tenants ORDER BY slug');
    return rows.map(toTenant);
  }
  async findById(id: string) {
    const row = await one(this.pool, 'SELECT * FROM tenants WHERE id = $1', [id]);
    return row && toTenant(row);
  }
  async findBySlug(slug: string) {
    const row = await one(this.pool, 'SELECT * FROM tenants WHERE slug = $1', [slug]);
    return row && toTenant(row);
  }
  async save(t: Tenant) {
    await this.pool.query(
      `INSERT INTO tenants (id, slug, name, status, quotas, created_at) VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (id) DO UPDATE SET slug = EXCLUDED.slug, name = EXCLUDED.name, status = EXCLUDED.status, quotas = EXCLUDED.quotas`,
      [t.id, t.slug, t.name, t.status, JSON.stringify(t.quotas), t.createdAt],
    );
  }
}

/* --- Users ------------------------------------------------------------------- */
const toUser = (r: Row): User => ({
  id: str(r['id']),
  tenantId: str(r['tenant_id']),
  email: str(r['email']),
  displayName: str(r['display_name']),
  ...withOpt('passwordHash', optStr(r['password_hash'])),
  ...withOpt('externalId', optStr(r['external_id'])),
  status: r['status'] as UserStatus,
  roles: r['roles'] as string[],
  grants: r['grants'] as ToolGrant[],
});

export class PgUserRepository implements UserRepository {
  constructor(private readonly pool: Pool) {}
  async findById(tenantId: string, userId: string) {
    const row = await one(this.pool, 'SELECT * FROM users WHERE tenant_id = $1 AND id = $2', [
      tenantId,
      userId,
    ]);
    return row && toUser(row);
  }
  async findByEmail(tenantId: string, email: string) {
    const row = await one(this.pool, 'SELECT * FROM users WHERE tenant_id = $1 AND email = $2', [
      tenantId,
      normalizeEmail(email),
    ]);
    return row && toUser(row);
  }
  async findByExternalId(tenantId: string, externalId: string) {
    const row = await one(this.pool, 'SELECT * FROM users WHERE tenant_id = $1 AND external_id = $2', [
      tenantId,
      externalId,
    ]);
    return row && toUser(row);
  }
  async list(tenantId: string) {
    const { rows } = await this.pool.query<Row>('SELECT * FROM users WHERE tenant_id = $1 ORDER BY email', [
      tenantId,
    ]);
    return rows.map(toUser);
  }
  async save(u: User) {
    await this.pool.query(
      `INSERT INTO users (tenant_id, id, email, display_name, password_hash, status, roles, grants, external_id)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       ON CONFLICT (tenant_id, id) DO UPDATE SET email = EXCLUDED.email, display_name = EXCLUDED.display_name,
         password_hash = EXCLUDED.password_hash, status = EXCLUDED.status, roles = EXCLUDED.roles,
         grants = EXCLUDED.grants, external_id = EXCLUDED.external_id`,
      [
        u.tenantId,
        u.id,
        normalizeEmail(u.email),
        u.displayName,
        u.passwordHash ?? null,
        u.status,
        u.roles,
        JSON.stringify(u.grants),
        u.externalId ?? null,
      ],
    );
  }
  async updateAccess(tenantId: string, userId: string, access: { roles: string[]; grants: ToolGrant[] }) {
    const result = await this.pool.query(
      'UPDATE users SET roles = $3, grants = $4 WHERE tenant_id = $1 AND id = $2',
      [tenantId, userId, access.roles, JSON.stringify(access.grants)],
    );
    return (result.rowCount ?? 0) > 0;
  }
}

/* --- Roles ------------------------------------------------------------------- */
const toRole = (r: Row): Role => ({
  tenantId: str(r['tenant_id']),
  name: str(r['name']),
  description: str(r['description']),
  grants: r['grants'] as ToolGrant[],
});

export class PgRoleRepository implements RoleRepository {
  constructor(private readonly pool: Pool) {}
  async list(tenantId: string) {
    const { rows } = await this.pool.query<Row>('SELECT * FROM roles WHERE tenant_id = $1 ORDER BY name', [
      tenantId,
    ]);
    return rows.map(toRole);
  }
  async findByNames(tenantId: string, names: readonly string[]) {
    if (names.length === 0) return [];
    const { rows } = await this.pool.query<Row>(
      'SELECT * FROM roles WHERE tenant_id = $1 AND name = ANY($2)',
      [tenantId, names],
    );
    return rows.map(toRole);
  }
  async save(role: Role) {
    await this.pool.query(
      `INSERT INTO roles (tenant_id, name, description, grants) VALUES ($1,$2,$3,$4)
       ON CONFLICT (tenant_id, name) DO UPDATE SET description = EXCLUDED.description, grants = EXCLUDED.grants`,
      [role.tenantId, role.name, role.description, JSON.stringify(role.grants)],
    );
  }
}

/* --- OAuth clients ----------------------------------------------------------- */
const toClient = (r: Row): OAuthClient => ({
  clientId: str(r['client_id']),
  clientName: str(r['client_name']),
  redirectUris: r['redirect_uris'] as string[],
  grantTypes: r['grant_types'] as GrantType[],
  tokenEndpointAuthMethod: r['auth_method'] as ClientAuthMethod,
  ...withOpt('clientSecretHash', optStr(r['secret_hash'])),
  allowedScopes: r['allowed_scopes'] as Scope[],
  ...withOpt('tenantId', optStr(r['tenant_id'])),
  serviceRoles: r['service_roles'] as string[],
  createdAt: r['created_at'] as Date,
});

export class PgOAuthClientRepository implements OAuthClientRepository {
  constructor(private readonly pool: Pool) {}
  async findById(clientId: string) {
    const row = await one(this.pool, 'SELECT * FROM oauth_clients WHERE client_id = $1', [clientId]);
    return row && toClient(row);
  }
  async save(c: OAuthClient) {
    await this.pool.query(
      `INSERT INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, auth_method, secret_hash,
         allowed_scopes, tenant_id, service_roles, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       ON CONFLICT (client_id) DO UPDATE SET client_name = EXCLUDED.client_name, redirect_uris = EXCLUDED.redirect_uris,
         grant_types = EXCLUDED.grant_types, auth_method = EXCLUDED.auth_method, secret_hash = EXCLUDED.secret_hash,
         allowed_scopes = EXCLUDED.allowed_scopes, tenant_id = EXCLUDED.tenant_id, service_roles = EXCLUDED.service_roles`,
      [
        c.clientId,
        c.clientName,
        c.redirectUris,
        c.grantTypes,
        c.tokenEndpointAuthMethod,
        c.clientSecretHash ?? null,
        c.allowedScopes,
        c.tenantId ?? null,
        c.serviceRoles,
        c.createdAt,
      ],
    );
  }
}

/* --- Authorization codes ----------------------------------------------------- */
const toCode = (r: Row): AuthorizationCode => ({
  codeHash: str(r['code_hash']),
  clientId: str(r['client_id']),
  tenantId: str(r['tenant_id']),
  userId: str(r['user_id']),
  redirectUri: str(r['redirect_uri']),
  codeChallenge: str(r['code_challenge']),
  scopes: r['scopes'] as Scope[],
  resource: str(r['resource']),
  expiresAt: r['expires_at'] as Date,
  ...withOpt('consumedAt', optDate(r['consumed_at'])),
  familyId: str(r['family_id']),
});

export class PgAuthorizationCodeRepository implements AuthorizationCodeRepository {
  constructor(private readonly pool: Pool) {}
  async save(c: AuthorizationCode) {
    await this.pool.query(
      `INSERT INTO authorization_codes (code_hash, client_id, tenant_id, user_id, redirect_uri, code_challenge, scopes,
         resource, expires_at, family_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [
        c.codeHash,
        c.clientId,
        c.tenantId,
        c.userId,
        c.redirectUri,
        c.codeChallenge,
        c.scopes,
        c.resource,
        c.expiresAt,
        c.familyId,
      ],
    );
  }
  async consume(codeHash: string, at: Date): Promise<ConsumeCodeResult | null> {
    const updated = await one(
      this.pool,
      'UPDATE authorization_codes SET consumed_at = $2 WHERE code_hash = $1 AND consumed_at IS NULL RETURNING *',
      [codeHash, at],
    );
    if (updated) return { code: toCode(updated), alreadyConsumed: false };
    const existing = await one(this.pool, 'SELECT * FROM authorization_codes WHERE code_hash = $1', [
      codeHash,
    ]);
    return existing ? { code: toCode(existing), alreadyConsumed: true } : null;
  }
}

/* --- Refresh tokens ---------------------------------------------------------- */
const toRefresh = (r: Row): RefreshToken => ({
  tokenHash: str(r['token_hash']),
  familyId: str(r['family_id']),
  clientId: str(r['client_id']),
  tenantId: str(r['tenant_id']),
  subject: str(r['subject']),
  subjectKind: r['subject_kind'] as PrincipalKind,
  scopes: r['scopes'] as Scope[],
  resource: str(r['resource']),
  createdAt: r['created_at'] as Date,
  expiresAt: r['expires_at'] as Date,
  ...withOpt('rotatedAt', optDate(r['rotated_at'])),
  ...withOpt('revokedAt', optDate(r['revoked_at'])),
});

export class PgRefreshTokenRepository implements RefreshTokenRepository {
  constructor(private readonly pool: Pool) {}
  async save(t: RefreshToken) {
    await this.pool.query(
      `INSERT INTO refresh_tokens (token_hash, family_id, client_id, tenant_id, subject, subject_kind, scopes, resource,
         created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [
        t.tokenHash,
        t.familyId,
        t.clientId,
        t.tenantId,
        t.subject,
        t.subjectKind,
        t.scopes,
        t.resource,
        t.createdAt,
        t.expiresAt,
      ],
    );
  }
  async findByHash(tokenHash: string) {
    const row = await one(this.pool, 'SELECT * FROM refresh_tokens WHERE token_hash = $1', [tokenHash]);
    return row && toRefresh(row);
  }
  async markRotated(tokenHash: string, at: Date) {
    const result = await this.pool.query(
      'UPDATE refresh_tokens SET rotated_at = $2 WHERE token_hash = $1 AND rotated_at IS NULL AND revoked_at IS NULL',
      [tokenHash, at],
    );
    return result.rowCount === 1;
  }
  async revokeFamily(familyId: string, at: Date) {
    const result = await this.pool.query(
      'UPDATE refresh_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL',
      [familyId, at],
    );
    return result.rowCount ?? 0;
  }
}

/* --- Upstreams --------------------------------------------------------------- */
const toUpstream = (r: Row): Upstream => ({
  id: str(r['id']),
  tenantId: str(r['tenant_id']),
  namespace: str(r['namespace']),
  displayName: str(r['display_name']),
  url: str(r['url']),
  enabled: r['enabled'] as boolean,
  headers: r['headers'] as Record<string, string>,
  defaultRiskLevel: r['default_risk_level'] as RiskLevel,
  riskOverrides: r['risk_overrides'] as Record<string, RiskLevel>,
  timeoutMs: r['timeout_ms'] as number,
});

export class PgUpstreamRepository implements UpstreamRepository {
  constructor(private readonly pool: Pool) {}
  async list(tenantId: string) {
    const { rows } = await this.pool.query<Row>(
      'SELECT * FROM upstreams WHERE tenant_id = $1 ORDER BY namespace',
      [tenantId],
    );
    return rows.map(toUpstream);
  }
  async findById(tenantId: string, upstreamId: string) {
    const row = await one(this.pool, 'SELECT * FROM upstreams WHERE tenant_id = $1 AND id = $2', [
      tenantId,
      upstreamId,
    ]);
    return row && toUpstream(row);
  }
  async findByNamespace(tenantId: string, namespace: string) {
    const row = await one(this.pool, 'SELECT * FROM upstreams WHERE tenant_id = $1 AND namespace = $2', [
      tenantId,
      namespace,
    ]);
    return row && toUpstream(row);
  }
  async save(u: Upstream) {
    await this.pool.query(
      `INSERT INTO upstreams (id, tenant_id, namespace, display_name, url, enabled, headers, default_risk_level,
         risk_overrides, timeout_ms) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       ON CONFLICT (id) DO UPDATE SET display_name = EXCLUDED.display_name, url = EXCLUDED.url, enabled = EXCLUDED.enabled,
         headers = EXCLUDED.headers, default_risk_level = EXCLUDED.default_risk_level,
         risk_overrides = EXCLUDED.risk_overrides, timeout_ms = EXCLUDED.timeout_ms`,
      [
        u.id,
        u.tenantId,
        u.namespace,
        u.displayName,
        u.url,
        u.enabled,
        JSON.stringify(u.headers),
        u.defaultRiskLevel,
        JSON.stringify(u.riskOverrides),
        u.timeoutMs,
      ],
    );
  }
}

/* --- Tool catalog ------------------------------------------------------------ */
const toTool = (r: Row): ToolDefinition => ({
  tenantId: str(r['tenant_id']),
  upstreamId: str(r['upstream_id']),
  name: str(r['name']),
  remoteName: str(r['remote_name']),
  ...withOpt('title', optStr(r['title'])),
  description: str(r['description']),
  inputSchema: r['input_schema'] as Record<string, unknown>,
  riskLevel: r['risk_level'] as RiskLevel,
  enabled: r['enabled'] as boolean,
  requiresApproval: r['requires_approval'] as boolean,
});

const UPSERT_TOOL = `INSERT INTO tools (tenant_id, name, upstream_id, remote_name, title, description, input_schema,
    risk_level, enabled, requires_approval)
  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
  ON CONFLICT (tenant_id, name) DO UPDATE SET upstream_id = EXCLUDED.upstream_id, remote_name = EXCLUDED.remote_name,
    title = EXCLUDED.title, description = EXCLUDED.description, input_schema = EXCLUDED.input_schema,
    risk_level = EXCLUDED.risk_level, enabled = EXCLUDED.enabled, requires_approval = EXCLUDED.requires_approval`;

const toolParams = (t: ToolDefinition) => [
  t.tenantId,
  t.name,
  t.upstreamId,
  t.remoteName,
  t.title ?? null,
  t.description,
  JSON.stringify(t.inputSchema),
  t.riskLevel,
  t.enabled,
  t.requiresApproval,
];

export class PgToolCatalogRepository implements ToolCatalogRepository {
  constructor(private readonly pool: Pool) {}
  async list(tenantId: string) {
    const { rows } = await this.pool.query<Row>('SELECT * FROM tools WHERE tenant_id = $1 ORDER BY name', [
      tenantId,
    ]);
    return rows.map(toTool);
  }
  async findByName(tenantId: string, name: string) {
    const row = await one(this.pool, 'SELECT * FROM tools WHERE tenant_id = $1 AND name = $2', [
      tenantId,
      name,
    ]);
    return row && toTool(row);
  }
  async replaceForUpstream(tenantId: string, upstreamId: string, tools: readonly ToolDefinition[]) {
    await withTransaction(this.pool, async (client) => {
      await client.query('DELETE FROM tools WHERE tenant_id = $1 AND upstream_id = $2', [
        tenantId,
        upstreamId,
      ]);
      for (const tool of tools) await client.query(UPSERT_TOOL, toolParams(tool));
    });
  }
  async save(tool: ToolDefinition) {
    await this.pool.query(UPSERT_TOOL, toolParams(tool));
  }
}

/* --- Approval requests ------------------------------------------------------- */
const toApproval = (r: Row): ApprovalRequest => ({
  id: str(r['id']),
  tenantId: str(r['tenant_id']),
  toolName: str(r['tool_name']),
  argumentsHash: str(r['arguments_hash']),
  argumentsPreview: r['arguments_preview'] as Record<string, unknown>,
  requester: r['requester'] as ApprovalRequester,
  status: r['status'] as ApprovalStatus,
  createdAt: r['created_at'] as Date,
  expiresAt: r['expires_at'] as Date,
  ...withOpt('decidedAt', optDate(r['decided_at'])),
  ...withOpt('decidedBy', optStr(r['decided_by'])),
  ...withOpt('decisionNote', optStr(r['decision_note'])),
  ...withOpt('consumedAt', optDate(r['consumed_at'])),
});

export class PgApprovalRepository implements ApprovalRepository {
  constructor(private readonly pool: Pool) {}
  async save(a: ApprovalRequest) {
    await this.pool.query(
      `INSERT INTO approval_requests (tenant_id, id, tool_name, arguments_hash, arguments_preview, requester,
         status, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
      [
        a.tenantId,
        a.id,
        a.toolName,
        a.argumentsHash,
        JSON.stringify(a.argumentsPreview),
        JSON.stringify(a.requester),
        a.status,
        a.createdAt,
        a.expiresAt,
      ],
    );
  }
  async findById(tenantId: string, id: string) {
    const row = await one(this.pool, 'SELECT * FROM approval_requests WHERE tenant_id = $1 AND id = $2', [
      tenantId,
      id,
    ]);
    return row && toApproval(row);
  }
  async findOpen(
    tenantId: string,
    requesterSubject: string,
    toolName: string,
    argumentsHash: string,
    now: Date,
  ) {
    const row = await one(
      this.pool,
      `SELECT * FROM approval_requests
        WHERE tenant_id = $1 AND requester->>'subject' = $2 AND tool_name = $3 AND arguments_hash = $4
          AND status IN ('pending', 'approved') AND expires_at > $5
        ORDER BY created_at DESC LIMIT 1`,
      [tenantId, requesterSubject, toolName, argumentsHash, now],
    );
    return row && toApproval(row);
  }
  async list(tenantId: string, filter: { status?: ApprovalStatus; limit: number }) {
    const { rows } = await this.pool.query<Row>(
      `SELECT * FROM approval_requests WHERE tenant_id = $1 AND ($2::text IS NULL OR status = $2)
        ORDER BY created_at DESC LIMIT $3`,
      [tenantId, filter.status ?? null, filter.limit],
    );
    return rows.map(toApproval);
  }
  async transition(next: ApprovalRequest, expected: ApprovalStatus) {
    const result = await this.pool.query(
      `UPDATE approval_requests SET status = $3, decided_at = $4, decided_by = $5, decision_note = $6,
         consumed_at = $7
        WHERE tenant_id = $1 AND id = $2 AND status = $8`,
      [
        next.tenantId,
        next.id,
        next.status,
        next.decidedAt ?? null,
        next.decidedBy ?? null,
        next.decisionNote ?? null,
        next.consumedAt ?? null,
        expected,
      ],
    );
    return (result.rowCount ?? 0) > 0;
  }
}

/* --- Identity providers ------------------------------------------------------ */
const toIdentityProvider = (r: Row): IdentityProvider => ({
  tenantId: str(r['tenant_id']),
  displayName: str(r['display_name']),
  issuer: str(r['issuer']),
  authorizationEndpoint: str(r['authorization_endpoint']),
  tokenEndpoint: str(r['token_endpoint']),
  jwksUri: str(r['jwks_uri']),
  clientId: str(r['client_id']),
  clientSecret: str(r['client_secret']),
  scopes: r['scopes'] as string[],
  allowedEmailDomains: r['allowed_email_domains'] as string[],
  groupsClaim: str(r['groups_claim']),
  roleMappings: r['role_mappings'] as Record<string, string[]>,
  jitProvisioning: r['jit_provisioning'] as boolean,
  syncRoles: r['sync_roles'] as boolean,
  enforceSso: r['enforce_sso'] as boolean,
  enabled: r['enabled'] as boolean,
});

export class PgIdentityProviderRepository implements IdentityProviderRepository {
  constructor(private readonly pool: Pool) {}
  async findByTenant(tenantId: string) {
    const row = await one(this.pool, 'SELECT * FROM identity_providers WHERE tenant_id = $1', [tenantId]);
    return row && toIdentityProvider(row);
  }
  async save(i: IdentityProvider) {
    await this.pool.query(
      `INSERT INTO identity_providers (tenant_id, display_name, issuer, authorization_endpoint, token_endpoint,
         jwks_uri, client_id, client_secret, scopes, allowed_email_domains, groups_claim, role_mappings,
         jit_provisioning, sync_roles, enforce_sso, enabled)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
       ON CONFLICT (tenant_id) DO UPDATE SET display_name = EXCLUDED.display_name, issuer = EXCLUDED.issuer,
         authorization_endpoint = EXCLUDED.authorization_endpoint, token_endpoint = EXCLUDED.token_endpoint,
         jwks_uri = EXCLUDED.jwks_uri, client_id = EXCLUDED.client_id, client_secret = EXCLUDED.client_secret,
         scopes = EXCLUDED.scopes, allowed_email_domains = EXCLUDED.allowed_email_domains,
         groups_claim = EXCLUDED.groups_claim, role_mappings = EXCLUDED.role_mappings,
         jit_provisioning = EXCLUDED.jit_provisioning, sync_roles = EXCLUDED.sync_roles,
         enforce_sso = EXCLUDED.enforce_sso, enabled = EXCLUDED.enabled`,
      [
        i.tenantId,
        i.displayName,
        i.issuer,
        i.authorizationEndpoint,
        i.tokenEndpoint,
        i.jwksUri,
        i.clientId,
        i.clientSecret,
        i.scopes,
        i.allowedEmailDomains,
        i.groupsClaim,
        JSON.stringify(i.roleMappings),
        i.jitProvisioning,
        i.syncRoles,
        i.enforceSso,
        i.enabled,
      ],
    );
  }
  async delete(tenantId: string) {
    const result = await this.pool.query('DELETE FROM identity_providers WHERE tenant_id = $1', [tenantId]);
    return (result.rowCount ?? 0) > 0;
  }
}

/* --- SSO states -------------------------------------------------------------- */
export class PgSsoStateRepository implements SsoStateRepository {
  constructor(private readonly pool: Pool) {}
  async save(s: SsoState) {
    await this.pool.query(
      `INSERT INTO sso_states (state_hash, tenant_id, nonce, code_verifier, authorization_request, expires_at)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [s.stateHash, s.tenantId, s.nonce, s.codeVerifier, JSON.stringify(s.authorization), s.expiresAt],
    );
    // Limpieza oportunista de estados abandonados (el usuario nunca volvió del IdP).
    await this.pool.query("DELETE FROM sso_states WHERE expires_at < now() - interval '1 hour'");
  }
  async consume(stateHash: string, now: Date) {
    const row = await one(this.pool, 'DELETE FROM sso_states WHERE state_hash = $1 RETURNING *', [stateHash]);
    if (!row || (row['expires_at'] as Date) <= now) return null;
    return {
      stateHash: str(row['state_hash']),
      tenantId: str(row['tenant_id']),
      nonce: str(row['nonce']),
      codeVerifier: str(row['code_verifier']),
      authorization: row['authorization_request'] as AuthorizationParams,
      expiresAt: row['expires_at'] as Date,
    };
  }
}
