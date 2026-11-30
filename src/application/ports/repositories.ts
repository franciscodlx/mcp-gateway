import { type Role, type ToolGrant } from '../../domain/access/role.js';
import { type ApprovalRequest, type ApprovalStatus } from '../../domain/approval/approval-request.js';
import { type ToolDefinition } from '../../domain/catalog/tool.js';
import { type Upstream } from '../../domain/catalog/upstream.js';
import { type IdentityProvider } from '../../domain/identity/identity-provider.js';
import { type User } from '../../domain/identity/user.js';
import { type AuthorizationParams } from '../oauth/authorize.js';
import { type AuthorizationCode, type RefreshToken } from '../../domain/oauth/grants.js';
import { type OAuthClient } from '../../domain/oauth/oauth-client.js';
import { type Tenant } from '../../domain/tenancy/tenant.js';

/*
 * Puertos de persistencia. Toda consulta de datos de negocio recibe `tenantId`
 * explícito: el aislamiento multi-tenant se garantiza en la firma, no en la memoria del dev.
 */

export interface TenantRepository {
  list(): Promise<Tenant[]>;
  findById(id: string): Promise<Tenant | null>;
  findBySlug(slug: string): Promise<Tenant | null>;
  save(tenant: Tenant): Promise<void>;
}

export interface UserRepository {
  findById(tenantId: string, userId: string): Promise<User | null>;
  findByEmail(tenantId: string, email: string): Promise<User | null>;
  findByExternalId(tenantId: string, externalId: string): Promise<User | null>;
  list(tenantId: string): Promise<User[]>;
  save(user: User): Promise<void>;
  updateAccess(
    tenantId: string,
    userId: string,
    access: { roles: string[]; grants: ToolGrant[] },
  ): Promise<boolean>;
}

export interface RoleRepository {
  list(tenantId: string): Promise<Role[]>;
  findByNames(tenantId: string, names: readonly string[]): Promise<Role[]>;
  save(role: Role): Promise<void>;
}

export interface OAuthClientRepository {
  findById(clientId: string): Promise<OAuthClient | null>;
  save(client: OAuthClient): Promise<void>;
}

export interface ConsumeCodeResult {
  readonly code: AuthorizationCode;
  /** true si ya se había canjeado antes: indicio de robo, hay que revocar. */
  readonly alreadyConsumed: boolean;
}

export interface AuthorizationCodeRepository {
  save(code: AuthorizationCode): Promise<void>;
  /** Marca el código como usado de forma atómica. */
  consume(codeHash: string, at: Date): Promise<ConsumeCodeResult | null>;
}

export interface RefreshTokenRepository {
  save(token: RefreshToken): Promise<void>;
  findByHash(tokenHash: string): Promise<RefreshToken | null>;
  /** Marca como rotado solo si seguía vigente. Devuelve false si otro request ganó la carrera. */
  markRotated(tokenHash: string, at: Date): Promise<boolean>;
  revokeFamily(familyId: string, at: Date): Promise<number>;
}

export interface UpstreamRepository {
  list(tenantId: string): Promise<Upstream[]>;
  findById(tenantId: string, upstreamId: string): Promise<Upstream | null>;
  findByNamespace(tenantId: string, namespace: string): Promise<Upstream | null>;
  save(upstream: Upstream): Promise<void>;
}

export interface ToolCatalogRepository {
  list(tenantId: string): Promise<ToolDefinition[]>;
  findByName(tenantId: string, name: string): Promise<ToolDefinition | null>;
  /** Reemplaza atómicamente el catálogo de un upstream (tras sincronizar). */
  replaceForUpstream(tenantId: string, upstreamId: string, tools: readonly ToolDefinition[]): Promise<void>;
  save(tool: ToolDefinition): Promise<void>;
}

export interface ApprovalRepository {
  save(request: ApprovalRequest): Promise<void>;
  findById(tenantId: string, id: string): Promise<ApprovalRequest | null>;
  /** Solicitud abierta (pending/approved y sin vencer) del mismo solicitante para la misma llamada. */
  findOpen(
    tenantId: string,
    requesterSubject: string,
    toolName: string,
    argumentsHash: string,
    now: Date,
  ): Promise<ApprovalRequest | null>;
  /** Más recientes primero. El filtro es sobre el estado almacenado (sin considerar vencimiento). */
  list(tenantId: string, filter: { status?: ApprovalStatus; limit: number }): Promise<ApprovalRequest[]>;
  /**
   * Compare-and-set: persiste `next` solo si el estado almacenado sigue siendo `expected`.
   * Garantiza que una aprobación se decida y se consuma exactamente una vez.
   */
  transition(next: ApprovalRequest, expected: ApprovalStatus): Promise<boolean>;
}

export interface IdentityProviderRepository {
  findByTenant(tenantId: string): Promise<IdentityProvider | null>;
  save(idp: IdentityProvider): Promise<void>;
  delete(tenantId: string): Promise<boolean>;
}

/**
 * Login SSO en curso: lo que hay que recordar entre la ida al IdP y la vuelta al callback.
 * Se guarda en servidor (no en cookies) y se consume una sola vez.
 */
export interface SsoState {
  readonly stateHash: string;
  readonly tenantId: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  /** La petición /authorize original del agente, para retomarla al volver. */
  readonly authorization: AuthorizationParams;
  readonly expiresAt: Date;
}

export interface SsoStateRepository {
  save(state: SsoState): Promise<void>;
  /** Devuelve y elimina el estado de forma atómica; null si no existe o venció. */
  consume(stateHash: string, now: Date): Promise<SsoState | null>;
}
