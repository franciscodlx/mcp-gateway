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
  effectiveStatus,
  type ApprovalRequest,
  type ApprovalStatus,
} from '../../../domain/approval/approval-request.js';
import { type ToolDefinition } from '../../../domain/catalog/tool.js';
import { type Upstream } from '../../../domain/catalog/upstream.js';
import { type IdentityProvider } from '../../../domain/identity/identity-provider.js';
import { normalizeEmail, type User } from '../../../domain/identity/user.js';
import { type AuthorizationCode, type RefreshToken } from '../../../domain/oauth/grants.js';
import { type OAuthClient } from '../../../domain/oauth/oauth-client.js';
import { type Tenant } from '../../../domain/tenancy/tenant.js';

/*
 * Adaptadores en memoria: para tests, demos y desarrollo sin Docker.
 * Un solo proceso; no usar con más de una réplica.
 */

const key = (...parts: string[]) => parts.join('\u0000');

export class MemoryTenantRepository implements TenantRepository {
  private readonly items = new Map<string, Tenant>();

  list(): Promise<Tenant[]> {
    return Promise.resolve([...this.items.values()]);
  }
  findById(id: string): Promise<Tenant | null> {
    return Promise.resolve(this.items.get(id) ?? null);
  }
  findBySlug(slug: string): Promise<Tenant | null> {
    return Promise.resolve([...this.items.values()].find((t) => t.slug === slug) ?? null);
  }
  save(tenant: Tenant): Promise<void> {
    this.items.set(tenant.id, tenant);
    return Promise.resolve();
  }
}

export class MemoryUserRepository implements UserRepository {
  private readonly items = new Map<string, User>();

  findById(tenantId: string, userId: string): Promise<User | null> {
    return Promise.resolve(this.items.get(key(tenantId, userId)) ?? null);
  }
  findByEmail(tenantId: string, email: string): Promise<User | null> {
    const normalized = normalizeEmail(email);
    return Promise.resolve(
      [...this.items.values()].find((u) => u.tenantId === tenantId && u.email === normalized) ?? null,
    );
  }
  findByExternalId(tenantId: string, externalId: string): Promise<User | null> {
    return Promise.resolve(
      [...this.items.values()].find((u) => u.tenantId === tenantId && u.externalId === externalId) ?? null,
    );
  }
  list(tenantId: string): Promise<User[]> {
    return Promise.resolve([...this.items.values()].filter((u) => u.tenantId === tenantId));
  }
  save(user: User): Promise<void> {
    this.items.set(key(user.tenantId, user.id), { ...user, email: normalizeEmail(user.email) });
    return Promise.resolve();
  }
  updateAccess(
    tenantId: string,
    userId: string,
    access: { roles: string[]; grants: ToolGrant[] },
  ): Promise<boolean> {
    const user = this.items.get(key(tenantId, userId));
    if (!user) return Promise.resolve(false);
    this.items.set(key(tenantId, userId), { ...user, ...access });
    return Promise.resolve(true);
  }
}

export class MemoryRoleRepository implements RoleRepository {
  private readonly items = new Map<string, Role>();

  list(tenantId: string): Promise<Role[]> {
    return Promise.resolve([...this.items.values()].filter((r) => r.tenantId === tenantId));
  }
  findByNames(tenantId: string, names: readonly string[]): Promise<Role[]> {
    return Promise.resolve(
      names.map((name) => this.items.get(key(tenantId, name))).filter((r): r is Role => r !== undefined),
    );
  }
  save(role: Role): Promise<void> {
    this.items.set(key(role.tenantId, role.name), role);
    return Promise.resolve();
  }
}

export class MemoryOAuthClientRepository implements OAuthClientRepository {
  private readonly items = new Map<string, OAuthClient>();

  findById(clientId: string): Promise<OAuthClient | null> {
    return Promise.resolve(this.items.get(clientId) ?? null);
  }
  save(client: OAuthClient): Promise<void> {
    this.items.set(client.clientId, client);
    return Promise.resolve();
  }
}

export class MemoryAuthorizationCodeRepository implements AuthorizationCodeRepository {
  private readonly items = new Map<string, AuthorizationCode>();

  save(code: AuthorizationCode): Promise<void> {
    this.items.set(code.codeHash, code);
    return Promise.resolve();
  }
  consume(codeHash: string, at: Date): Promise<ConsumeCodeResult | null> {
    const code = this.items.get(codeHash);
    if (!code) return Promise.resolve(null);
    if (code.consumedAt) return Promise.resolve({ code, alreadyConsumed: true });
    const consumed = { ...code, consumedAt: at };
    this.items.set(codeHash, consumed);
    return Promise.resolve({ code: consumed, alreadyConsumed: false });
  }
}

export class MemoryRefreshTokenRepository implements RefreshTokenRepository {
  private readonly items = new Map<string, RefreshToken>();

  save(token: RefreshToken): Promise<void> {
    this.items.set(token.tokenHash, token);
    return Promise.resolve();
  }
  findByHash(tokenHash: string): Promise<RefreshToken | null> {
    return Promise.resolve(this.items.get(tokenHash) ?? null);
  }
  markRotated(tokenHash: string, at: Date): Promise<boolean> {
    const token = this.items.get(tokenHash);
    if (!token || token.rotatedAt || token.revokedAt) return Promise.resolve(false);
    this.items.set(tokenHash, { ...token, rotatedAt: at });
    return Promise.resolve(true);
  }
  revokeFamily(familyId: string, at: Date): Promise<number> {
    let count = 0;
    for (const token of this.items.values()) {
      if (token.familyId === familyId && !token.revokedAt) {
        this.items.set(token.tokenHash, { ...token, revokedAt: at });
        count += 1;
      }
    }
    return Promise.resolve(count);
  }
}

export class MemoryUpstreamRepository implements UpstreamRepository {
  private readonly items = new Map<string, Upstream>();

  list(tenantId: string): Promise<Upstream[]> {
    return Promise.resolve([...this.items.values()].filter((u) => u.tenantId === tenantId));
  }
  findById(tenantId: string, upstreamId: string): Promise<Upstream | null> {
    const upstream = this.items.get(upstreamId);
    return Promise.resolve(upstream?.tenantId === tenantId ? upstream : null);
  }
  findByNamespace(tenantId: string, namespace: string): Promise<Upstream | null> {
    return Promise.resolve(
      [...this.items.values()].find((u) => u.tenantId === tenantId && u.namespace === namespace) ?? null,
    );
  }
  save(upstream: Upstream): Promise<void> {
    this.items.set(upstream.id, upstream);
    return Promise.resolve();
  }
}

export class MemoryToolCatalogRepository implements ToolCatalogRepository {
  private readonly items = new Map<string, ToolDefinition>();

  list(tenantId: string): Promise<ToolDefinition[]> {
    return Promise.resolve([...this.items.values()].filter((t) => t.tenantId === tenantId));
  }
  findByName(tenantId: string, name: string): Promise<ToolDefinition | null> {
    return Promise.resolve(this.items.get(key(tenantId, name)) ?? null);
  }
  replaceForUpstream(tenantId: string, upstreamId: string, tools: readonly ToolDefinition[]): Promise<void> {
    for (const [k, tool] of this.items) {
      if (tool.tenantId === tenantId && tool.upstreamId === upstreamId) this.items.delete(k);
    }
    for (const tool of tools) this.items.set(key(tenantId, tool.name), tool);
    return Promise.resolve();
  }
  save(tool: ToolDefinition): Promise<void> {
    this.items.set(key(tool.tenantId, tool.name), tool);
    return Promise.resolve();
  }
}

export class MemoryApprovalRepository implements ApprovalRepository {
  private readonly items = new Map<string, ApprovalRequest>();

  save(request: ApprovalRequest): Promise<void> {
    this.items.set(key(request.tenantId, request.id), request);
    return Promise.resolve();
  }
  findById(tenantId: string, id: string): Promise<ApprovalRequest | null> {
    return Promise.resolve(this.items.get(key(tenantId, id)) ?? null);
  }
  findOpen(
    tenantId: string,
    requesterSubject: string,
    toolName: string,
    argumentsHash: string,
    now: Date,
  ): Promise<ApprovalRequest | null> {
    const open = this.newestFirst(tenantId).find(
      (r) =>
        r.requester.subject === requesterSubject &&
        r.toolName === toolName &&
        r.argumentsHash === argumentsHash &&
        (effectiveStatus(r, now) === 'pending' || effectiveStatus(r, now) === 'approved'),
    );
    return Promise.resolve(open ?? null);
  }
  list(tenantId: string, filter: { status?: ApprovalStatus; limit: number }): Promise<ApprovalRequest[]> {
    return Promise.resolve(
      this.newestFirst(tenantId)
        .filter((r) => !filter.status || r.status === filter.status)
        .slice(0, filter.limit),
    );
  }
  transition(next: ApprovalRequest, expected: ApprovalStatus): Promise<boolean> {
    const current = this.items.get(key(next.tenantId, next.id));
    if (current?.status !== expected) return Promise.resolve(false);
    this.items.set(key(next.tenantId, next.id), next);
    return Promise.resolve(true);
  }

  private newestFirst(tenantId: string): ApprovalRequest[] {
    return [...this.items.values()]
      .filter((r) => r.tenantId === tenantId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }
}

export class MemoryIdentityProviderRepository implements IdentityProviderRepository {
  private readonly items = new Map<string, IdentityProvider>();

  findByTenant(tenantId: string): Promise<IdentityProvider | null> {
    return Promise.resolve(this.items.get(tenantId) ?? null);
  }
  save(idp: IdentityProvider): Promise<void> {
    this.items.set(idp.tenantId, idp);
    return Promise.resolve();
  }
  delete(tenantId: string): Promise<boolean> {
    return Promise.resolve(this.items.delete(tenantId));
  }
}

export class MemorySsoStateRepository implements SsoStateRepository {
  private readonly items = new Map<string, SsoState>();

  save(state: SsoState): Promise<void> {
    this.items.set(state.stateHash, state);
    return Promise.resolve();
  }
  consume(stateHash: string, now: Date): Promise<SsoState | null> {
    const state = this.items.get(stateHash);
    this.items.delete(stateHash);
    return Promise.resolve(state && state.expiresAt > now ? state : null);
  }
}
