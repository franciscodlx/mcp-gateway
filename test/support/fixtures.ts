import { type Clock, type Logger } from '../../src/application/ports/system.js';
import { type Principal } from '../../src/domain/access/principal.js';
import { type Role } from '../../src/domain/access/role.js';
import { ALL_SCOPES, type Scope } from '../../src/domain/access/scopes.js';
import { type ToolDefinition } from '../../src/domain/catalog/tool.js';
import { type IdentityProvider } from '../../src/domain/identity/identity-provider.js';
import { type Tenant } from '../../src/domain/tenancy/tenant.js';

const noop = () => undefined;
export const silentLogger: Logger = { debug: noop, info: noop, warn: noop, error: noop };

export class FakeClock implements Clock {
  constructor(private current = new Date('2026-01-01T00:00:00Z')) {}
  now(): Date {
    return new Date(this.current);
  }
  advance(ms: number): void {
    this.current = new Date(this.current.getTime() + ms);
  }
}

export class SequentialIds {
  private n = 0;
  next(): string {
    this.n += 1;
    return `id-${this.n}`;
  }
}

export function aPrincipal(overrides: Partial<Principal> & { scopes?: ReadonlySet<Scope> } = {}): Principal {
  return {
    kind: 'user',
    subject: 'usr_1',
    tenantId: 'tnt_a',
    clientId: 'client_1',
    displayName: 'Usuario 1',
    roles: [],
    grants: [],
    scopes: new Set(ALL_SCOPES),
    ...overrides,
  };
}

export function aTool(overrides: Partial<ToolDefinition> = {}): ToolDefinition {
  return {
    tenantId: 'tnt_a',
    upstreamId: 'ups_hr',
    name: 'hr.search_employees',
    remoteName: 'search_employees',
    description: 'Busca empleados',
    inputSchema: { type: 'object' },
    riskLevel: 'low',
    enabled: true,
    requiresApproval: false,
    ...overrides,
  };
}

export function aRole(name: string, grants: Role['grants'], tenantId = 'tnt_a'): Role {
  return { tenantId, name, description: '', grants };
}

export function aTenant(overrides: Partial<Tenant> = {}): Tenant {
  return {
    id: 'tnt_a',
    slug: 'tenant-a',
    name: 'Tenant A',
    status: 'active',
    createdAt: new Date('2026-01-01T00:00:00Z'),
    quotas: {
      tenant: { capacity: 100, refillPerMinute: 100 },
      perUser: { capacity: 50, refillPerMinute: 50 },
      perTool: [],
    },
    ...overrides,
  };
}

export const anIdp = (overrides: Partial<IdentityProvider> = {}): IdentityProvider => ({
  tenantId: 'tnt_a',
  displayName: 'IdP',
  issuer: 'https://idp.test',
  authorizationEndpoint: 'https://idp.test/authorize',
  tokenEndpoint: 'https://idp.test/token',
  jwksUri: 'https://idp.test/jwks',
  clientId: 'gw',
  clientSecret: 's',
  scopes: ['openid', 'email'],
  allowedEmailDomains: ['acme.test'],
  groupsClaim: 'groups',
  roleMappings: { hr: ['hr-analyst'], fin: ['finance-analyst', 'hr-analyst'] },
  jitProvisioning: true,
  syncRoles: true,
  enforceSso: false,
  enabled: true,
  ...overrides,
});
