import { type Role } from '../domain/access/role.js';
import { ALL_SCOPES, Scopes } from '../domain/access/scopes.js';
import { type Upstream } from '../domain/catalog/upstream.js';
import { type User } from '../domain/identity/user.js';
import { type Tenant } from '../domain/tenancy/tenant.js';
import { type Container } from './container.js';

export const DEMO_PASSWORD = 'Passw0rd!';
export const DEMO_SERVICE_CLIENT = {
  clientId: 'svc-reporting-bot',
  clientSecret: 'demo-service-secret-change-me',
};
export const DEMO_UPSTREAM_KEY = 'demo-upstream-key';

/**
 * Datos de demostración (idempotente). Dos tenants aislados que comparten el mismo
 * servidor MCP interno, para mostrar que la identidad y los permisos se resuelven por tenant.
 */
export async function seedDemoData(container: Container, upstreamBaseUrl: string): Promise<void> {
  const { repos, passwords, secrets, logger } = container;
  if (await repos.tenants.findBySlug('acme')) {
    logger.info('Datos demo ya presentes; se omite el seed.');
    return;
  }
  const passwordHash = await passwords.hash(DEMO_PASSWORD);
  const now = new Date();

  const tenants: Tenant[] = [
    {
      id: 'tnt_acme',
      slug: 'acme',
      name: 'Acme Corp',
      status: 'active',
      createdAt: now,
      quotas: {
        tenant: { capacity: 300, refillPerMinute: 300 },
        perUser: { capacity: 60, refillPerMinute: 60 },
        perTool: [
          { pattern: 'finance.approve_payment', rule: { capacity: 3, refillPerMinute: 3 } },
          { pattern: 'hr.*', rule: { capacity: 20, refillPerMinute: 20 } },
        ],
      },
    },
    {
      id: 'tnt_globex',
      slug: 'globex',
      name: 'Globex',
      status: 'active',
      createdAt: now,
      quotas: {
        tenant: { capacity: 50, refillPerMinute: 50 },
        perUser: { capacity: 10, refillPerMinute: 10 },
        perTool: [],
      },
    },
  ];

  const roles: Role[] = [
    {
      tenantId: 'tnt_acme',
      name: 'admin',
      description: 'Administra el tenant. El comodín no alcanza herramientas de riesgo alto.',
      grants: [{ pattern: '*', effect: 'allow' }],
    },
    {
      tenantId: 'tnt_acme',
      name: 'hr-analyst',
      description: 'Consulta de RR. HH.',
      grants: [{ pattern: 'hr.*', effect: 'allow' }],
    },
    {
      tenantId: 'tnt_acme',
      name: 'finance-analyst',
      description: 'Consulta de finanzas.',
      grants: [{ pattern: 'finance.*', effect: 'allow' }],
    },
    {
      tenantId: 'tnt_acme',
      name: 'finance-approver',
      description: 'Puede aprobar pagos (riesgo alto, concedido por nombre).',
      grants: [{ pattern: 'finance.approve_payment', effect: 'allow' }],
    },
    {
      tenantId: 'tnt_globex',
      name: 'admin',
      description: 'Administra el tenant.',
      grants: [{ pattern: '*', effect: 'allow' }],
    },
    {
      tenantId: 'tnt_globex',
      name: 'viewer',
      description: 'Solo búsqueda de empleados.',
      grants: [{ pattern: 'hr.search_employees', effect: 'allow' }],
    },
  ];

  const user = (
    tenantId: string,
    id: string,
    email: string,
    displayName: string,
    extra: Partial<User> = {},
  ): User => ({
    id,
    tenantId,
    email,
    displayName,
    passwordHash,
    status: 'active',
    roles: [],
    grants: [],
    ...extra,
  });
  const users: User[] = [
    user('tnt_acme', 'usr_alice', 'alice@acme.test', 'Alice (admin)', { roles: ['admin'] }),
    user('tnt_acme', 'usr_bob', 'bob@acme.test', 'Bob (analista)', {
      roles: ['hr-analyst', 'finance-analyst'],
      // Excepción por usuario: Bob no puede ver fichas completas de empleados.
      grants: [{ pattern: 'hr.get_employee', effect: 'deny' }],
    }),
    user('tnt_acme', 'usr_carol', 'carol@acme.test', 'Carol (aprobadora)', {
      roles: ['finance-analyst', 'finance-approver'],
    }),
    user('tnt_acme', 'usr_dave', 'dave@acme.test', 'Dave (deshabilitado)', {
      roles: ['hr-analyst'],
      status: 'disabled',
    }),
    user('tnt_globex', 'usr_eve', 'eve@globex.test', 'Eve (admin)', { roles: ['admin'] }),
    user('tnt_globex', 'usr_frank', 'frank@globex.test', 'Frank (lector)', { roles: ['viewer'] }),
  ];

  const upstream = (tenantId: string, namespace: 'hr' | 'finance'): Upstream => ({
    id: `ups_${tenantId.replace('tnt_', '')}_${namespace}`,
    tenantId,
    namespace,
    displayName: namespace === 'hr' ? 'Recursos Humanos' : 'Finanzas',
    url: `${upstreamBaseUrl}/${namespace}/mcp`,
    enabled: true,
    headers: { 'x-upstream-key': DEMO_UPSTREAM_KEY },
    defaultRiskLevel: namespace === 'hr' ? 'medium' : 'low',
    riskOverrides:
      namespace === 'hr' ? { search_employees: 'low', update_salary: 'high' } : { approve_payment: 'high' },
    timeoutMs: 10_000,
  });
  const upstreams = [
    upstream('tnt_acme', 'hr'),
    upstream('tnt_acme', 'finance'),
    upstream('tnt_globex', 'hr'),
  ];

  for (const t of tenants) await repos.tenants.save(t);
  for (const r of roles) await repos.roles.save(r);
  for (const u of users) await repos.users.save(u);
  for (const u of upstreams) await repos.upstreams.save(u);
  await repos.clients.save({
    clientId: DEMO_SERVICE_CLIENT.clientId,
    clientName: 'Bot de reportes (servicio)',
    redirectUris: [],
    grantTypes: ['client_credentials'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    clientSecretHash: secrets.hash(DEMO_SERVICE_CLIENT.clientSecret),
    allowedScopes: [Scopes.toolsRead, Scopes.toolsCall],
    tenantId: 'tnt_acme',
    serviceRoles: ['finance-analyst'],
    createdAt: now,
  });
  logger.info('Datos demo creados', { tenants: tenants.length, users: users.length, scopes: ALL_SCOPES });
}

/**
 * Descubre las herramientas de todos los upstreams demo. Las de riesgo alto entran deshabilitadas;
 * aquí se simula la revisión del admin habilitando `finance.approve_payment` (y se deja
 * `hr.update_salary` deshabilitada a propósito).
 */
export async function syncDemoCatalogs(container: Container): Promise<void> {
  const { repos, sync, logger } = container;
  const system = { type: 'system' as const, id: 'demo-seed' };
  for (const tenantId of ['tnt_acme', 'tnt_globex']) {
    for (const upstream of await repos.upstreams.list(tenantId)) {
      try {
        const result = await sync.execute(tenantId, upstream.id, system);
        logger.info('Catálogo sincronizado', { tenantId, upstream: upstream.namespace, tools: result.total });
      } catch (error) {
        logger.warn('No se pudo sincronizar el upstream (¿está levantado?)', {
          tenantId,
          upstream: upstream.namespace,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }
  const approve = await repos.catalog.findByName('tnt_acme', 'finance.approve_payment');
  if (approve && !approve.enabled) await repos.catalog.save({ ...approve, enabled: true });
}
