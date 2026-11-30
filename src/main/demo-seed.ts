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
export const DEMO_IDP_CLIENT = { clientId: 'mcp-gateway', clientSecret: 'demo-idp-secret-change-me' };

export interface DemoEndpoints {
  /** Servidor MCP interno de demo. */
  readonly upstreamUrl: string;
  /** IdP OIDC demo: URL pública (issuer, navegador) e interna (back-channel del gateway). */
  readonly idpUrl: string;
  readonly idpInternalUrl?: string;
}

/**
 * Datos de demostración (idempotente). Dos tenants aislados que comparten el mismo
 * servidor MCP interno, para mostrar que la identidad y los permisos se resuelven por tenant.
 */
export async function seedDemoData(container: Container, endpoints: DemoEndpoints): Promise<void> {
  const upstreamBaseUrl = endpoints.upstreamUrl;
  const { repos, passwords, secrets, logger } = container;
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
      tenantId: 'tnt_acme',
      name: 'approver',
      description: 'Decide solicitudes de aprobación humana (no concede herramientas por sí mismo).',
      grants: [],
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
    user('tnt_acme', 'usr_carol', 'carol@acme.test', 'Carol (pagos)', {
      roles: ['finance-analyst', 'finance-approver'],
    }),
    user('tnt_acme', 'usr_olga', 'olga@acme.test', 'Olga (aprobadora)', { roles: ['approver'] }),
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

  // Aditivo: crea solo lo que falta y nunca pisa cambios hechos después (p. ej. desde la API admin).
  // Así, al evolucionar la demo, una base ya sembrada recibe los datos nuevos sin perder los suyos.
  let created = 0;
  const ensure = async <T>(existing: Promise<T | null>, save: () => Promise<void>) => {
    if (await existing) return;
    await save();
    created += 1;
  };
  for (const t of tenants) await ensure(repos.tenants.findById(t.id), () => repos.tenants.save(t));
  for (const r of roles) {
    await ensure(
      repos.roles.findByNames(r.tenantId, [r.name]).then((found) => found[0] ?? null),
      () => repos.roles.save(r),
    );
  }
  for (const u of users) await ensure(repos.users.findById(u.tenantId, u.id), () => repos.users.save(u));
  for (const u of upstreams) {
    await ensure(repos.upstreams.findById(u.tenantId, u.id), () => repos.upstreams.save(u));
  }
  await ensure(repos.clients.findById(DEMO_SERVICE_CLIENT.clientId), () =>
    repos.clients.save({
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
    }),
  );
  const idpBack = (endpoints.idpInternalUrl ?? endpoints.idpUrl).replace(/\/+$/, '');
  await ensure(repos.identityProviders.findByTenant('tnt_acme'), () =>
    repos.identityProviders.save({
      tenantId: 'tnt_acme',
      displayName: 'Acme SSO (demo)',
      issuer: endpoints.idpUrl.replace(/\/+$/, ''),
      authorizationEndpoint: `${endpoints.idpUrl.replace(/\/+$/, '')}/authorize`,
      tokenEndpoint: `${idpBack}/token`,
      jwksUri: `${idpBack}/jwks`,
      clientId: DEMO_IDP_CLIENT.clientId,
      clientSecret: DEMO_IDP_CLIENT.clientSecret,
      scopes: ['openid', 'email', 'profile'],
      allowedEmailDomains: ['acme.test'],
      groupsClaim: 'groups',
      roleMappings: {
        'hr-team': ['hr-analyst'],
        finance: ['finance-analyst'],
        approvers: ['approver'],
      },
      jitProvisioning: true,
      syncRoles: true,
      enforceSso: false,
      enabled: true,
    }),
  );
  logger.info(created > 0 ? 'Datos demo sembrados' : 'Datos demo ya presentes', {
    created,
    scopes: ALL_SCOPES,
  });
}

/**
 * Descubre las herramientas de todos los upstreams demo. Las de riesgo alto entran deshabilitadas
 * y con aprobación humana obligatoria; aquí se simula la revisión del admin habilitando
 * `finance.approve_payment` (que sigue exigiendo aprobación) y dejando `hr.update_salary`
 * deshabilitada a propósito.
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
