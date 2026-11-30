import { createRemoteJWKSet, jwtVerify } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  connectMcp,
  createPkce,
  discover,
  HttpError,
  loginAsUser,
  registerClient,
  textOf,
  tokenRequest,
} from '../../scripts/lib/agent-client.js';
import { DEMO_PASSWORD, DEMO_SERVICE_CLIENT } from '../../src/main/demo-seed.js';
import { MemoryAuditLog } from '../../src/infrastructure/persistence/memory/memory-audit-log.js';
import { startStack, type Stack } from '../support/stack.js';

let stack: Stack;

beforeAll(async () => {
  stack = await startStack();
});
afterAll(async () => {
  await stack.close();
});

const login = (tenant: string, email: string, scope?: string) =>
  loginAsUser(stack.mcp, { tenant, email, password: DEMO_PASSWORD, ...(scope ? { scope } : {}) });

const adminGet = (path: string, token: string) =>
  fetch(`${stack.base}/admin/v1${path}`, { headers: { authorization: `Bearer ${token}` } });

describe('descubrimiento y metadatos OAuth', () => {
  it('el recurso MCP responde 401 anunciando sus metadatos (RFC 9728)', async () => {
    const response = await fetch(stack.mcp, { method: 'POST' });
    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toContain(
      `resource_metadata="${stack.base}/.well-known/oauth-protected-resource/mcp"`,
    );
  });

  it('publica un Authorization Server OAuth 2.1 (solo code + PKCE S256)', async () => {
    const { as, resource } = await discover(stack.mcp);
    expect(resource).toBe(stack.mcp);
    const metadata = (await (
      await fetch(`${stack.base}/.well-known/oauth-authorization-server`)
    ).json()) as Record<string, unknown>;
    expect(as.issuer).toBe(stack.base);
    expect(metadata['response_types_supported']).toEqual(['code']);
    expect(metadata['code_challenge_methods_supported']).toEqual(['S256']);
    expect(metadata['grant_types_supported']).not.toContain('implicit');
    expect(metadata['grant_types_supported']).not.toContain('password');
  });
});

describe('flujo de autorización', () => {
  const redirectUri = 'http://127.0.0.1:9999/cb';

  it('rechaza registrar redirect_uri http fuera de loopback', async () => {
    const { as } = await discover(stack.mcp);
    await expect(registerClient(as, 'malo', 'http://evil.example.com/cb')).rejects.toMatchObject({
      status: 400,
      body: { error: 'invalid_redirect_uri' },
    });
  });

  it('sin PKCE devuelve el error al cliente vía redirect', async () => {
    const { as } = await discover(stack.mcp);
    const { client_id } = await registerClient(as, 'sin-pkce', redirectUri);
    const response = await fetch(
      `${as.authorization_endpoint}?${new URLSearchParams({ response_type: 'code', client_id, redirect_uri: redirectUri, state: 's1' }).toString()}`,
      { redirect: 'manual' },
    );
    expect(response.status).toBe(303);
    const location = new URL(response.headers.get('location')!);
    expect(location.searchParams.get('error')).toBe('invalid_request');
    expect(location.searchParams.get('state')).toBe('s1');
  });

  it('con redirect_uri no registrado NO redirige (muestra error)', async () => {
    const { as } = await discover(stack.mcp);
    const { client_id } = await registerClient(as, 'redir', redirectUri);
    const { challenge } = createPkce();
    const response = await fetch(
      `${as.authorization_endpoint}?${new URLSearchParams({
        response_type: 'code',
        client_id,
        redirect_uri: 'https://atacante.example.com/cb',
        code_challenge: challenge,
        code_challenge_method: 'S256',
      }).toString()}`,
      { redirect: 'manual' },
    );
    expect(response.status).toBe(400);
    expect(response.headers.get('location')).toBeNull();
  });

  it('credenciales inválidas o usuario deshabilitado no obtienen código', async () => {
    await expect(
      loginAsUser(stack.mcp, { tenant: 'acme', email: 'bob@acme.test', password: 'mala' }),
    ).rejects.toBeInstanceOf(HttpError);
    await expect(login('acme', 'dave@acme.test')).rejects.toMatchObject({ status: 401 });
  });
});

describe('aprobación humana de herramientas sensibles', () => {
  it('Carol solicita, Olga aprueba, Carol ejecuta una sola vez', async () => {
    const carol = await login('acme', 'carol@acme.test');
    const mcp = await connectMcp(stack.mcp, carol.tokens.access_token);
    const tool = (await mcp.listTools()).tools.find((t) => t.name === 'finance.approve_payment');
    expect(tool?._meta).toMatchObject({ 'io.mcp-gateway/requires-approval': true });

    const args = { invoiceId: 'INV-2026-001', comment: 'e2e' };
    const pay = () => mcp.callTool({ name: 'finance.approve_payment', arguments: args });
    const first = await pay();
    expect(first.isError).toBe(true);
    const { approvalId } = first.structuredContent as { error: string; approvalId: string };
    expect(first.structuredContent).toMatchObject({ error: 'approval_required' });

    // Carol no es aprobadora: no puede ver ni decidir la bandeja.
    const asCarol = await adminGet('/approvals', carol.tokens.access_token);
    expect(asCarol.status).toBe(403);

    const olga = await login('acme', 'olga@acme.test', 'approvals:write');
    const inbox = (await (await adminGet('/approvals?status=pending', olga.tokens.access_token)).json()) as {
      approvals: { id: string; requester: { subject: string }; argumentsPreview: unknown }[];
    };
    expect(inbox.approvals.find((a) => a.id === approvalId)).toMatchObject({
      requester: { subject: 'usr_carol' },
      argumentsPreview: args,
    });
    const decide = (id: string, decision: string) =>
      fetch(`${stack.base}/admin/v1/approvals/${id}/decision`, {
        method: 'POST',
        headers: { authorization: `Bearer ${olga.tokens.access_token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ decision, note: 'revisado' }),
      });
    const decided = await decide(approvalId, 'approve');
    expect(decided.status).toBe(200);
    expect(await decided.json()).toMatchObject({ status: 'approved', decidedBy: 'usr_olga' });
    expect((await decide(approvalId, 'reject')).status).toBe(409);

    const executed = await pay();
    expect(executed.isError).toBeFalsy();
    expect(textOf(executed)).toContain('"status": "approved"');

    const again = await pay();
    expect(again.structuredContent).toMatchObject({ error: 'approval_required' });
    expect((again.structuredContent as { approvalId: string }).approvalId).not.toBe(approvalId);
    await mcp.close();

    const alice = await login('acme', 'alice@acme.test', 'audit:read');
    const { events } = (await (
      await adminGet(`/audit?resource=finance.approve_payment&limit=20`, alice.tokens.access_token)
    ).json()) as { events: { action: string; outcome: string }[] };
    expect(events.map((e) => `${e.action}:${e.outcome}`)).toEqual(
      expect.arrayContaining([
        'tool.approval_requested:pending',
        'tool.approval_decided:success',
        'tool.call:success',
      ]),
    );
  });
});

describe('anclaje externo de la auditoría', () => {
  it('emite checkpoints firmados verificables con el JWKS público', async () => {
    const alice = await login('acme', 'alice@acme.test', 'audit:read');
    const post = (path: string, body?: unknown) =>
      fetch(`${stack.base}/admin/v1${path}`, {
        method: 'POST',
        headers: { authorization: `Bearer ${alice.tokens.access_token}`, 'content-type': 'application/json' },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    const issued = await post('/audit/checkpoints');
    expect(issued.status).toBe(201);
    const { checkpoint, jws } = (await issued.json()) as { checkpoint: { sequence: number }; jws: string };

    // Un tercero lo verifica sin el gateway, solo con la clave pública.
    const jwks = createRemoteJWKSet(new URL(`${stack.base}/.well-known/jwks.json`));
    const { payload } = await jwtVerify(jws, jwks, { typ: 'audit-checkpoint+jwt' });
    expect(payload).toMatchObject({ tid: 'tnt_acme', seq: checkpoint.sequence });

    expect(await (await post('/audit/checkpoints/verify', { jws })).json()).toMatchObject({ valid: true });
    expect((await post('/audit/checkpoints/verify', {})).status).toBe(400);
  });
});

describe('permisos por herramienta, usuario y tenant', () => {
  it('cada usuario solo ve y usa lo que le corresponde', async () => {
    const bob = await login('acme', 'bob@acme.test');
    const mcp = await connectMcp(stack.mcp, bob.tokens.access_token);

    const names = (await mcp.listTools()).tools.map((t) => t.name);
    expect(names).toEqual(['finance.get_invoice', 'finance.list_overdue_invoices', 'hr.search_employees']);

    const ok = await mcp.callTool({ name: 'hr.search_employees', arguments: { query: 'Ana' } });
    expect(ok.isError).toBeFalsy();
    expect(textOf(ok)).toContain('Ana Torres');
    expect(textOf(ok)).not.toContain('salary');

    const denied = await mcp.callTool({ name: 'hr.get_employee', arguments: { employeeId: 'E-100' } });
    expect(denied.isError).toBe(true);
    expect(textOf(denied)).toContain('[forbidden]');
    await mcp.close();
  });

  it('aísla tenants aunque compartan el mismo upstream', async () => {
    const frank = await login('globex', 'frank@globex.test');
    const mcp = await connectMcp(stack.mcp, frank.tokens.access_token);
    expect((await mcp.listTools()).tools.map((t) => t.name)).toEqual(['hr.search_employees']);
    const result = await mcp.callTool({ name: 'hr.search_employees', arguments: { query: 'a' } });
    expect(textOf(result)).toContain('Hank Scorpio');
    expect(textOf(result)).not.toContain('Ana Torres');
    await mcp.close();
  });

  it('los cambios de permisos surten efecto de inmediato sobre tokens vigentes', async () => {
    const carol = await login('acme', 'carol@acme.test');
    const mcp = await connectMcp(stack.mcp, carol.tokens.access_token);
    expect((await mcp.listTools()).tools.length).toBeGreaterThan(0);

    const alice = await login('acme', 'alice@acme.test', 'admin:write');
    const response = await fetch(`${stack.base}/admin/v1/users/usr_carol/access`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${alice.tokens.access_token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ roles: [], grants: [] }),
    });
    expect(response.status).toBe(204);
    expect((await mcp.listTools()).tools).toEqual([]);
    await mcp.close();
  });
});

describe('agentes de servicio (client_credentials)', () => {
  it('obtiene token con secreto válido y opera con sus roles de servicio', async () => {
    const { as } = await discover(stack.mcp);
    const tokens = await tokenRequest(
      as,
      { grant_type: 'client_credentials' },
      { id: DEMO_SERVICE_CLIENT.clientId, secret: DEMO_SERVICE_CLIENT.clientSecret },
    );
    expect(tokens.refresh_token).toBeUndefined();
    const mcp = await connectMcp(stack.mcp, tokens.access_token);
    expect((await mcp.listTools()).tools.map((t) => t.name)).toEqual([
      'finance.get_invoice',
      'finance.list_overdue_invoices',
    ]);
    await mcp.close();
  });

  it('rechaza un secreto incorrecto', async () => {
    const { as } = await discover(stack.mcp);
    await expect(
      tokenRequest(
        as,
        { grant_type: 'client_credentials' },
        { id: DEMO_SERVICE_CLIENT.clientId, secret: 'x' },
      ),
    ).rejects.toMatchObject({ status: 401, body: { error: 'invalid_client' } });
  });
});

describe('API de administración y auditoría', () => {
  it('exige rol admin y el scope adecuado', async () => {
    const bob = await login('acme', 'bob@acme.test', 'tools:read audit:read');
    expect((await adminGet('/audit', bob.tokens.access_token)).status).toBe(403);

    const alice = await login('acme', 'alice@acme.test', 'tools:read');
    const response = await adminGet('/audit', alice.tokens.access_token);
    expect(response.status).toBe(403);
    expect(response.headers.get('www-authenticate')).toContain('insufficient_scope');
  });

  it('expone eventos del propio tenant y detecta manipulación de la cadena', async () => {
    const alice = await login('acme', 'alice@acme.test', 'audit:read');
    const { events } = (await (await adminGet('/audit?limit=200', alice.tokens.access_token)).json()) as {
      events: { tenantId: string; action: string }[];
    };
    expect(events.length).toBeGreaterThan(0);
    expect(events.every((e) => e.tenantId === 'tnt_acme')).toBe(true);
    expect(events.some((e) => e.action === 'tool.call')).toBe(true);

    const verify = async () =>
      (await (await adminGet('/audit/verify', alice.tokens.access_token)).json()) as { valid: boolean };
    expect((await verify()).valid).toBe(true);

    const auditLog = stack.container.repos.audit;
    if (!(auditLog instanceof MemoryAuditLog)) throw new Error('El test requiere el log en memoria.');
    auditLog.tamper('tnt_acme', 2, { outcome: 'success', reason: 'borrado' });
    expect(await verify()).toMatchObject({
      valid: false,
      brokenAt: { sequence: 2, problem: 'hash_mismatch' },
    });
  });
});

describe('administración del catálogo y de accesos', () => {
  let token: string;
  const send = (method: string, path: string, body?: unknown) =>
    fetch(`${stack.base}/admin/v1${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });

  beforeAll(async () => {
    token = (await login('acme', 'alice@acme.test', 'tools:read tools:call admin:write audit:read')).tokens
      .access_token;
  });

  it('gestiona roles y valida su contenido', async () => {
    const created = await send('PUT', '/roles/auditor', {
      description: 'Lectura',
      grants: [{ pattern: 'finance.get_*', effect: 'allow' }],
    });
    expect(created.status).toBe(200);
    const { roles } = (await (await send('GET', '/roles')).json()) as { roles: { name: string }[] };
    expect(roles.map((r) => r.name)).toContain('auditor');

    expect((await send('PUT', '/roles/Inválido', { grants: [] })).status).toBe(400);
    expect((await send('PUT', '/roles/x2', { grants: [{ pattern: 'a b', effect: 'allow' }] })).status).toBe(
      400,
    );
    expect((await send('PUT', '/users/usr_bob/access', { roles: ['no-existe'], grants: [] })).status).toBe(
      400,
    );
    expect((await send('PUT', '/users/usr_nadie/access', { roles: [], grants: [] })).status).toBe(404);
  });

  it('lista usuarios y upstreams sin exponer secretos', async () => {
    const { users } = (await (await send('GET', '/users')).json()) as { users: Record<string, unknown>[] };
    expect(users.length).toBeGreaterThan(0);
    expect(users.every((u) => !('passwordHash' in u))).toBe(true);

    const { upstreams } = (await (await send('GET', '/upstreams')).json()) as {
      upstreams: Record<string, unknown>[];
    };
    expect(upstreams[0]).not.toHaveProperty('headers');
    expect(upstreams[0]?.['authHeaders']).toEqual(['x-upstream-key']);
  });

  it('registra un upstream nuevo, sincroniza su catálogo y deja deshabilitado lo de riesgo alto', async () => {
    const { upstreams } = (await (await send('GET', '/upstreams')).json()) as {
      upstreams: { id: string; url: string; namespace: string }[];
    };
    const finance = upstreams.find((u) => u.namespace === 'finance')!;
    const response = await send('POST', '/upstreams', {
      namespace: 'tesoreria',
      displayName: 'Tesorería',
      url: finance.url,
      headers: { 'x-upstream-key': 'demo-upstream-key' },
      riskOverrides: { approve_payment: 'high' },
    });
    expect(response.status).toBe(201);
    const body = (await response.json()) as { sync: { added: string[] } };
    expect(body.sync.added).toContain('tesoreria.approve_payment');

    const { tools } = (await (await send('GET', '/tools')).json()) as {
      tools: { name: string; enabled: boolean }[];
    };
    expect(tools.find((t) => t.name === 'tesoreria.approve_payment')?.enabled).toBe(false);
    expect(tools.find((t) => t.name === 'tesoreria.get_invoice')?.enabled).toBe(true);

    expect(
      (await send('POST', '/upstreams', { namespace: 'tesoreria', displayName: 'x', url: finance.url }))
        .status,
    ).toBe(409);
    expect(
      (await send('POST', '/upstreams', { namespace: 'X!', displayName: 'x', url: finance.url })).status,
    ).toBe(400);
    expect((await send('POST', `/upstreams/${finance.id}/sync`)).status).toBe(200);
  });

  it('habilita o reclasifica herramientas', async () => {
    const response = await send('PATCH', '/tools/hr.update_salary', { enabled: true, riskLevel: 'high' });
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ name: 'hr.update_salary', enabled: true });
    expect((await send('PATCH', '/tools/hr.no_existe', { enabled: true })).status).toBe(404);
    expect((await send('PATCH', '/tools/hr.update_salary', {})).status).toBe(400);
  });

  it('filtra la auditoría por acción y resultado', async () => {
    const response = await send('GET', '/audit?action=admin.tool_updated&outcome=success&limit=5');
    const { events } = (await response.json()) as { events: { action: string }[] };
    expect(events.length).toBeGreaterThan(0);
    expect(events.every((e) => e.action === 'admin.tool_updated')).toBe(true);
  });
});

describe('ciclo de vida de tokens y endpoints auxiliares', () => {
  it('revocar un refresh token invalida toda la sesión', async () => {
    const session = await login('acme', 'bob@acme.test');
    const revoke = await fetch(session.discovery.as.revocation_endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: session.clientId, token: session.tokens.refresh_token! }),
    });
    expect(revoke.status).toBe(200);
    await expect(
      tokenRequest(session.discovery.as, {
        grant_type: 'refresh_token',
        client_id: session.clientId,
        refresh_token: session.tokens.refresh_token!,
      }),
    ).rejects.toMatchObject({ body: { error: 'invalid_grant' } });
  });

  it('si el usuario rechaza, el cliente recibe access_denied', async () => {
    const { as, resource } = await discover(stack.mcp);
    const redirectUri = 'http://127.0.0.1:9999/cb';
    const { client_id } = await registerClient(as, 'rechazo', redirectUri);
    const response = await fetch(as.authorization_endpoint, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        response_type: 'code',
        client_id,
        redirect_uri: redirectUri,
        code_challenge: createPkce().challenge,
        code_challenge_method: 'S256',
        resource,
        action: 'deny',
      }),
    });
    expect(new URL(response.headers.get('location')!).searchParams.get('error')).toBe('access_denied');
  });

  it('rechaza grant_type no soportados y tokens Bearer inválidos', async () => {
    const { as } = await discover(stack.mcp);
    const { client_id } = await registerClient(as, 'grant', 'http://127.0.0.1:9999/cb');
    await expect(tokenRequest(as, { grant_type: 'password', client_id })).rejects.toMatchObject({
      body: { error: 'unsupported_grant_type' },
    });
    const response = await fetch(stack.mcp, { method: 'POST', headers: { authorization: 'Bearer basura' } });
    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toContain('invalid_token');
  });

  it('expone salud, readiness y JWKS; GET /mcp no aplica en modo stateless', async () => {
    expect((await fetch(`${stack.base}/healthz`)).status).toBe(200);
    expect(await (await fetch(`${stack.base}/readyz`)).json()).toMatchObject({ status: 'ready' });
    const jwks = (await (await fetch(`${stack.base}/.well-known/jwks.json`)).json()) as { keys: unknown[] };
    expect(jwks.keys).toHaveLength(1);
    const alice = await login('acme', 'alice@acme.test');
    const get = await fetch(stack.mcp, { headers: { authorization: `Bearer ${alice.tokens.access_token}` } });
    expect(get.status).toBe(405);
  });
});

describe('login federado con el IdP corporativo (OIDC)', () => {
  const sso = (email: string, scope?: string) =>
    loginAsUser(stack.mcp, {
      tenant: 'acme',
      email,
      password: DEMO_PASSWORD,
      via: 'sso',
      ...(scope ? { scope } : {}),
    });
  let adminToken: string;
  const admin = (method: string, path: string, body?: unknown) =>
    fetch(`${stack.base}/admin/v1${path}`, {
      method,
      headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });

  beforeAll(async () => {
    adminToken = (await login('acme', 'alice@acme.test', 'admin:write audit:read')).tokens.access_token;
  });

  it('crea en su primer login a una persona del directorio y le da roles según sus grupos', async () => {
    const nina = await sso('nina@acme.test');
    const mcp = await connectMcp(stack.mcp, nina.tokens.access_token);
    expect((await mcp.listTools()).tools.map((t) => t.name)).toContain('hr.search_employees');
    await mcp.close();

    const { users } = (await (await admin('GET', '/users')).json()) as {
      users: { email: string; roles: string[]; externalId?: string }[];
    };
    expect(users.find((u) => u.email === 'nina@acme.test')).toMatchObject({
      roles: ['hr-analyst'],
      externalId: `${stack.idp}|idp-0003`,
    });
    const { events } = (await (await admin('GET', '/audit?action=auth.user_provisioned&limit=5')).json()) as {
      events: { metadata: { email: string } }[];
    };
    expect(events[0]?.metadata.email).toBe('nina@acme.test');

    // Segundo login: misma cuenta (vinculada por sub), sin duplicados.
    await sso('nina@acme.test');
    const again = (await (await admin('GET', '/users')).json()) as { users: { email: string }[] };
    expect(again.users.filter((u) => u.email === 'nina@acme.test')).toHaveLength(1);
  });

  it('vincula una cuenta existente por correo verificado y sincroniza sus roles', async () => {
    const olga = await sso('olga@acme.test', 'approvals:write');
    const inbox = await adminGet('/approvals', olga.tokens.access_token);
    expect(inbox.status).toBe(200);
    const { users } = (await (await admin('GET', '/users')).json()) as {
      users: { id: string; roles: string[]; externalId?: string }[];
    };
    expect(users.find((u) => u.id === 'usr_olga')).toMatchObject({
      roles: ['approver'],
      externalId: `${stack.idp}|idp-0002`,
    });
  });

  it('rechaza correos sin verificar, dominios ajenos y contraseñas incorrectas en el IdP', async () => {
    await expect(sso('pedro@acme.test')).rejects.toThrow(/access_denied/);
    await expect(sso('mallory@contractor.test')).rejects.toThrow(/access_denied/);
    await expect(
      loginAsUser(stack.mcp, { tenant: 'acme', email: 'nina@acme.test', password: 'mala', via: 'sso' }),
    ).rejects.toMatchObject({ status: 401 });

    const { events } = (await (
      await admin('GET', '/audit?action=auth.login&outcome=denied&limit=10')
    ).json()) as {
      events: { reason: string; metadata?: { method?: string } }[];
    };
    const reasons = events.filter((e) => e.metadata?.method === 'sso').map((e) => e.reason);
    expect(reasons).toEqual(expect.arrayContaining(['email_not_verified', 'domain_not_allowed']));
  });

  it('un tenant sin IdP no ofrece SSO y un callback sin state válido no emite nada', async () => {
    await expect(
      loginAsUser(stack.mcp, {
        tenant: 'globex',
        email: 'eve@globex.test',
        password: DEMO_PASSWORD,
        via: 'sso',
      }),
    ).rejects.toMatchObject({ status: 401 });
    const forged = await fetch(`${stack.base}/sso/callback?state=inventado&code=x`, { redirect: 'manual' });
    expect(forged.status).toBe(400);
  });

  it('administra el IdP: discovery, validación, SSO obligatorio con acceso de emergencia', async () => {
    const view = (await (await admin('GET', '/identity-provider')).json()) as Record<string, unknown>;
    expect(view).toMatchObject({ issuer: stack.idp, hasClientSecret: true });
    expect(view).not.toHaveProperty('clientSecret');

    const base = { displayName: 'Acme SSO', issuer: stack.idp, clientId: 'mcp-gateway' };
    expect(
      (await admin('PUT', '/identity-provider', { ...base, roleMappings: { 'it-admins': ['admin'] } }))
        .status,
    ).toBe(400);

    // Solo issuer: los endpoints se obtienen por OpenID Connect Discovery.
    const enforced = await admin('PUT', '/identity-provider', {
      ...base,
      allowedEmailDomains: ['acme.test'],
      roleMappings: { 'hr-team': ['hr-analyst'], approvers: ['approver'], finance: ['finance-analyst'] },
      jitProvisioning: true,
      syncRoles: true,
      enforceSso: true,
    });
    expect(enforced.status).toBe(200);
    expect(await enforced.json()).toMatchObject({ enforceSso: true, tokenEndpoint: `${stack.idp}/token` });

    await expect(login('acme', 'bob@acme.test')).rejects.toThrow(/exige iniciar sesión con SSO/);
    await expect(login('acme', 'alice@acme.test')).resolves.toBeDefined(); // break-glass de admin
    await expect(sso('nina@acme.test')).resolves.toBeDefined();
    const { events } = (await (await admin('GET', '/audit?action=auth.login&limit=10')).json()) as {
      events: { reason?: string; metadata?: { breakGlass?: boolean } }[];
    };
    expect(events.some((e) => e.reason === 'sso_required')).toBe(true);
    expect(events.some((e) => e.metadata?.breakGlass === true)).toBe(true);

    expect((await admin('PUT', '/identity-provider', { ...base, enforceSso: false })).status).toBe(200);
    expect((await admin('DELETE', '/identity-provider')).status).toBe(204);
    expect((await admin('GET', '/identity-provider')).status).toBe(404);
    await expect(login('acme', 'bob@acme.test')).resolves.toBeDefined();
  });
});

describe('clientes MCP de navegador (CORS)', () => {
  const origin = 'http://localhost:6274'; // MCP Inspector

  it('el preflight de /mcp responde sin exigir token y permite Authorization', async () => {
    const res = await fetch(stack.mcp, {
      method: 'OPTIONS',
      headers: {
        origin,
        'access-control-request-method': 'POST',
        'access-control-request-headers': 'authorization, content-type, mcp-protocol-version',
      },
    });
    expect(res.status).toBe(204);
    expect(res.headers.get('access-control-allow-origin')).toBe('*');
    expect(res.headers.get('access-control-allow-headers')).toContain('authorization');
  });

  it('el 401 expone WWW-Authenticate y el descubrimiento se puede leer cross-origin', async () => {
    const res = await fetch(stack.mcp, {
      method: 'POST',
      headers: { origin, 'content-type': 'application/json' },
      body: '{}',
    });
    expect(res.status).toBe(401);
    expect(res.headers.get('access-control-expose-headers')).toContain('WWW-Authenticate');

    const prm = await fetch(`${stack.base}/.well-known/oauth-protected-resource/mcp`, {
      headers: { origin },
    });
    expect(prm.headers.get('access-control-allow-origin')).toBe('*');
    expect(prm.headers.get('cross-origin-resource-policy')).toBe('cross-origin');
    expect(prm.headers.get('access-control-allow-credentials')).toBeNull();
  });

  it('la pantalla de login no se expone a otros orígenes', async () => {
    const res = await fetch(`${stack.base}/authorize`, { headers: { origin } });
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
  });
});

describe('credenciales de upstreams fuera de la base', () => {
  let token: string;
  const patch = (body: unknown) =>
    fetch(`${stack.base}/admin/v1/upstreams/ups_acme_finance`, {
      method: 'PATCH',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });

  beforeAll(async () => {
    token = (await login('acme', 'alice@acme.test', 'admin:write')).tokens.access_token;
  });

  it('rota la credencial a una referencia y el upstream sigue funcionando', async () => {
    process.env['MCPGW_SECRET_TNT_ACME_FINANCE_KEY'] = 'demo-upstream-key';
    const res = await patch({ headers: { 'x-upstream-key': 'env:MCPGW_SECRET_TNT_ACME_FINANCE_KEY' } });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ secretSources: { 'x-upstream-key': 'env' } });

    const svc = await tokenRequest(
      (await discover(stack.mcp)).as,
      { grant_type: 'client_credentials', scope: 'tools:call' },
      { id: DEMO_SERVICE_CLIENT.clientId, secret: DEMO_SERVICE_CLIENT.clientSecret },
    );
    const mcp = await connectMcp(stack.mcp, svc.access_token);
    const result = await mcp.callTool({
      name: 'finance.get_invoice',
      arguments: { invoiceId: 'INV-2026-003' },
    });
    expect(result.isError).toBeFalsy();
    await mcp.close();
  });

  it('rechaza referencias a secretos de otro tenant o del propio gateway', async () => {
    for (const value of [
      'env:DATABASE_URL',
      'vault:secret/mcp-gateway/tnt_globex/hr#key',
      'enc:v1:x:a.b.c',
    ]) {
      expect((await patch({ headers: { 'x-upstream-key': value } })).status, value).toBe(400);
    }
    expect((await patch({})).status).toBe(400);
  });
});
