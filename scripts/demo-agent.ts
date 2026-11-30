/**
 * Recorrido guiado de las capacidades del gateway contra una instancia levantada.
 *   pnpm demo            (usa GATEWAY_URL o http://localhost:7400)
 */
import { connectMcp, discover, HttpError, loginAsUser, textOf, tokenRequest } from './lib/agent-client.js';

const GATEWAY = (process.env['GATEWAY_URL'] ?? 'http://localhost:7400').replace(/\/$/, '');
const MCP = `${GATEWAY}/mcp`;
const PASSWORD = 'Passw0rd!';

const title = (text: string) => {
  console.log(`\n\x1b[1;36m━━ ${text}\x1b[0m`);
};
const ok = (text: string) => {
  console.log(`  \x1b[32m✔\x1b[0m ${text}`);
};
const no = (text: string) => {
  console.log(`  \x1b[31m✘\x1b[0m ${text}`);
};
const info = (text: string) => {
  console.log(`    \x1b[2m${text}\x1b[0m`);
};

async function asUser(tenant: string, email: string, scope?: string) {
  const session = await loginAsUser(MCP, { tenant, email, password: PASSWORD, ...(scope ? { scope } : {}) });
  const mcp = await connectMcp(MCP, session.tokens.access_token);
  return { ...session, mcp };
}

async function call(
  mcp: Awaited<ReturnType<typeof connectMcp>>,
  name: string,
  args: Record<string, unknown> = {},
) {
  const result = await mcp.callTool({ name, arguments: args });
  const text = textOf(result);
  if (result.isError) no(`${name} → ${text}`);
  else ok(`${name} → ${text.replace(/\s+/g, ' ').slice(0, 140)}`);
  return result;
}

async function main(): Promise<void> {
  title('1. Descubrimiento OAuth (RFC 9728 → RFC 8414)');
  const discovery = await discover(MCP);
  ok(`Recurso protegido: ${discovery.resource}`);
  ok(`Authorization Server: ${discovery.as.issuer}`);

  title('2. Bob (acme, analista) — registro dinámico + PKCE + permisos por herramienta');
  const bob = await asUser('acme', 'bob@acme.test');
  ok(`Token emitido para client_id=${bob.clientId} (scope: ${bob.tokens.scope})`);
  const bobTools = await bob.mcp.listTools();
  info(`Ve ${bobTools.tools.length} herramientas: ${bobTools.tools.map((t) => t.name).join(', ')}`);
  await call(bob.mcp, 'hr.search_employees', { query: 'ingeniería' });
  await call(bob.mcp, 'hr.get_employee', { employeeId: 'E-100' });
  info('↑ denegado por excepción a nivel de usuario (deny hr.get_employee)');
  await call(bob.mcp, 'finance.approve_payment', { invoiceId: 'INV-2026-001' });
  info('↑ riesgo alto: el comodín finance.* no la concede');

  title('3. Carol (pagos) + Olga (aprobadora) — riesgo alto con aprobación humana (four-eyes)');
  const carol = await asUser('acme', 'carol@acme.test');
  await call(carol.mcp, 'finance.list_overdue_invoices');
  const payment = { invoiceId: 'INV-2026-001', comment: 'OK demo' };
  const requested = await call(carol.mcp, 'finance.approve_payment', payment);
  const { approvalId } = requested.structuredContent as { approvalId: string };
  info('↑ no se ejecuta: queda una solicitud ligada a estos argumentos exactos');

  const olga = await loginAsUser(MCP, {
    tenant: 'acme',
    email: 'olga@acme.test',
    password: PASSWORD,
    scope: 'approvals:write',
  });
  const olgaHeaders = {
    authorization: `Bearer ${olga.tokens.access_token}`,
    'content-type': 'application/json',
  };
  const inbox = (await (
    await fetch(`${GATEWAY}/admin/v1/approvals?status=pending`, { headers: olgaHeaders })
  ).json()) as { approvals: { id: string; toolName: string; requester: { displayName: string } }[] };
  for (const a of inbox.approvals)
    info(`Bandeja de Olga: ${a.id} ${a.toolName} (de ${a.requester.displayName})`);
  const decision = await fetch(`${GATEWAY}/admin/v1/approvals/${approvalId}/decision`, {
    method: 'POST',
    headers: olgaHeaders,
    body: JSON.stringify({ decision: 'approve', note: 'Factura verificada' }),
  });
  (decision.ok ? ok : no)(`Olga aprueba ${approvalId} → HTTP ${decision.status}`);
  await call(carol.mcp, 'finance.approve_payment', payment);
  info('↑ Carol reintenta con los mismos argumentos: se ejecuta y la aprobación se consume');
  await call(carol.mcp, 'finance.approve_payment', payment);
  info('↑ un segundo intento necesita otra aprobación (uso único)');

  info('Cuota por herramienta: hr.* admite 20 llamadas/min por usuario…');
  let rejected: Awaited<ReturnType<typeof bob.mcp.callTool>> | undefined;
  for (let i = 0; i < 21 && !rejected; i++) {
    const result = await bob.mcp.callTool({ name: 'hr.search_employees', arguments: { query: 'a' } });
    if (result.isError) rejected = result;
  }
  if (rejected) no(`hr.search_employees → ${textOf(rejected)}`);

  title('4. Frank (globex) — aislamiento multi-tenant');
  const frank = await asUser('globex', 'frank@globex.test');
  const frankTools = await frank.mcp.listTools();
  info(`Ve ${frankTools.tools.length} herramienta(s): ${frankTools.tools.map((t) => t.name).join(', ')}`);
  await call(frank.mcp, 'hr.search_employees', { query: 'a' });
  info('↑ solo datos de Globex, aunque el upstream es compartido');
  await call(frank.mcp, 'finance.get_invoice', { invoiceId: 'INV-2026-001' });

  title('5. Agente de servicio (client_credentials)');
  const svc = await tokenRequest(
    discovery.as,
    { grant_type: 'client_credentials', scope: 'tools:read tools:call' },
    { id: 'svc-reporting-bot', secret: 'demo-service-secret-change-me' },
  );
  const svcMcp = await connectMcp(MCP, svc.access_token);
  info(`Herramientas: ${(await svcMcp.listTools()).tools.map((t) => t.name).join(', ')}`);
  await call(svcMcp, 'finance.get_invoice', { invoiceId: 'INV-2026-003' });

  title('6. Rotación de refresh token y detección de reutilización');
  const original = bob.tokens.refresh_token ?? '';
  const rotated = await tokenRequest(discovery.as, {
    grant_type: 'refresh_token',
    client_id: bob.clientId,
    refresh_token: original,
  });
  ok('Refresh OK: se emitió un refresh token nuevo y el anterior quedó rotado');
  try {
    await tokenRequest(discovery.as, {
      grant_type: 'refresh_token',
      client_id: bob.clientId,
      refresh_token: original,
    });
  } catch (error) {
    if (error instanceof HttpError) no(`Reuso del token viejo → ${JSON.stringify(error.body)}`);
  }
  try {
    await tokenRequest(discovery.as, {
      grant_type: 'refresh_token',
      client_id: bob.clientId,
      refresh_token: rotated.refresh_token ?? '',
    });
  } catch (error) {
    if (error instanceof HttpError) no(`Toda la familia quedó revocada → ${JSON.stringify(error.body)}`);
  }

  title('7. Alice (admin) — auditoría con cadena de hashes y anclaje externo');
  const alice = await loginAsUser(MCP, {
    tenant: 'acme',
    email: 'alice@acme.test',
    password: PASSWORD,
    scope: 'tools:read audit:read admin:write',
  });
  const headers = { authorization: `Bearer ${alice.tokens.access_token}` };
  const audit = (await (
    await fetch(`${GATEWAY}/admin/v1/audit?action=tool.call&limit=8`, { headers })
  ).json()) as {
    events: { sequence: number; outcome: string; resource: string; actor: { id: string }; reason?: string }[];
  };
  for (const e of audit.events) {
    info(`#${e.sequence} ${e.outcome.padEnd(12)} ${e.resource.padEnd(28)} ${e.actor.id} ${e.reason ?? ''}`);
  }
  const verify = (await (await fetch(`${GATEWAY}/admin/v1/audit/verify`, { headers })).json()) as {
    valid: boolean;
    checked: number;
  };
  (verify.valid ? ok : no)(
    `Integridad de la cadena: ${verify.valid ? 'válida' : 'ROTA'} (${verify.checked} eventos)`,
  );
  const issued = (await (
    await fetch(`${GATEWAY}/admin/v1/audit/checkpoints`, { method: 'POST', headers })
  ).json()) as { checkpoint: { sequence: number; hash: string }; jws: string };
  ok(`Checkpoint firmado: evento #${issued.checkpoint.sequence} = ${issued.checkpoint.hash.slice(0, 16)}…`);
  info('Guárdalo fuera de la base (SIEM, bucket WORM); cualquiera lo verifica con el JWKS público.');
  const anchored = (await (
    await fetch(`${GATEWAY}/admin/v1/audit/checkpoints/verify`, {
      method: 'POST',
      headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify({ jws: issued.jws }),
    })
  ).json()) as { valid: boolean; problem?: string };
  (anchored.valid ? ok : no)(
    `El checkpoint coincide con la base: ${anchored.valid ? 'sí' : anchored.problem}`,
  );

  title('8. SSO corporativo (OIDC) — alta automática, grupos → roles y reglas de confianza');
  const nina = await loginAsUser(MCP, {
    tenant: 'acme',
    email: 'nina@acme.test',
    password: PASSWORD,
    via: 'sso',
  });
  ok(
    'Nina inició sesión en el IdP de Acme; el gateway validó su ID token y la creó (grupo hr-team → hr-analyst)',
  );
  const ninaMcp = await connectMcp(MCP, nina.tokens.access_token);
  info(`Ve: ${(await ninaMcp.listTools()).tools.map((t) => t.name).join(', ')}`);
  await call(ninaMcp, 'hr.search_employees', { query: 'Ana' });
  await ninaMcp.close();
  for (const email of ['pedro@acme.test', 'mallory@contractor.test']) {
    try {
      await loginAsUser(MCP, { tenant: 'acme', email, password: PASSWORD, via: 'sso' });
      no(`${email} no debería haber entrado`);
    } catch (error) {
      no(`${email} → ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  info('↑ correo sin verificar / dominio ajeno: el gateway rechaza aunque el IdP los haya autenticado');

  title('9. Secretos fuera de la base — Vault, cifrado y aislamiento por tenant');
  const admin = await loginAsUser(MCP, {
    tenant: 'acme',
    email: 'alice@acme.test',
    password: PASSWORD,
    scope: 'admin:write',
  });
  const adminHeaders = {
    authorization: `Bearer ${admin.tokens.access_token}`,
    'content-type': 'application/json',
  };
  const patchFinance = (headers: Record<string, string>) =>
    fetch(`${GATEWAY}/admin/v1/upstreams/ups_acme_finance`, {
      method: 'PATCH',
      headers: adminHeaders,
      body: JSON.stringify({ headers }),
    });
  const ready = (await (await fetch(`${GATEWAY}/readyz`)).json()) as { checks: { name: string }[] };
  if (ready.checks.some((c) => c.name === 'vault')) {
    const rotated = await patchFinance({
      'x-upstream-key': 'vault:secret/mcp-gateway/tnt_acme/finance#upstream_key',
    });
    const view = (await rotated.json()) as { secretSources: Record<string, string> };
    (rotated.ok ? ok : no)(`Credencial de Finanzas → Vault (${JSON.stringify(view.secretSources)})`);
    const svc2 = await tokenRequest(
      discovery.as,
      { grant_type: 'client_credentials', scope: 'tools:call' },
      { id: 'svc-reporting-bot', secret: 'demo-service-secret-change-me' },
    );
    const svc2Mcp = await connectMcp(MCP, svc2.access_token);
    await call(svc2Mcp, 'finance.get_invoice', { invoiceId: 'INV-2026-003' });
    info('↑ el gateway leyó la credencial de Vault al conectar; la base solo guarda la referencia');
    await svc2Mcp.close();
  } else {
    info('Vault no configurado en esta instancia (usa docker compose para verlo).');
  }
  const { upstreams } = (await (
    await fetch(`${GATEWAY}/admin/v1/upstreams`, { headers: adminHeaders })
  ).json()) as {
    upstreams: { namespace: string; secretSources: Record<string, string> }[];
  };
  for (const u of upstreams) info(`Upstream ${u.namespace}: ${JSON.stringify(u.secretSources)}`);
  for (const value of ['env:DATABASE_URL', 'vault:secret/mcp-gateway/tnt_globex/hr#key']) {
    const res = await patchFinance({ 'x-upstream-key': value });
    const body = (await res.json()) as { error_description?: string };
    no(`${value} → ${res.status} ${body.error_description ?? ''}`);
  }
  info('↑ un admin no puede apuntar a secretos del gateway ni de otro tenant');

  await Promise.all([bob.mcp.close(), carol.mcp.close(), frank.mcp.close(), svcMcp.close()]);
  console.log('\nListo. Explora más con el MCP Inspector o la API /admin/v1 (ver README).\n');
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
