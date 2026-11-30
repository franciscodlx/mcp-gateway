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

  title('3. Carol (acme, aprobadora) — herramienta de riesgo alto + límite por herramienta');
  const carol = await asUser('acme', 'carol@acme.test');
  await call(carol.mcp, 'finance.list_overdue_invoices');
  await call(carol.mcp, 'finance.approve_payment', { invoiceId: 'INV-2026-001', comment: 'OK demo' });
  for (let i = 0; i < 3; i++) await call(carol.mcp, 'finance.approve_payment', { invoiceId: 'INV-2026-002' });
  info('↑ cuota de finance.approve_payment: 3/min por usuario');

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

  title('7. Alice (admin) — auditoría con cadena de hashes');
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

  await Promise.all([bob.mcp.close(), carol.mcp.close(), frank.mcp.close(), svcMcp.close()]);
  console.log('\nListo. Explora más con el MCP Inspector o la API /admin/v1 (ver README).\n');
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
