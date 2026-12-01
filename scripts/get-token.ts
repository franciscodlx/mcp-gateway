/**
 * Obtiene un access token de usuario por el flujo OAuth real (registro + PKCE + login) y lo
 * imprime en stdout, para usar la API desde la terminal:
 *
 *   TOKEN=$(pnpm --silent auth:token acme alice@acme.test "audit:read admin:write")
 *   curl -H "Authorization: Bearer $TOKEN" localhost:7400/admin/v1/me
 *
 * Variables: GATEWAY_URL (http://localhost:7400), DEMO_PASSWORD (Passw0rd!), VIA=sso para entrar por el IdP.
 */
import { loginAsUser } from './lib/agent-client.js';

const [tenant, email, scope] = process.argv.slice(2);
if (!tenant || !email) {
  console.error('Uso: pnpm --silent auth:token <tenant> <email> ["scope1 scope2"]');
  process.exit(2);
}
const gateway = (process.env['GATEWAY_URL'] ?? 'http://localhost:7400').replace(/\/$/, '');
try {
  const { tokens } = await loginAsUser(`${gateway}/mcp`, {
    tenant,
    email,
    password: process.env['DEMO_PASSWORD'] ?? 'Passw0rd!',
    ...(scope ? { scope } : {}),
    ...(process.env['VIA'] === 'sso' ? { via: 'sso' as const } : {}),
  });
  process.stdout.write(`${tokens.access_token}\n`);
} catch (error) {
  console.error(error instanceof Error ? error.message.slice(0, 300) : error);
  process.exit(1);
}
