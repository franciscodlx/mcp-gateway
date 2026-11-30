import { createHash, randomBytes } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

/**
 * Cliente OAuth 2.1 + MCP mínimo, tal como lo haría un agente real:
 * descubrimiento (RFC 9728 → RFC 8414) → registro dinámico (RFC 7591) → authorization code + PKCE
 * → MCP con Bearer. Lo usan el script de demo y los tests end-to-end.
 */

export interface AuthServerMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  revocation_endpoint: string;
}

export interface TokenSet {
  access_token: string;
  refresh_token?: string;
  expires_in: number;
  scope: string;
  token_type: string;
}

export interface Discovery {
  resource: string;
  as: AuthServerMetadata;
}

export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly body: unknown,
  ) {
    super(`HTTP ${status}: ${JSON.stringify(body)}`);
  }
}

async function jsonOrThrow<T>(response: Response): Promise<T> {
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) throw new HttpError(response.status, body);
  return body as T;
}

/** Descubre el Authorization Server a partir del 401 del recurso MCP. */
export async function discover(mcpUrl: string): Promise<Discovery> {
  const probe = await fetch(mcpUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  const header = probe.headers.get('www-authenticate') ?? '';
  const metadataUrl = /resource_metadata="([^"]+)"/.exec(header)?.[1];
  if (probe.status !== 401 || !metadataUrl) throw new Error('El recurso no anunció resource_metadata.');

  const prm = await jsonOrThrow<{ resource: string; authorization_servers: string[] }>(
    await fetch(metadataUrl),
  );
  const issuer = prm.authorization_servers[0];
  if (!issuer) throw new Error('El recurso no declara authorization_servers.');
  const as = await jsonOrThrow<AuthServerMetadata>(
    await fetch(`${issuer}/.well-known/oauth-authorization-server`),
  );
  return { resource: prm.resource, as };
}

export async function registerClient(as: AuthServerMetadata, clientName: string, redirectUri: string) {
  if (!as.registration_endpoint) throw new Error('El servidor no soporta registro dinámico.');
  return jsonOrThrow<{ client_id: string }>(
    await fetch(as.registration_endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_name: clientName,
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    }),
  );
}

export function createPkce() {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

export interface LoginInput {
  tenant: string;
  email: string;
  password: string;
  scope?: string;
  /** `sso`: pulsa «Autorizar con el SSO de mi organización» y se autentica en el IdP. */
  via?: 'password' | 'sso';
}

/**
 * Simula al usuario en el navegador: abre /authorize, envía el formulario y captura el `code`
 * del redirect (sin seguirlo).
 */
export async function authorize(
  discovery: Discovery,
  clientId: string,
  redirectUri: string,
  login: LoginInput,
): Promise<{ code: string; verifier: string }> {
  const pkce = createPkce();
  const state = randomBytes(8).toString('hex');
  const params = {
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    code_challenge: pkce.challenge,
    code_challenge_method: 'S256',
    scope: login.scope ?? 'tools:read tools:call',
    state,
    resource: discovery.resource,
  };
  const page = await fetch(
    `${discovery.as.authorization_endpoint}?${new URLSearchParams(params).toString()}`,
  );
  if (page.status !== 200) throw new HttpError(page.status, await page.text());

  const location =
    login.via === 'sso'
      ? await loginThroughIdp(discovery, params, login)
      : await postForm(discovery.as.authorization_endpoint, {
          ...params,
          tenant: login.tenant,
          email: login.email,
          password: login.password,
          action: 'approve',
        });

  const callback = new URL(location);
  if (callback.searchParams.get('state') !== state) throw new Error('state no coincide (posible CSRF).');
  if (callback.searchParams.get('iss') !== discovery.as.issuer) throw new Error('iss no coincide (mix-up).');
  const code = callback.searchParams.get('code');
  if (!code)
    throw new Error(`Autorización rechazada: ${callback.searchParams.get('error') ?? 'desconocido'}`);
  return { code, verifier: pkce.verifier };
}

/** POST de formulario sin seguir el redirect; devuelve el `Location`. */
async function postForm(url: string, fields: Record<string, string>, expected = 303): Promise<string> {
  const response = await fetch(url, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields),
  });
  const location = response.headers.get('location');
  if (response.status !== expected || !location) throw new HttpError(response.status, await response.text());
  return location;
}

/**
 * Lo que hace el navegador en el login federado:
 * gateway (/authorize, action=sso) → IdP (login) → gateway (/sso/callback) → redirect_uri del agente.
 */
async function loginThroughIdp(
  discovery: Discovery,
  params: Record<string, string>,
  login: LoginInput,
): Promise<string> {
  const idpAuthorize = new URL(
    await postForm(discovery.as.authorization_endpoint, { ...params, tenant: login.tenant, action: 'sso' }),
  );
  const page = await fetch(idpAuthorize);
  if (page.status !== 200) throw new HttpError(page.status, await page.text());

  const gatewayCallback = await postForm(
    `${idpAuthorize.origin}${idpAuthorize.pathname}`,
    {
      ...Object.fromEntries(idpAuthorize.searchParams),
      username: login.email,
      password: login.password,
      action: 'login',
    },
    302,
  );
  const back = await fetch(gatewayCallback, { redirect: 'manual' });
  const location = back.headers.get('location');
  if (back.status !== 303 || !location) throw new HttpError(back.status, await back.text());
  return location;
}

export async function tokenRequest(
  as: AuthServerMetadata,
  body: Record<string, string>,
  basicAuth?: { id: string; secret: string },
): Promise<TokenSet> {
  return jsonOrThrow<TokenSet>(
    await fetch(as.token_endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...(basicAuth
          ? {
              authorization: `Basic ${Buffer.from(`${basicAuth.id}:${basicAuth.secret}`).toString('base64')}`,
            }
          : {}),
      },
      body: new URLSearchParams(body),
    }),
  );
}

const registeredClients = new Map<string, string>();

/** Flujo completo para un usuario: devuelve tokens listos para usar. */
export async function loginAsUser(
  mcpUrl: string,
  login: LoginInput,
  clientName = 'Agente demo',
): Promise<{
  discovery: Discovery;
  clientId: string;
  tokens: TokenSet;
}> {
  const redirectUri = 'http://127.0.0.1:8765/callback';
  const discovery = await discover(mcpUrl);
  // Como un cliente MCP real: se registra una vez y reutiliza su client_id.
  const cacheKey = `${discovery.as.issuer}|${clientName}`;
  let clientId = registeredClients.get(cacheKey);
  if (!clientId) {
    clientId = (await registerClient(discovery.as, clientName, redirectUri)).client_id;
    registeredClients.set(cacheKey, clientId);
  }
  const { code, verifier } = await authorize(discovery, clientId, redirectUri, login);
  const tokens = await tokenRequest(discovery.as, {
    grant_type: 'authorization_code',
    client_id: clientId,
    code,
    redirect_uri: redirectUri,
    code_verifier: verifier,
    resource: discovery.resource,
  });
  return { discovery, clientId, tokens };
}

export async function connectMcp(mcpUrl: string, accessToken: string): Promise<Client> {
  const client = new Client({ name: 'demo-agent', version: '1.0.0' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(mcpUrl), {
      requestInit: { headers: { authorization: `Bearer ${accessToken}` } },
    }),
  );
  return client;
}

/** Texto plano del primer bloque de contenido de un resultado MCP. */
export function textOf(result: unknown): string {
  const content = (result as { content?: { type: string; text?: string }[] }).content;
  const first = content?.[0];
  return first?.type === 'text' ? (first.text ?? '') : JSON.stringify(content);
}
