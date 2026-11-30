import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import express, { type Express, type Request, type Response } from 'express';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWK } from 'jose';

/**
 * IdP corporativo de demostración (OpenID Connect, solo authorization code + PKCE S256).
 * Simula el directorio de Acme (Entra ID, Okta, Keycloak…) para probar el login federado
 * del gateway sin depender de un proveedor externo. NO usar fuera de desarrollo.
 */

export interface DirectoryUser {
  readonly sub: string;
  readonly email: string;
  readonly name: string;
  readonly emailVerified: boolean;
  readonly groups: readonly string[];
}

export const DEMO_IDP_PASSWORD = 'Passw0rd!';

export const DIRECTORY: readonly DirectoryUser[] = [
  {
    sub: 'idp-0001',
    email: 'alice@acme.test',
    name: 'Alice Admin',
    emailVerified: true,
    groups: ['it-admins'],
  },
  { sub: 'idp-0002', email: 'olga@acme.test', name: 'Olga Ruiz', emailVerified: true, groups: ['approvers'] },
  {
    sub: 'idp-0003',
    email: 'nina@acme.test',
    name: 'Nina Paredes',
    emailVerified: true,
    groups: ['hr-team'],
  },
  {
    sub: 'idp-0004',
    email: 'pedro@acme.test',
    name: 'Pedro Sin Verificar',
    emailVerified: false,
    groups: ['hr-team'],
  },
  {
    sub: 'idp-0005',
    email: 'mallory@contractor.test',
    name: 'Mallory (externa)',
    emailVerified: true,
    groups: ['finance'],
  },
];

export interface DemoIdpOptions {
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUris: readonly string[];
}

interface PendingCode {
  readonly user: DirectoryUser;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly nonce?: string;
  readonly expiresAt: number;
}

const escape = (v: string) =>
  v.replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c,
  );

const safeEqual = (a: string, b: string) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

const AUTH_FIELDS = [
  'client_id',
  'redirect_uri',
  'response_type',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
];

export async function createDemoIdpApp(options: DemoIdpOptions): Promise<Express> {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const publicJwk: JWK = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(publicJwk);
  const codes = new Map<string, PendingCode>();
  const signer: CryptoKey = privateKey;

  const app = express();
  app.disable('x-powered-by');
  app.use(express.urlencoded({ extended: false, limit: '16kb' }));

  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok' });
  });

  app.get('/.well-known/openid-configuration', (_req, res) => {
    res.json({
      issuer: options.issuer,
      authorization_endpoint: `${options.issuer}/authorize`,
      token_endpoint: `${options.issuer}/token`,
      jwks_uri: `${options.issuer}/jwks`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['ES256'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic'],
      scopes_supported: ['openid', 'email', 'profile'],
      claims_supported: ['sub', 'email', 'email_verified', 'name', 'groups'],
    });
  });

  app.get('/jwks', (_req, res) => {
    res.json({ keys: [{ ...publicJwk, kid, alg: 'ES256', use: 'sig' }] });
  });

  const field = (source: unknown, name: string) => {
    const value = (source as Record<string, unknown>)[name];
    return typeof value === 'string' ? value : '';
  };

  /** Errores que no deben redirigir (cliente o redirect_uri no confiables). */
  const validateClient = (source: unknown): string | null => {
    if (field(source, 'client_id') !== options.clientId) return 'client_id desconocido.';
    if (!options.redirectUris.includes(field(source, 'redirect_uri'))) return 'redirect_uri no registrado.';
    if (field(source, 'response_type') !== 'code') return 'Solo response_type=code.';
    if (field(source, 'code_challenge_method') !== 'S256' || !field(source, 'code_challenge')) {
      return 'PKCE S256 obligatorio.';
    }
    if (!field(source, 'scope').split(' ').includes('openid')) return 'Falta el scope openid.';
    return null;
  };

  const loginPage = (source: unknown, error?: string) => {
    const hidden = AUTH_FIELDS.map(
      (f) => `<input type="hidden" name="${f}" value="${escape(field(source, f))}">`,
    ).join('');
    const users = DIRECTORY.map(
      (u) =>
        `<li><code>${escape(u.email)}</code> — ${escape(u.groups.join(', '))}${u.emailVerified ? '' : ' (correo sin verificar)'}</li>`,
    ).join('');
    return `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Acme SSO</title>
<style>body{font:15px/1.5 system-ui,sans-serif;background:#10243e;color:#10243e;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
main{background:#fff;border-radius:12px;padding:28px;max-width:420px;width:100%}h1{margin:0 0 4px;font-size:20px}label{display:block;font-weight:600;font-size:13px;margin:12px 0 4px}
input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #c9d1db;border-radius:8px;font:inherit}.row{display:flex;gap:8px;margin-top:18px}
button{flex:1;padding:10px;border-radius:8px;border:1px solid #c9d1db;font:inherit;font-weight:600;cursor:pointer;background:#fff}button.p{background:#0b5cad;color:#fff;border-color:#0b5cad}
.e{color:#b42318;background:#fdecea;padding:8px 10px;border-radius:8px}small{color:#5b6470}ul{padding-left:18px;font-size:13px}</style></head><body><main>
<h1>Acme · Inicio de sesión corporativo</h1><small>IdP de demostración (OpenID Connect)</small>
${error ? `<p class="e">${escape(error)}</p>` : ''}
<form method="post" action="/authorize">${hidden}
<label for="u">Correo</label><input id="u" name="username" type="email" required autocomplete="username">
<label for="p">Contraseña</label><input id="p" name="password" type="password" required autocomplete="current-password">
<div class="row"><button name="action" value="cancel" formnovalidate>Cancelar</button><button class="p" name="action" value="login">Entrar</button></div>
</form><p><small>Directorio demo (contraseña <code>${DEMO_IDP_PASSWORD}</code>):</small></p><ul>${users}</ul></main></body></html>`;
  };

  const backToClient = (res: Response, source: unknown, params: Record<string, string>) => {
    const url = new URL(field(source, 'redirect_uri'));
    for (const [k, v] of Object.entries({ ...params, state: field(source, 'state') })) {
      if (v) url.searchParams.set(k, v);
    }
    res.redirect(302, url.toString());
  };

  app.get('/authorize', (req: Request, res: Response) => {
    const problem = validateClient(req.query);
    if (problem) {
      res.status(400).type('text').send(problem);
      return;
    }
    res.type('html').send(loginPage(req.query));
  });

  app.post('/authorize', (req: Request, res: Response) => {
    const problem = validateClient(req.body);
    if (problem) {
      res.status(400).type('text').send(problem);
      return;
    }
    if (field(req.body, 'action') === 'cancel') {
      backToClient(res, req.body, { error: 'access_denied' });
      return;
    }
    const email = field(req.body, 'username').trim().toLowerCase();
    const user = DIRECTORY.find((u) => u.email === email);
    if (!user || !safeEqual(field(req.body, 'password'), DEMO_IDP_PASSWORD)) {
      res.status(401).type('html').send(loginPage(req.body, 'Usuario o contraseña incorrectos.'));
      return;
    }
    const code = randomBytes(24).toString('base64url');
    const nonce = field(req.body, 'nonce');
    codes.set(code, {
      user,
      redirectUri: field(req.body, 'redirect_uri'),
      codeChallenge: field(req.body, 'code_challenge'),
      ...(nonce ? { nonce } : {}),
      expiresAt: Date.now() + 60_000,
    });
    backToClient(res, req.body, { code, iss: options.issuer });
  });

  app.post('/token', async (req: Request, res: Response) => {
    const fail = (status: number, error: string) => {
      res.status(status).json({ error });
    };
    const header = req.get('authorization') ?? '';
    const [id, secret] = Buffer.from(header.replace(/^Basic /, ''), 'base64')
      .toString('utf8')
      .split(':')
      .map((part) => decodeURIComponent(part));
    if (
      !header.startsWith('Basic ') ||
      id !== options.clientId ||
      !safeEqual(secret ?? '', options.clientSecret)
    ) {
      fail(401, 'invalid_client');
      return;
    }
    if (field(req.body, 'grant_type') !== 'authorization_code') {
      fail(400, 'unsupported_grant_type');
      return;
    }
    const code = field(req.body, 'code');
    const pending = codes.get(code);
    codes.delete(code); // un solo uso
    const verifier = field(req.body, 'code_verifier');
    if (
      !pending ||
      pending.expiresAt < Date.now() ||
      pending.redirectUri !== field(req.body, 'redirect_uri') ||
      createHash('sha256').update(verifier).digest('base64url') !== pending.codeChallenge
    ) {
      fail(400, 'invalid_grant');
      return;
    }
    const { user } = pending;
    const idToken = await new SignJWT({
      email: user.email,
      email_verified: user.emailVerified,
      name: user.name,
      groups: user.groups,
      ...(pending.nonce ? { nonce: pending.nonce } : {}),
    })
      .setProtectedHeader({ alg: 'ES256', kid, typ: 'JWT' })
      .setIssuer(options.issuer)
      .setAudience(options.clientId)
      .setSubject(user.sub)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(signer);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ token_type: 'Bearer', access_token: randomUUID(), expires_in: 300, id_token: idToken });
  });

  return app;
}
