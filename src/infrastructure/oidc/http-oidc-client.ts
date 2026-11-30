import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from 'jose';
import { type OidcClient, type OidcEndpoints } from '../../application/ports/oidc.js';
import { type SecretResolver } from '../../application/ports/secrets.js';
import { type ExternalIdentity, type IdentityProvider } from '../../domain/identity/identity-provider.js';
import { IDP_CLIENT_SECRET_PURPOSE } from '../../domain/secrets/secret-ref.js';
import { AuthenticationError, UpstreamError } from '../../domain/shared/errors.js';

/** Algoritmos asimétricos aceptados para ID tokens (nunca `none` ni HMAC con el secreto). */
const ID_TOKEN_ALGS = ['RS256', 'PS256', 'ES256', 'ES384', 'EdDSA'];

/** Relying Party OIDC sobre `fetch` + `jose`. Cachea el JWKS de cada IdP (con rotación de claves). */
export class HttpOidcClient implements OidcClient {
  private readonly jwks = new Map<string, JWTVerifyGetKey>();

  constructor(
    private readonly options: { timeoutMs?: number; fetchFn?: typeof fetch; secrets?: SecretResolver } = {},
  ) {}

  async discover(issuer: string): Promise<OidcEndpoints> {
    const url = `${issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;
    const body = await this.getJson(url);
    const pick = (field: string) => {
      const value = body[field];
      if (typeof value !== 'string') throw new UpstreamError(`Discovery del IdP sin "${field}".`);
      return value;
    };
    return {
      issuer: pick('issuer'),
      authorizationEndpoint: pick('authorization_endpoint'),
      tokenEndpoint: pick('token_endpoint'),
      jwksUri: pick('jwks_uri'),
    };
  }

  async exchangeCode(
    idp: IdentityProvider,
    input: { code: string; redirectUri: string; codeVerifier: string },
  ): Promise<string> {
    const clientSecret = this.options.secrets
      ? await this.options.secrets.resolve(idp.clientSecret, {
          tenantId: idp.tenantId,
          purpose: IDP_CLIENT_SECRET_PURPOSE,
        })
      : idp.clientSecret;
    const basic = Buffer.from(
      `${encodeURIComponent(idp.clientId)}:${encodeURIComponent(clientSecret)}`,
    ).toString('base64');
    const response = await this.fetch(idp.tokenEndpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
        authorization: `Basic ${basic}`,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: input.code,
        redirect_uri: input.redirectUri,
        code_verifier: input.codeVerifier,
      }),
    });
    const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok) {
      throw new AuthenticationError(
        `El IdP rechazó el código (${response.status} ${typeof body['error'] === 'string' ? body['error'] : ''}).`,
      );
    }
    const idToken = body['id_token'];
    if (typeof idToken !== 'string') throw new AuthenticationError('El IdP no devolvió id_token.');
    return idToken;
  }

  async verifyIdToken(idp: IdentityProvider, idToken: string, nonce: string): Promise<ExternalIdentity> {
    let payload: Record<string, unknown>;
    try {
      ({ payload } = await jwtVerify(idToken, this.keysFor(idp.jwksUri), {
        issuer: idp.issuer,
        audience: idp.clientId,
        algorithms: ID_TOKEN_ALGS,
        clockTolerance: 30,
        requiredClaims: ['sub', 'exp', 'iat'],
      }));
    } catch (error) {
      throw new AuthenticationError(
        `ID token inválido: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }
    if (payload['nonce'] !== nonce)
      throw new AuthenticationError('ID token con nonce incorrecto (posible replay).');

    const { sub, email, name } = payload;
    if (typeof sub !== 'string' || typeof email !== 'string' || !email.includes('@')) {
      throw new AuthenticationError('El ID token no trae sub y email.');
    }
    const rawGroups = payload[idp.groupsClaim];
    const groups = Array.isArray(rawGroups)
      ? rawGroups.filter((g): g is string => typeof g === 'string')
      : typeof rawGroups === 'string'
        ? [rawGroups]
        : [];
    return {
      issuer: idp.issuer,
      subject: sub,
      email,
      emailVerified: payload['email_verified'] === true,
      ...(typeof name === 'string' && name ? { name } : {}),
      groups,
    };
  }

  private keysFor(jwksUri: string): JWTVerifyGetKey {
    let keys = this.jwks.get(jwksUri);
    if (!keys) {
      keys = createRemoteJWKSet(new URL(jwksUri), { timeoutDuration: this.options.timeoutMs ?? 5_000 });
      this.jwks.set(jwksUri, keys);
    }
    return keys;
  }

  private async getJson(url: string): Promise<Record<string, unknown>> {
    const response = await this.fetch(url, { headers: { accept: 'application/json' } });
    if (!response.ok) throw new UpstreamError(`El IdP respondió ${response.status} en ${url}.`);
    return (await response.json()) as Record<string, unknown>;
  }

  private async fetch(url: string, init: RequestInit): Promise<Response> {
    try {
      return await (this.options.fetchFn ?? fetch)(url, {
        ...init,
        redirect: 'error',
        signal: AbortSignal.timeout(this.options.timeoutMs ?? 5_000),
      });
    } catch (error) {
      throw new UpstreamError(`No se pudo contactar al IdP (${new URL(url).host}).`, { cause: error });
    }
  }
}
