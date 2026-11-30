import { DEFAULT_SCOPES, parseScopes, type Scope } from '../../domain/access/scopes.js';
import { isValidCodeChallenge } from '../../domain/oauth/pkce.js';
import { isRedirectUriAllowed } from '../../domain/oauth/redirect-uri.js';
import { type OAuthClient } from '../../domain/oauth/oauth-client.js';
import { type AuthenticateUser } from '../auth/authenticate-user.js';
import { type AuthorizationCodeRepository, type OAuthClientRepository } from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';
import { type SecretGenerator } from '../ports/security.js';
import { type Clock, type IdGenerator } from '../ports/system.js';
import { AuthorizationRedirectError, OAuthError } from './oauth-error.js';
import { type OAuthSettings } from './oauth-settings.js';

/** Parámetros crudos de /authorize (query string o campos ocultos del formulario). */
export interface AuthorizationParams {
  readonly responseType?: string;
  readonly clientId?: string;
  readonly redirectUri?: string;
  readonly codeChallenge?: string;
  readonly codeChallengeMethod?: string;
  readonly scope?: string;
  readonly state?: string;
  readonly resource?: string;
}

export interface ValidatedAuthorizationRequest {
  readonly client: OAuthClient;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly scopes: readonly Scope[];
  readonly state?: string;
  readonly resource: string;
}

/**
 * Valida una petición de autorización OAuth 2.1:
 * - solo `response_type=code` (sin flujo implícito),
 * - PKCE obligatorio con S256,
 * - redirect_uri con coincidencia exacta,
 * - `resource` (RFC 8707) debe ser este gateway — el token no sirve para otros recursos.
 */
export class ValidateAuthorizationRequest {
  constructor(
    private readonly deps: {
      clients: OAuthClientRepository;
      settings: OAuthSettings;
    },
  ) {}

  async execute(params: AuthorizationParams): Promise<ValidatedAuthorizationRequest> {
    // Fase 1: errores que NO se pueden devolver por redirect (no confiamos en redirect_uri aún).
    if (!params.clientId) throw new OAuthError('invalid_request', 'Falta client_id.');
    const client = await this.deps.clients.findById(params.clientId);
    if (!client) throw new OAuthError('invalid_client', 'client_id desconocido.');

    const redirectUri =
      params.redirectUri ?? (client.redirectUris.length === 1 ? client.redirectUris[0] : undefined);
    if (!redirectUri || !isRedirectUriAllowed(client.redirectUris, redirectUri)) {
      throw new OAuthError('invalid_request', 'redirect_uri ausente o no registrado para este cliente.');
    }

    // Fase 2: errores que se devuelven al cliente vía redirect.
    const fail = (error: OAuthError['error'], description: string) =>
      new AuthorizationRedirectError(error, description, redirectUri, params.state);

    if (params.responseType !== 'code') {
      throw fail('unsupported_response_type', 'Solo se admite response_type=code.');
    }
    if (!client.grantTypes.includes('authorization_code')) {
      throw fail('unauthorized_client', 'El cliente no puede usar authorization_code.');
    }
    if (
      params.codeChallengeMethod !== 'S256' ||
      !params.codeChallenge ||
      !isValidCodeChallenge(params.codeChallenge)
    ) {
      throw fail(
        'invalid_request',
        'PKCE obligatorio: code_challenge válido con code_challenge_method=S256.',
      );
    }
    const resource = params.resource ?? this.deps.settings.resource;
    if (resource !== this.deps.settings.resource) {
      throw fail('invalid_target', `Este servidor solo emite tokens para ${this.deps.settings.resource}.`);
    }

    const requested = params.scope === undefined ? DEFAULT_SCOPES : parseScopes(params.scope);
    if (!requested) throw fail('invalid_scope', 'scope contiene valores desconocidos.');
    const scopes = requested.filter((scope) => client.allowedScopes.includes(scope));
    if (scopes.length !== requested.length) {
      throw fail('invalid_scope', 'El cliente no está autorizado para algunos de los scopes pedidos.');
    }

    return {
      client,
      redirectUri,
      codeChallenge: params.codeChallenge,
      scopes,
      resource,
      ...(params.state !== undefined ? { state: params.state } : {}),
    };
  }
}

export interface AuthorizationDecision {
  readonly params: AuthorizationParams;
  readonly approved: boolean;
  readonly tenantSlug: string;
  readonly email: string;
  readonly password: string;
}

/**
 * Resuelve el formulario de login + consentimiento: autentica al usuario y emite un código
 * de un solo uso ligado al cliente, al redirect_uri, al challenge PKCE y al recurso.
 */
export class CompleteAuthorization {
  constructor(
    private readonly deps: {
      validate: ValidateAuthorizationRequest;
      authenticate: AuthenticateUser;
      codes: AuthorizationCodeRepository;
      secrets: SecretGenerator;
      ids: IdGenerator;
      clock: Clock;
      settings: OAuthSettings;
    },
  ) {}

  /** Devuelve la URL a la que redirigir al navegador. */
  async execute(decision: AuthorizationDecision, ctx: RequestContext): Promise<string> {
    const request = await this.deps.validate.execute(decision.params);
    if (!decision.approved) {
      throw new AuthorizationRedirectError(
        'access_denied',
        'El usuario rechazó la autorización.',
        request.redirectUri,
        request.state,
      );
    }

    const { user } = await this.deps.authenticate.execute(
      {
        tenantSlug: decision.tenantSlug,
        email: decision.email,
        password: decision.password,
        clientId: request.client.clientId,
      },
      ctx,
    );

    const code = this.deps.secrets.generate(32);
    const now = this.deps.clock.now();
    await this.deps.codes.save({
      codeHash: this.deps.secrets.hash(code),
      clientId: request.client.clientId,
      tenantId: user.tenantId,
      userId: user.id,
      redirectUri: request.redirectUri,
      codeChallenge: request.codeChallenge,
      scopes: request.scopes,
      resource: request.resource,
      expiresAt: new Date(now.getTime() + this.deps.settings.authorizationCodeTtlSeconds * 1000),
      familyId: this.deps.ids.next(),
    });

    return buildRedirect(request.redirectUri, {
      code,
      state: request.state,
      iss: this.deps.settings.issuer, // RFC 9207: mitiga ataques de mix-up.
    });
  }
}

export function buildRedirect(base: string, params: Record<string, string | undefined>): string {
  const url = new URL(base);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) url.searchParams.set(key, value);
  }
  return url.toString();
}
