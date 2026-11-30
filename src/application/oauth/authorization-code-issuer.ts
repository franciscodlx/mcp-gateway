import { type User } from '../../domain/identity/user.js';
import { type AuthorizationCodeRepository } from '../ports/repositories.js';
import { type SecretGenerator } from '../ports/security.js';
import { type Clock, type IdGenerator } from '../ports/system.js';
import { buildRedirect, type ValidatedAuthorizationRequest } from './authorize.js';
import { type OAuthSettings } from './oauth-settings.js';

/**
 * Último paso de /authorize, común a todos los métodos de login (contraseña o SSO):
 * emite un código de un solo uso ligado al cliente, redirect_uri, challenge PKCE y recurso,
 * y devuelve la URL de vuelta al agente.
 */
export class AuthorizationCodeIssuer {
  constructor(
    private readonly deps: {
      codes: AuthorizationCodeRepository;
      secrets: SecretGenerator;
      ids: IdGenerator;
      clock: Clock;
      settings: OAuthSettings;
    },
  ) {}

  async issue(request: ValidatedAuthorizationRequest, user: User): Promise<string> {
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
