import { type ExternalIdentity, type IdentityProvider } from '../../domain/identity/identity-provider.js';

export interface OidcEndpoints {
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly jwksUri: string;
}

/** Cliente OIDC (Relying Party) hacia los IdP corporativos. */
export interface OidcClient {
  /** OpenID Connect Discovery (`/.well-known/openid-configuration`). */
  discover(issuer: string): Promise<OidcEndpoints>;
  /** Canjea el código del IdP (con PKCE y secreto de cliente) y devuelve el ID token. */
  exchangeCode(
    idp: IdentityProvider,
    input: { code: string; redirectUri: string; codeVerifier: string },
  ): Promise<string>;
  /**
   * Valida firma (JWKS del IdP), `iss`, `aud`, `exp` y `nonce`, y extrae la identidad.
   * Lanza AuthenticationError si algo no cuadra.
   */
  verifyIdToken(idp: IdentityProvider, idToken: string, nonce: string): Promise<ExternalIdentity>;
}
