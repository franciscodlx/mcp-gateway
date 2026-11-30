export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unauthorized_client'
  | 'unsupported_grant_type'
  | 'unsupported_response_type'
  | 'invalid_scope'
  | 'invalid_target'
  | 'access_denied'
  | 'invalid_redirect_uri'
  | 'invalid_client_metadata';

/** Error de protocolo OAuth (RFC 6749 §5.2 / RFC 7591 §3.2.2 / RFC 8707). */
export class OAuthError extends Error {
  constructor(
    readonly error: OAuthErrorCode,
    readonly description: string,
    readonly status = 400,
  ) {
    super(description);
    this.name = 'OAuthError';
  }
}

/**
 * Error en /authorize que se devuelve al cliente vía redirect (ya sabemos que redirect_uri
 * es legítimo). Si el redirect_uri no es confiable se lanza un OAuthError simple y se muestra al usuario.
 */
export class AuthorizationRedirectError extends OAuthError {
  constructor(
    error: OAuthErrorCode,
    description: string,
    readonly redirectUri: string,
    readonly state: string | undefined,
  ) {
    super(error, description, 302);
    this.name = 'AuthorizationRedirectError';
  }
}
