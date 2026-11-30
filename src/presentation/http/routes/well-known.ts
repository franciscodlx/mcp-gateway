import { Router } from 'express';
import { ALL_SCOPES } from '../../../domain/access/scopes.js';
import { handle } from '../async-handler.js';
import { type HttpDependencies } from '../dependencies.js';

export function resourceMetadataUrl(settings: HttpDependencies['settings']): string {
  const resourcePath = new URL(settings.resource).pathname;
  return `${settings.issuer}/.well-known/oauth-protected-resource${resourcePath}`;
}

/** Descubrimiento: RFC 8414 (Authorization Server), RFC 9728 (Protected Resource) y JWKS. */
export function wellKnownRoutes(deps: HttpDependencies): Router {
  const { settings } = deps;
  const router = Router();

  const asMetadata = {
    issuer: settings.issuer,
    authorization_endpoint: `${settings.issuer}/authorize`,
    token_endpoint: `${settings.issuer}/token`,
    registration_endpoint: settings.allowDynamicRegistration ? `${settings.issuer}/register` : undefined,
    revocation_endpoint: `${settings.issuer}/revoke`,
    jwks_uri: `${settings.issuer}/.well-known/jwks.json`,
    scopes_supported: ALL_SCOPES,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    revocation_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    code_challenge_methods_supported: ['S256'],
    authorization_response_iss_parameter_supported: true,
  };

  const prMetadata = {
    resource: settings.resource,
    authorization_servers: [settings.issuer],
    scopes_supported: ALL_SCOPES,
    bearer_methods_supported: ['header'],
    resource_name: deps.serverInfo.name,
  };

  router.get('/.well-known/oauth-authorization-server', (_req, res) => {
    res.json(asMetadata);
  });
  router.get(
    ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/*path'],
    (_req, res) => {
      res.json(prMetadata);
    },
  );
  router.get(
    '/.well-known/jwks.json',
    handle(async (_req, res) => {
      res.setHeader('Cache-Control', 'public, max-age=300');
      res.json(await deps.tokens.jwks());
    }),
  );
  return router;
}
