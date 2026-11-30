import express, { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { type AuthorizationParams } from '../../../application/oauth/authorize.js';
import { type ClientCredentialsInput } from '../../../application/oauth/client-authenticator.js';
import { AuthorizationRedirectError, OAuthError } from '../../../application/oauth/oauth-error.js';
import { AuthenticationError, RateLimitExceededError } from '../../../domain/shared/errors.js';
import { buildRedirect } from '../../../application/oauth/authorize.js';
import { handle } from '../async-handler.js';
import { contextOf } from '../context.js';
import { type HttpDependencies } from '../dependencies.js';
import { ipThrottle } from '../middleware/ip-throttle.js';
import { AUTHORIZE_FIELD_MAP, renderAuthorizePage, renderErrorPage } from '../views/authorize-page.js';

const formBody = express.urlencoded({ extended: false, limit: '16kb' });

const registrationSchema = z.object({
  redirect_uris: z.array(z.string().max(2048)).max(10),
  client_name: z.string().max(200).optional(),
  grant_types: z.array(z.enum(['authorization_code', 'refresh_token', 'client_credentials'])).optional(),
  token_endpoint_auth_method: z.enum(['none', 'client_secret_basic', 'client_secret_post']).optional(),
  scope: z.string().max(500).optional(),
});

function pickString(source: unknown, field: string): string | undefined {
  const value = (source as Record<string, unknown> | undefined)?.[field];
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function readAuthorizationParams(source: unknown): AuthorizationParams {
  return Object.fromEntries(
    AUTHORIZE_FIELD_MAP.flatMap(([key, field]) => {
      const value = pickString(source, field);
      return value === undefined ? [] : [[key, value]];
    }),
  );
}

/** Credenciales de cliente vía Basic (RFC 6749 §2.3.1) o en el cuerpo. */
function readClientCredentials(req: Request): ClientCredentialsInput {
  const header = req.get('authorization');
  if (header?.startsWith('Basic ')) {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const separator = decoded.indexOf(':');
    if (separator > 0) {
      return {
        clientId: decodeURIComponent(decoded.slice(0, separator)),
        clientSecret: decodeURIComponent(decoded.slice(separator + 1)),
        method: 'client_secret_basic',
      };
    }
  }
  const clientId = pickString(req.body, 'client_id');
  const clientSecret = pickString(req.body, 'client_secret');
  return {
    ...(clientId ? { clientId } : {}),
    ...(clientSecret ? { clientSecret, method: 'client_secret_post' as const } : { method: 'none' as const }),
  };
}

export function oauthRoutes(deps: HttpDependencies): Router {
  const { useCases: uc, settings } = deps;
  const router = Router();

  const redirectWithError = (res: Response, error: AuthorizationRedirectError) => {
    res.redirect(
      303,
      buildRedirect(error.redirectUri, {
        error: error.error,
        error_description: error.description,
        state: error.state,
        iss: settings.issuer,
      }),
    );
  };

  const handleAuthorizeError = (res: Response, error: unknown) => {
    if (error instanceof AuthorizationRedirectError) {
      redirectWithError(res, error);
      return;
    }
    if (error instanceof OAuthError) {
      res.status(400).type('html').send(renderErrorPage(error.description));
      return;
    }
    throw error;
  };

  router.get(
    '/authorize',
    handle(async (req, res) => {
      const params = readAuthorizationParams(req.query);
      try {
        const request = await uc.validateAuthorization.execute(params);
        res
          .type('html')
          .send(renderAuthorizePage(request, params, deps.demoHint ? { demoHint: deps.demoHint } : {}));
      } catch (error) {
        handleAuthorizeError(res, error);
      }
    }),
  );

  router.post(
    '/authorize',
    formBody,
    handle(async (req, res) => {
      const params = readAuthorizationParams(req.body);
      const tenant = pickString(req.body, 'tenant') ?? '';
      const email = pickString(req.body, 'email') ?? '';
      const action = pickString(req.body, 'action');
      try {
        if (action === 'sso') {
          res.redirect(303, await uc.startSso.execute({ params, tenantSlug: tenant }));
          return;
        }
        const location = await uc.completeAuthorization.execute(
          {
            params,
            approved: action === 'approve',
            tenantSlug: tenant,
            email,
            password: pickString(req.body, 'password') ?? '',
          },
          contextOf(res),
        );
        res.redirect(303, location);
      } catch (error) {
        if (error instanceof AuthenticationError || error instanceof RateLimitExceededError) {
          const request = await uc.validateAuthorization.execute(params);
          res
            .status(error instanceof AuthenticationError ? 401 : 429)
            .type('html')
            .send(
              renderAuthorizePage(request, params, {
                error: error.message,
                values: { tenant, email },
                ...(deps.demoHint ? { demoHint: deps.demoHint } : {}),
              }),
            );
          return;
        }
        handleAuthorizeError(res, error);
      }
    }),
  );

  // Vuelta del IdP corporativo (login federado). Anónimo: se limita por IP.
  router.get(
    '/sso/callback',
    ipThrottle(deps.rateLimiter, 'sso', { capacity: 30, refillPerMinute: 30 }),
    handle(async (req, res) => {
      try {
        const location = await uc.completeSso.execute(
          {
            ...optional('state', pickString(req.query, 'state')),
            ...optional('code', pickString(req.query, 'code')),
            ...optional('error', pickString(req.query, 'error')),
          },
          contextOf(res),
        );
        res.redirect(303, location);
      } catch (error) {
        handleAuthorizeError(res, error);
      }
    }),
  );

  router.post(
    '/token',
    ipThrottle(deps.rateLimiter, 'token', { capacity: 60, refillPerMinute: 60 }),
    formBody,
    handle(async (req, res) => {
      const ctx = contextOf(res);
      const client = await uc.clientAuthenticator.authenticate(readClientCredentials(req));
      const field = (name: string) => pickString(req.body, name);
      const grantType = field('grant_type');

      const response = await (async () => {
        switch (grantType) {
          case 'authorization_code':
            return uc.exchangeCode.execute(
              {
                client,
                ...optional('code', field('code')),
                ...optional('redirectUri', field('redirect_uri')),
                ...optional('codeVerifier', field('code_verifier')),
                ...optional('resource', field('resource')),
              },
              ctx,
            );
          case 'refresh_token':
            return uc.refreshToken.execute(
              {
                client,
                ...optional('refreshToken', field('refresh_token')),
                ...optional('scope', field('scope')),
              },
              ctx,
            );
          case 'client_credentials':
            return uc.clientCredentials.execute(
              { client, ...optional('scope', field('scope')), ...optional('resource', field('resource')) },
              ctx,
            );
          case undefined:
          default:
            throw new OAuthError(
              'unsupported_grant_type',
              `grant_type no soportado: ${grantType ?? '(vacío)'}.`,
            );
        }
      })();

      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.json(response);
    }),
  );

  router.post(
    '/revoke',
    formBody,
    handle(async (req, res) => {
      const client = await uc.clientAuthenticator.authenticate(readClientCredentials(req));
      await uc.revokeToken.execute(
        { client, ...optional('token', pickString(req.body, 'token')) },
        contextOf(res),
      );
      res.status(200).end();
    }),
  );

  if (settings.allowDynamicRegistration) {
    router.post(
      '/register',
      ipThrottle(deps.rateLimiter, 'register', { capacity: 10, refillPerMinute: 10 }),
      express.json({ limit: '16kb' }),
      handle(async (req, res) => {
        const parsed = registrationSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new OAuthError(
            'invalid_client_metadata',
            parsed.error.issues[0]?.message ?? 'Metadata inválida.',
          );
        }
        const body = parsed.data;
        const { client, clientSecret } = await uc.registerClient.execute(
          {
            redirectUris: body.redirect_uris,
            ...optional('clientName', body.client_name),
            ...optional('grantTypes', body.grant_types),
            ...optional('tokenEndpointAuthMethod', body.token_endpoint_auth_method),
            ...optional('scope', body.scope),
          },
          contextOf(res),
        );
        res.setHeader('Cache-Control', 'no-store');
        res.status(201).json({
          client_id: client.clientId,
          client_id_issued_at: Math.floor(client.createdAt.getTime() / 1000),
          ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
          client_name: client.clientName,
          redirect_uris: client.redirectUris,
          grant_types: client.grantTypes,
          response_types: ['code'],
          token_endpoint_auth_method: client.tokenEndpointAuthMethod,
          scope: client.allowedScopes.join(' '),
        });
      }),
    );
  }

  return router;
}

function optional<K extends string, V>(key: K, value: V | undefined): Partial<Record<K, V>> {
  return (value === undefined ? {} : { [key]: value }) as Partial<Record<K, V>>;
}
