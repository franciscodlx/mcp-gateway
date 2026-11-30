import { parseScopes, type Scope } from '../../domain/access/scopes.js';
import { type AuditActor } from '../../domain/audit/audit-event.js';
import { verifyPkceS256 } from '../../domain/oauth/pkce.js';
import { type OAuthClient } from '../../domain/oauth/oauth-client.js';
import { DomainError } from '../../domain/shared/errors.js';
import { type PrincipalLoader } from '../auth/principal-loader.js';
import { type AuditLog } from '../ports/audit-log.js';
import {
  type AuthorizationCodeRepository,
  type RefreshTokenRepository,
  type TenantRepository,
} from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';
import { type SecretGenerator } from '../ports/security.js';
import { type Clock, type IdGenerator } from '../ports/system.js';
import { OAuthError } from './oauth-error.js';
import { type OAuthSettings } from './oauth-settings.js';
import { type TokenIssuer, type TokenResponse } from './token-issuer.js';

interface GrantDeps {
  codes: AuthorizationCodeRepository;
  refreshTokens: RefreshTokenRepository;
  tenants: TenantRepository;
  principals: PrincipalLoader;
  issuer: TokenIssuer;
  secrets: SecretGenerator;
  ids: IdGenerator;
  clock: Clock;
  audit: AuditLog;
  settings: OAuthSettings;
}

const invalidGrant = (description: string) => new OAuthError('invalid_grant', description);

function ensureGrantType(client: OAuthClient, grant: OAuthClient['grantTypes'][number]): void {
  if (!client.grantTypes.includes(grant)) {
    throw new OAuthError('unauthorized_client', `El cliente no tiene habilitado ${grant}.`);
  }
}

function auditBase(ctx: RequestContext) {
  return { requestId: ctx.requestId, ...(ctx.ip ? { ip: ctx.ip } : {}) };
}

/** Valida que el sujeto siga activo; traduce errores de dominio a invalid_grant (RFC 6749). */
async function assertSubjectActive(
  deps: GrantDeps,
  ref: Parameters<PrincipalLoader['load']>[0],
): Promise<void> {
  try {
    await deps.principals.load(ref);
  } catch (error) {
    if (error instanceof DomainError) throw invalidGrant(error.message);
    throw error;
  }
}

/** grant_type=authorization_code (+ PKCE). */
export class ExchangeAuthorizationCode {
  constructor(private readonly deps: GrantDeps) {}

  async execute(
    input: {
      client: OAuthClient;
      code?: string;
      redirectUri?: string;
      codeVerifier?: string;
      resource?: string;
    },
    ctx: RequestContext,
  ): Promise<TokenResponse> {
    const { deps } = this;
    ensureGrantType(input.client, 'authorization_code');
    if (!input.code || !input.codeVerifier)
      throw new OAuthError('invalid_request', 'Faltan code o code_verifier.');

    const now = deps.clock.now();
    const consumed = await deps.codes.consume(deps.secrets.hash(input.code), now);
    if (!consumed) throw invalidGrant('Código inválido.');
    const { code } = consumed;

    if (consumed.alreadyConsumed) {
      // Un código reutilizado indica intercepción: se revoca todo lo emitido con él.
      await deps.refreshTokens.revokeFamily(code.familyId, now);
      await deps.audit.append({
        tenantId: code.tenantId,
        action: 'oauth.code_reuse_detected',
        outcome: 'denied',
        actor: { type: 'user', id: code.userId, clientId: code.clientId },
        reason: 'authorization_code_replay',
        ...auditBase(ctx),
      });
      throw invalidGrant('Código ya utilizado.');
    }
    if (code.clientId !== input.client.clientId) throw invalidGrant('El código pertenece a otro cliente.');
    if (code.expiresAt <= now) throw invalidGrant('Código expirado.');
    if (input.redirectUri !== code.redirectUri) throw invalidGrant('redirect_uri no coincide.');
    if (!verifyPkceS256(input.codeVerifier, code.codeChallenge))
      throw invalidGrant('code_verifier inválido (PKCE).');
    if (input.resource !== undefined && input.resource !== code.resource) {
      throw new OAuthError('invalid_target', 'resource no coincide con el autorizado.');
    }

    const ref = {
      subject: code.userId,
      subjectKind: 'user' as const,
      tenantId: code.tenantId,
      clientId: code.clientId,
      scopes: code.scopes,
    };
    await assertSubjectActive(deps, ref);

    const response = await deps.issuer.issue({
      ...ref,
      resource: code.resource,
      ...(input.client.grantTypes.includes('refresh_token') ? { refreshFamilyId: code.familyId } : {}),
    });
    await deps.audit.append({
      tenantId: code.tenantId,
      action: 'oauth.token_issued',
      outcome: 'success',
      actor: { type: 'user', id: code.userId, clientId: code.clientId },
      metadata: { grantType: 'authorization_code', scope: response.scope },
      ...auditBase(ctx),
    });
    return response;
  }
}

/** grant_type=refresh_token con rotación y detección de reutilización. */
export class RefreshAccessToken {
  constructor(private readonly deps: GrantDeps) {}

  async execute(
    input: { client: OAuthClient; refreshToken?: string; scope?: string },
    ctx: RequestContext,
  ): Promise<TokenResponse> {
    const { deps } = this;
    ensureGrantType(input.client, 'refresh_token');
    if (!input.refreshToken) throw new OAuthError('invalid_request', 'Falta refresh_token.');

    const now = deps.clock.now();
    const tokenHash = deps.secrets.hash(input.refreshToken);
    const stored = await deps.refreshTokens.findByHash(tokenHash);
    if (stored?.clientId !== input.client.clientId) throw invalidGrant('refresh_token inválido.');

    const actor: AuditActor = { type: stored.subjectKind, id: stored.subject, clientId: stored.clientId };
    if (stored.revokedAt) throw invalidGrant('refresh_token revocado.');
    if (stored.expiresAt <= now) throw invalidGrant('refresh_token expirado.');

    const won = !stored.rotatedAt && (await deps.refreshTokens.markRotated(tokenHash, now));
    if (!won) {
      await deps.refreshTokens.revokeFamily(stored.familyId, now);
      await deps.audit.append({
        tenantId: stored.tenantId,
        action: 'oauth.refresh_reuse_detected',
        outcome: 'denied',
        actor,
        reason: 'refresh_token_replay',
        metadata: { familyId: stored.familyId },
        ...auditBase(ctx),
      });
      throw invalidGrant('refresh_token ya utilizado; la sesión fue revocada por seguridad.');
    }

    const scopes = narrowScopes(stored.scopes, input.scope);
    const ref = {
      subject: stored.subject,
      subjectKind: stored.subjectKind,
      tenantId: stored.tenantId,
      clientId: stored.clientId,
      scopes,
    };
    await assertSubjectActive(deps, ref);

    const response = await deps.issuer.issue({
      ...ref,
      resource: stored.resource,
      refreshFamilyId: stored.familyId,
    });
    await deps.audit.append({
      tenantId: stored.tenantId,
      action: 'oauth.token_refreshed',
      outcome: 'success',
      actor,
      metadata: { scope: response.scope },
      ...auditBase(ctx),
    });
    return response;
  }
}

/** grant_type=client_credentials: agentes de servicio (sin usuario, sin refresh token). */
export class ClientCredentialsGrant {
  constructor(private readonly deps: GrantDeps) {}

  async execute(
    input: { client: OAuthClient; scope?: string; resource?: string },
    ctx: RequestContext,
  ): Promise<TokenResponse> {
    const { deps } = this;
    const { client } = input;
    ensureGrantType(client, 'client_credentials');
    if (client.tokenEndpointAuthMethod === 'none' || !client.tenantId) {
      throw new OAuthError(
        'unauthorized_client',
        'client_credentials requiere un agente de servicio confidencial.',
      );
    }
    if (input.resource !== undefined && input.resource !== deps.settings.resource) {
      throw new OAuthError(
        'invalid_target',
        `Este servidor solo emite tokens para ${deps.settings.resource}.`,
      );
    }
    const scopes = narrowScopes(client.allowedScopes, input.scope);
    const ref = {
      subject: client.clientId,
      subjectKind: 'service' as const,
      tenantId: client.tenantId,
      clientId: client.clientId,
      scopes,
    };
    await assertSubjectActive(deps, ref);

    const response = await deps.issuer.issue({ ...ref, resource: deps.settings.resource });
    await deps.audit.append({
      tenantId: client.tenantId,
      action: 'oauth.token_issued',
      outcome: 'success',
      actor: { type: 'service', id: client.clientId, clientId: client.clientId },
      metadata: { grantType: 'client_credentials', scope: response.scope },
      ...auditBase(ctx),
    });
    return response;
  }
}

/** Un refresh/client_credentials puede pedir *menos* scopes, nunca más. */
function narrowScopes(granted: readonly Scope[], requested: string | undefined): Scope[] {
  if (requested === undefined) return [...granted];
  const parsed = parseScopes(requested);
  if (!parsed || parsed.some((scope) => !granted.includes(scope))) {
    throw new OAuthError('invalid_scope', 'Los scopes pedidos exceden los concedidos.');
  }
  return parsed;
}
