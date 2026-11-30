import { ADMIN_ROLE } from '../../domain/access/role.js';
import { type AuditEventDraft } from '../../domain/audit/audit-event.js';
import {
  externalIdOf,
  mapGroupsToRoles,
  resolveSsoUser,
  type ExternalIdentity,
  type IdentityProvider,
} from '../../domain/identity/identity-provider.js';
import { normalizeEmail, type User } from '../../domain/identity/user.js';
import { computeS256Challenge } from '../../domain/oauth/pkce.js';
import { AuthenticationError } from '../../domain/shared/errors.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type OidcClient } from '../ports/oidc.js';
import {
  type IdentityProviderRepository,
  type SsoStateRepository,
  type TenantRepository,
  type UserRepository,
} from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';
import { type SecretGenerator } from '../ports/security.js';
import { type Clock, type IdGenerator } from '../ports/system.js';
import { type AuthorizationCodeIssuer } from '../oauth/authorization-code-issuer.js';
import {
  buildRedirect,
  type AuthorizationParams,
  type ValidateAuthorizationRequest,
} from '../oauth/authorize.js';
import { AuthorizationRedirectError, OAuthError } from '../oauth/oauth-error.js';
import { type OAuthSettings } from '../oauth/oauth-settings.js';

/** Tiempo máximo para completar el login en el IdP. */
const SSO_STATE_TTL_MS = 10 * 60 * 1000;

export const ssoCallbackUrl = (settings: OAuthSettings) => `${settings.issuer}/sso/callback`;

/**
 * Paso 1 del login federado: valida la petición /authorize del agente, guarda en servidor lo
 * necesario para retomarla (state de un solo uso, nonce, PKCE) y devuelve la URL del IdP.
 */
export class StartSsoLogin {
  constructor(
    private readonly deps: {
      validate: ValidateAuthorizationRequest;
      tenants: TenantRepository;
      identityProviders: IdentityProviderRepository;
      ssoStates: SsoStateRepository;
      secrets: SecretGenerator;
      clock: Clock;
      settings: OAuthSettings;
    },
  ) {}

  async execute(input: { params: AuthorizationParams; tenantSlug: string }): Promise<string> {
    await this.deps.validate.execute(input.params);
    const tenant = await this.deps.tenants.findBySlug(input.tenantSlug.trim().toLowerCase());
    const idp =
      tenant?.status === 'active' ? await this.deps.identityProviders.findByTenant(tenant.id) : null;
    if (!tenant || !idp?.enabled) {
      throw new AuthenticationError('Tu organización no tiene inicio de sesión SSO configurado.');
    }

    const state = this.deps.secrets.generate(32);
    const nonce = this.deps.secrets.generate(16);
    const codeVerifier = this.deps.secrets.generate(32);
    await this.deps.ssoStates.save({
      stateHash: this.deps.secrets.hash(state),
      tenantId: tenant.id,
      nonce,
      codeVerifier,
      authorization: input.params,
      expiresAt: new Date(this.deps.clock.now().getTime() + SSO_STATE_TTL_MS),
    });

    return buildRedirect(idp.authorizationEndpoint, {
      response_type: 'code',
      client_id: idp.clientId,
      redirect_uri: ssoCallbackUrl(this.deps.settings),
      scope: idp.scopes.join(' '),
      state,
      nonce,
      code_challenge: computeS256Challenge(codeVerifier),
      code_challenge_method: 'S256',
    });
  }
}

export interface SsoCallback {
  readonly state?: string;
  readonly code?: string;
  /** Error devuelto por el IdP (p. ej. el usuario canceló). */
  readonly error?: string;
}

/**
 * Paso 2: vuelve del IdP. Valida el ID token, resuelve (o crea) el usuario local, sincroniza
 * sus roles desde los grupos del IdP y emite el código de autorización del gateway al agente.
 */
export class CompleteSsoLogin {
  constructor(
    private readonly deps: {
      validate: ValidateAuthorizationRequest;
      tenants: TenantRepository;
      users: UserRepository;
      identityProviders: IdentityProviderRepository;
      ssoStates: SsoStateRepository;
      oidc: OidcClient;
      codeIssuer: AuthorizationCodeIssuer;
      secrets: SecretGenerator;
      ids: IdGenerator;
      clock: Clock;
      audit: AuditLog;
      settings: OAuthSettings;
    },
  ) {}

  /** Devuelve la URL de vuelta al agente (con `code` o con `error`). */
  async execute(callback: SsoCallback, ctx: RequestContext): Promise<string> {
    const pending = callback.state
      ? await this.deps.ssoStates.consume(this.deps.secrets.hash(callback.state), this.deps.clock.now())
      : null;
    if (!pending) {
      throw new OAuthError('invalid_request', 'Sesión de inicio de sesión SSO inválida o vencida.');
    }
    // Si el cliente fue eliminado o cambió entretanto, esto falla aquí y no se emite nada.
    const request = await this.deps.validate.execute(pending.authorization);
    const deny = (description: string) =>
      new AuthorizationRedirectError('access_denied', description, request.redirectUri, request.state);

    const idp = await this.deps.identityProviders.findByTenant(pending.tenantId);
    const tenant = await this.deps.tenants.findById(pending.tenantId);
    if (!idp?.enabled || tenant?.status !== 'active')
      throw deny('El inicio de sesión SSO no está disponible.');

    const audit = (draft: Omit<AuditEventDraft, 'tenantId' | 'requestId'>) =>
      this.deps.audit.append({
        tenantId: pending.tenantId,
        requestId: ctx.requestId,
        ...(ctx.ip ? { ip: ctx.ip } : {}),
        ...draft,
      });
    const reject = async (reason: string, actorId: string, extra: Record<string, unknown> = {}) => {
      await audit({
        action: 'auth.login',
        outcome: 'denied',
        actor: { type: 'anonymous', id: actorId, clientId: request.client.clientId },
        reason,
        metadata: { method: 'sso', issuer: idp.issuer, ...extra },
      });
      return deny('No fue posible iniciar sesión con tu cuenta corporativa.');
    };

    if (callback.error || !callback.code) throw await reject(`idp_${callback.error ?? 'no_code'}`, 'unknown');

    let identity: ExternalIdentity;
    try {
      const idToken = await this.deps.oidc.exchangeCode(idp, {
        code: callback.code,
        redirectUri: ssoCallbackUrl(this.deps.settings),
        codeVerifier: pending.codeVerifier,
      });
      identity = await this.deps.oidc.verifyIdToken(idp, idToken, pending.nonce);
    } catch (error) {
      throw await reject('invalid_id_token', 'unknown', {
        error: error instanceof Error ? error.message.slice(0, 200) : String(error),
      });
    }

    const [byExternalId, byEmail] = await Promise.all([
      this.deps.users.findByExternalId(pending.tenantId, externalIdOf(identity)),
      this.deps.users.findByEmail(pending.tenantId, identity.email),
    ]);
    const resolution = resolveSsoUser(idp, identity, byExternalId, byEmail);
    if (resolution.kind === 'reject') throw await reject(resolution.reason, normalizeEmail(identity.email));

    const user =
      resolution.kind === 'provision'
        ? await this.provision(idp, identity, audit)
        : await this.refresh(idp, identity, resolution.user, resolution.linked, audit);

    await audit({
      action: 'auth.login',
      outcome: 'success',
      actor: { type: 'user', id: user.id, clientId: request.client.clientId },
      metadata: { method: 'sso', issuer: idp.issuer, roles: user.roles },
    });
    return this.deps.codeIssuer.issue(request, user);
  }

  private async provision(
    idp: IdentityProvider,
    identity: ExternalIdentity,
    audit: (draft: Omit<AuditEventDraft, 'tenantId' | 'requestId'>) => Promise<unknown>,
  ): Promise<User> {
    const user: User = {
      id: this.deps.ids.next(),
      tenantId: idp.tenantId,
      email: normalizeEmail(identity.email),
      displayName: identity.name ?? identity.email,
      externalId: externalIdOf(identity),
      status: 'active',
      roles: withoutAdmin(mapGroupsToRoles(idp, identity.groups)),
      grants: [],
    };
    await this.deps.users.save(user);
    await audit({
      action: 'auth.user_provisioned',
      outcome: 'success',
      actor: { type: 'system', id: 'sso' },
      resource: `user:${user.id}`,
      metadata: { email: user.email, issuer: idp.issuer, groups: identity.groups, roles: user.roles },
    });
    return user;
  }

  /** Vincula la identidad (si hacía falta) y, si el IdP manda sobre los roles, los sincroniza. */
  private async refresh(
    idp: IdentityProvider,
    identity: ExternalIdentity,
    user: User,
    link: boolean,
    audit: (draft: Omit<AuditEventDraft, 'tenantId' | 'requestId'>) => Promise<unknown>,
  ): Promise<User> {
    const roles = idp.syncRoles ? syncedRoles(idp, identity, user) : user.roles;
    const rolesChanged = roles.join(',') !== [...user.roles].sort().join(',');
    if (!link && !rolesChanged) return user;

    const updated: User = { ...user, externalId: externalIdOf(identity), roles };
    await this.deps.users.save(updated);
    await audit({
      action: 'auth.user_synced',
      outcome: 'success',
      actor: { type: 'system', id: 'sso' },
      resource: `user:${user.id}`,
      metadata: {
        linked: link,
        ...(rolesChanged ? { rolesBefore: user.roles, rolesAfter: roles } : {}),
      },
    });
    return updated;
  }
}

/**
 * El rol `admin` nunca se concede ni se quita por SSO: un grupo mal mapeado en el IdP no
 * debería poder crear administradores, ni dejar al tenant sin su acceso de emergencia.
 */
function syncedRoles(idp: IdentityProvider, identity: ExternalIdentity, user: User): string[] {
  const mapped = withoutAdmin(mapGroupsToRoles(idp, identity.groups));
  return user.roles.includes(ADMIN_ROLE) ? [...mapped, ADMIN_ROLE].sort() : mapped;
}

const withoutAdmin = (roles: readonly string[]) => roles.filter((role) => role !== ADMIN_ROLE);
