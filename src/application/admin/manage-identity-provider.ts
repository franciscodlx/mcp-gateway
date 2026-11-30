import { type Principal } from '../../domain/access/principal.js';
import { Scopes } from '../../domain/access/scopes.js';
import {
  assertValidIdentityProvider,
  type IdentityProvider,
} from '../../domain/identity/identity-provider.js';
import {
  IDP_CLIENT_SECRET_PURPOSE,
  secretSourceOf,
  type SecretSource,
} from '../../domain/secrets/secret-ref.js';
import { NotFoundError, ValidationError } from '../../domain/shared/errors.js';
import { actorOf } from '../shared/audit-actor.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type OidcClient, type OidcEndpoints } from '../ports/oidc.js';
import { type IdentityProviderRepository } from '../ports/repositories.js';
import { type SecretProtector } from '../secrets/secret-protector.js';
import { requireAdmin } from './admin-guard.js';

/** Vista pública: nunca devuelve el secreto del cliente OIDC. */
export type IdentityProviderView = Omit<IdentityProvider, 'clientSecret'> & {
  readonly hasClientSecret: boolean;
  readonly clientSecretSource: SecretSource;
};

export interface ConfigureIdentityProviderInput {
  readonly displayName: string;
  readonly issuer: string;
  readonly clientId: string;
  /** Obligatorio al crear; si se omite al actualizar, se conserva el actual. */
  readonly clientSecret?: string;
  /** Si se omiten, se obtienen por OpenID Connect Discovery a partir de `issuer`. */
  readonly endpoints?: Partial<Omit<OidcEndpoints, 'issuer'>>;
  readonly scopes?: readonly string[];
  readonly allowedEmailDomains?: readonly string[];
  readonly groupsClaim?: string;
  readonly roleMappings?: Record<string, readonly string[]>;
  readonly jitProvisioning?: boolean;
  readonly syncRoles?: boolean;
  readonly enforceSso?: boolean;
  readonly enabled?: boolean;
}

export class ManageIdentityProvider {
  constructor(
    private readonly deps: {
      identityProviders: IdentityProviderRepository;
      oidc: OidcClient;
      audit: AuditLog;
      secretProtector: SecretProtector;
    },
  ) {}

  async get(admin: Principal): Promise<IdentityProviderView> {
    requireAdmin(admin, Scopes.adminWrite);
    const idp = await this.deps.identityProviders.findByTenant(admin.tenantId);
    if (!idp) throw new NotFoundError('El tenant no tiene IdP configurado.');
    return toView(idp);
  }

  async configure(admin: Principal, input: ConfigureIdentityProviderInput): Promise<IdentityProviderView> {
    requireAdmin(admin, Scopes.adminWrite);
    const current = await this.deps.identityProviders.findByTenant(admin.tenantId);
    const clientSecret =
      input.clientSecret !== undefined
        ? this.deps.secretProtector.protect(input.clientSecret, {
            tenantId: admin.tenantId,
            purpose: IDP_CLIENT_SECRET_PURPOSE,
          })
        : current?.clientSecret;
    if (!clientSecret) throw new ValidationError('clientSecret es obligatorio al configurar el IdP.');

    const endpoints = await this.resolveEndpoints(input);
    const idp: IdentityProvider = {
      tenantId: admin.tenantId,
      displayName: input.displayName,
      issuer: input.issuer,
      ...endpoints,
      clientId: input.clientId,
      clientSecret,
      scopes: input.scopes ?? ['openid', 'email', 'profile'],
      allowedEmailDomains: (input.allowedEmailDomains ?? []).map((d) => d.toLowerCase()),
      groupsClaim: input.groupsClaim ?? 'groups',
      roleMappings: input.roleMappings ?? {},
      jitProvisioning: input.jitProvisioning ?? false,
      syncRoles: input.syncRoles ?? false,
      enforceSso: input.enforceSso ?? false,
      enabled: input.enabled ?? true,
    };
    assertValidIdentityProvider(idp);
    await this.deps.identityProviders.save(idp);
    await this.deps.audit.append({
      tenantId: admin.tenantId,
      action: 'admin.identity_provider_updated',
      outcome: 'success',
      actor: actorOf(admin),
      resource: `idp:${idp.issuer}`,
      metadata: {
        created: !current,
        secretRotated: input.clientSecret !== undefined && current !== null,
        enforceSso: idp.enforceSso,
        jitProvisioning: idp.jitProvisioning,
        syncRoles: idp.syncRoles,
        enabled: idp.enabled,
      },
    });
    return toView(idp);
  }

  async remove(admin: Principal): Promise<void> {
    requireAdmin(admin, Scopes.adminWrite);
    if (!(await this.deps.identityProviders.delete(admin.tenantId))) {
      throw new NotFoundError('El tenant no tiene IdP configurado.');
    }
    await this.deps.audit.append({
      tenantId: admin.tenantId,
      action: 'admin.identity_provider_deleted',
      outcome: 'success',
      actor: actorOf(admin),
    });
  }

  private async resolveEndpoints(
    input: ConfigureIdentityProviderInput,
  ): Promise<Omit<OidcEndpoints, 'issuer'>> {
    const given = input.endpoints ?? {};
    if (given.authorizationEndpoint && given.tokenEndpoint && given.jwksUri) {
      return {
        authorizationEndpoint: given.authorizationEndpoint,
        tokenEndpoint: given.tokenEndpoint,
        jwksUri: given.jwksUri,
      };
    }
    const discovered = await this.deps.oidc.discover(input.issuer);
    if (discovered.issuer !== input.issuer) {
      throw new ValidationError(`El IdP declara issuer "${discovered.issuer}", distinto del configurado.`);
    }
    return {
      authorizationEndpoint: given.authorizationEndpoint ?? discovered.authorizationEndpoint,
      tokenEndpoint: given.tokenEndpoint ?? discovered.tokenEndpoint,
      jwksUri: given.jwksUri ?? discovered.jwksUri,
    };
  }
}

function toView({ clientSecret, ...idp }: IdentityProvider): IdentityProviderView {
  return {
    ...idp,
    hasClientSecret: clientSecret.length > 0,
    clientSecretSource: secretSourceOf(clientSecret),
  };
}
