import { ADMIN_ROLE, ROLE_NAME_PATTERN } from '../access/role.js';
import { ValidationError } from '../shared/errors.js';
import { normalizeEmail, type User } from './user.js';

/**
 * IdP corporativo (OIDC) de un tenant. El gateway actúa como Relying Party: el usuario se
 * autentica en el IdP y el gateway traduce su identidad (y grupos) a usuario + roles locales.
 */
export interface IdentityProvider {
  readonly tenantId: string;
  readonly displayName: string;
  readonly issuer: string;
  /** Endpoint que abre el navegador (URL pública del IdP). */
  readonly authorizationEndpoint: string;
  /** Endpoints de back-channel (pueden ser URLs internas de la red del gateway). */
  readonly tokenEndpoint: string;
  readonly jwksUri: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly scopes: readonly string[];
  /** Dominios de correo aceptados. Vacío = cualquiera (no recomendado). */
  readonly allowedEmailDomains: readonly string[];
  /** Claim del ID token con los grupos del usuario. */
  readonly groupsClaim: string;
  /** Grupo del IdP → roles del gateway. */
  readonly roleMappings: Readonly<Record<string, readonly string[]>>;
  /** Crear el usuario en su primer login si no existe. */
  readonly jitProvisioning: boolean;
  /** El IdP es la fuente de verdad de los roles: se sincronizan en cada login. */
  readonly syncRoles: boolean;
  /** Prohíbe el login con contraseña en el tenant (salvo admins, como acceso de emergencia). */
  readonly enforceSso: boolean;
  readonly enabled: boolean;
}

/** Lo que el gateway extrae de un ID token ya validado. */
export interface ExternalIdentity {
  readonly issuer: string;
  readonly subject: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly name?: string;
  readonly groups: readonly string[];
}

export function externalIdOf(identity: Pick<ExternalIdentity, 'issuer' | 'subject'>): string {
  return `${identity.issuer}|${identity.subject}`;
}

export function isEmailDomainAllowed(idp: IdentityProvider, email: string): boolean {
  if (idp.allowedEmailDomains.length === 0) return true;
  const domain = normalizeEmail(email).split('@')[1] ?? '';
  return idp.allowedEmailDomains.some((allowed) => allowed.toLowerCase() === domain);
}

/** Roles del gateway que corresponden a los grupos del IdP (unión, sin duplicados, ordenados). */
export function mapGroupsToRoles(idp: IdentityProvider, groups: readonly string[]): string[] {
  return [...new Set(groups.flatMap((group) => idp.roleMappings[group] ?? []))].sort();
}

export type SsoRejection =
  'email_not_verified' | 'domain_not_allowed' | 'unknown_user' | 'user_disabled' | 'account_linked_elsewhere';

export type SsoResolution =
  | { readonly kind: 'existing'; readonly user: User; readonly linked: boolean }
  | { readonly kind: 'provision' }
  | { readonly kind: 'reject'; readonly reason: SsoRejection };

/**
 * Decide a qué usuario local corresponde una identidad federada (función pura):
 *
 * 1. Por `externalId` (vínculo previo) — la vía preferida.
 * 2. Por correo **verificado** y de un dominio permitido, si la cuenta aún no está vinculada
 *    a otra identidad (evita que un IdP mal configurado secuestre cuentas).
 * 3. Si no existe, se crea solo con aprovisionamiento JIT activo.
 */
export function resolveSsoUser(
  idp: IdentityProvider,
  identity: ExternalIdentity,
  byExternalId: User | null,
  byEmail: User | null,
): SsoResolution {
  if (byExternalId) {
    return byExternalId.status === 'active'
      ? { kind: 'existing', user: byExternalId, linked: false }
      : { kind: 'reject', reason: 'user_disabled' };
  }
  if (!identity.emailVerified) return { kind: 'reject', reason: 'email_not_verified' };
  if (!isEmailDomainAllowed(idp, identity.email)) return { kind: 'reject', reason: 'domain_not_allowed' };
  if (byEmail) {
    if (byEmail.externalId && byEmail.externalId !== externalIdOf(identity)) {
      return { kind: 'reject', reason: 'account_linked_elsewhere' };
    }
    return byEmail.status === 'active'
      ? { kind: 'existing', user: byEmail, linked: true }
      : { kind: 'reject', reason: 'user_disabled' };
  }
  return idp.jitProvisioning ? { kind: 'provision' } : { kind: 'reject', reason: 'unknown_user' };
}

export function assertValidIdentityProvider(idp: IdentityProvider): void {
  for (const [field, value] of [
    ['issuer', idp.issuer],
    ['authorizationEndpoint', idp.authorizationEndpoint],
    ['tokenEndpoint', idp.tokenEndpoint],
    ['jwksUri', idp.jwksUri],
  ] as const) {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new ValidationError(`${field} no es una URL válida.`);
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      throw new ValidationError(`${field} debe ser http(s).`);
    }
  }
  if (!idp.scopes.includes('openid')) throw new ValidationError('scopes debe incluir "openid".');
  if (!idp.clientId || !idp.clientSecret)
    throw new ValidationError('clientId y clientSecret son obligatorios.');
  for (const roles of Object.values(idp.roleMappings)) {
    for (const role of roles) {
      if (!ROLE_NAME_PATTERN.test(role)) throw new ValidationError(`Rol inválido en roleMappings: ${role}`);
      if (role === ADMIN_ROLE) {
        throw new ValidationError('El rol admin no se puede conceder desde el IdP: se asigna en el gateway.');
      }
    }
  }
}
