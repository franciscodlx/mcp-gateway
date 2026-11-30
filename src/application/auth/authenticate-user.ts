import { ADMIN_ROLE } from '../../domain/access/role.js';
import { normalizeEmail, type User } from '../../domain/identity/user.js';
import { AuthenticationError, RateLimitExceededError } from '../../domain/shared/errors.js';
import { type Tenant } from '../../domain/tenancy/tenant.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type RateLimiter } from '../ports/rate-limiter.js';
import {
  type IdentityProviderRepository,
  type TenantRepository,
  type UserRepository,
} from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';
import { type PasswordHasher } from '../ports/security.js';
import { type OAuthSettings } from '../oauth/oauth-settings.js';

export interface Credentials {
  readonly tenantSlug: string;
  readonly email: string;
  readonly password: string;
  readonly clientId: string;
}

const INVALID = 'Credenciales inválidas.';

/**
 * Login de usuario con protección contra enumeración (mismo mensaje y mismo coste de hash
 * exista o no la cuenta) y contra fuerza bruta (cuotas por IP y por cuenta).
 *
 * Si el tenant exige SSO (`enforceSso`), el login con contraseña se rechaza salvo para admins:
 * es el acceso de emergencia ("break-glass") por si el IdP corporativo cae. Se audita aparte.
 */
export class AuthenticateUser {
  private dummyHash: Promise<string> | undefined;

  constructor(
    private readonly deps: {
      tenants: TenantRepository;
      users: UserRepository;
      identityProviders: IdentityProviderRepository;
      passwords: PasswordHasher;
      rateLimiter: RateLimiter;
      audit: AuditLog;
      settings: OAuthSettings;
    },
  ) {}

  async execute(credentials: Credentials, ctx: RequestContext): Promise<{ tenant: Tenant; user: User }> {
    const email = normalizeEmail(credentials.email);
    const slug = credentials.tenantSlug.trim().toLowerCase();
    await this.throttle([`login:ip:${ctx.ip ?? 'unknown'}`, `login:acct:${slug}:${email}`]);

    const tenant = await this.deps.tenants.findBySlug(slug);
    const user = tenant ? await this.deps.users.findByEmail(tenant.id, email) : null;
    const passwordOk = await this.deps.passwords.verify(
      credentials.password,
      user?.passwordHash ?? (await this.getDummyHash()),
    );

    const idp = tenant ? await this.deps.identityProviders.findByTenant(tenant.id) : null;
    const ssoEnforced = idp?.enabled === true && idp.enforceSso;
    const breakGlass = ssoEnforced && user?.roles.includes(ADMIN_ROLE) === true;

    const failure = !tenant
      ? 'unknown_tenant'
      : tenant.status !== 'active'
        ? 'tenant_suspended'
        : !user
          ? 'unknown_user'
          : !user.passwordHash || !passwordOk
            ? 'bad_password'
            : user.status !== 'active'
              ? 'user_disabled'
              : ssoEnforced && !breakGlass
                ? 'sso_required'
                : null;

    if (tenant) {
      await this.deps.audit.append({
        tenantId: tenant.id,
        action: 'auth.login',
        outcome: failure ? 'denied' : 'success',
        actor: { type: user ? 'user' : 'anonymous', id: user?.id ?? email, clientId: credentials.clientId },
        requestId: ctx.requestId,
        ...(ctx.ip ? { ip: ctx.ip } : {}),
        ...(failure ? { reason: failure } : {}),
        metadata: { method: 'password', ...(breakGlass && !failure ? { breakGlass: true } : {}) },
      });
    }

    if (failure === 'sso_required') {
      // Solo se revela con credenciales correctas: no ayuda a enumerar cuentas.
      throw new AuthenticationError(`${tenant?.name ?? 'Tu organización'} exige iniciar sesión con SSO.`);
    }
    if (failure || !tenant || !user) throw new AuthenticationError(INVALID);
    return { tenant, user };
  }

  private async throttle(keys: string[]): Promise<void> {
    for (const key of keys) {
      const result = await this.deps.rateLimiter.consume(key, this.deps.settings.loginQuota);
      if (!result.allowed) {
        throw new RateLimitExceededError(
          'Demasiados intentos de inicio de sesión.',
          result.retryAfterMs,
          key,
        );
      }
    }
  }

  private getDummyHash(): Promise<string> {
    this.dummyHash ??= this.deps.passwords.hash('timing-equalizer-not-a-real-password');
    return this.dummyHash;
  }
}
