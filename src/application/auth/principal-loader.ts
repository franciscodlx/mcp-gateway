import { type Principal, type PrincipalKind } from '../../domain/access/principal.js';
import { type Scope } from '../../domain/access/scopes.js';
import { AuthenticationError } from '../../domain/shared/errors.js';
import { assertTenantActive } from '../../domain/tenancy/tenant.js';
import {
  type OAuthClientRepository,
  type TenantRepository,
  type UserRepository,
} from '../ports/repositories.js';

export interface SubjectRef {
  readonly subject: string;
  readonly subjectKind: PrincipalKind;
  readonly tenantId: string;
  readonly clientId: string;
  readonly scopes: readonly Scope[];
}

/**
 * Reconstruye el Principal *en cada petición* a partir del estado actual: suspender un tenant,
 * deshabilitar un usuario o quitarle un rol surte efecto de inmediato, aunque su token siga vigente.
 */
export class PrincipalLoader {
  constructor(
    private readonly deps: {
      tenants: TenantRepository;
      users: UserRepository;
      clients: OAuthClientRepository;
    },
  ) {}

  async load(ref: SubjectRef): Promise<Principal> {
    const tenant = await this.deps.tenants.findById(ref.tenantId);
    if (!tenant) throw new AuthenticationError('Tenant desconocido.');
    assertTenantActive(tenant);

    const client = await this.deps.clients.findById(ref.clientId);
    if (!client) throw new AuthenticationError('Cliente OAuth desconocido o eliminado.');

    const scopes = new Set(ref.scopes);

    if (ref.subjectKind === 'service') {
      if (client.tenantId !== ref.tenantId || ref.subject !== client.clientId) {
        throw new AuthenticationError('El agente de servicio no pertenece a este tenant.');
      }
      return {
        kind: 'service',
        subject: client.clientId,
        tenantId: ref.tenantId,
        clientId: client.clientId,
        displayName: client.clientName,
        roles: client.serviceRoles,
        grants: [],
        scopes,
      };
    }

    const user = await this.deps.users.findById(ref.tenantId, ref.subject);
    if (user?.status !== 'active') throw new AuthenticationError('Usuario inexistente o deshabilitado.');
    return {
      kind: 'user',
      subject: user.id,
      tenantId: user.tenantId,
      clientId: client.clientId,
      displayName: user.displayName,
      roles: user.roles,
      grants: user.grants,
      scopes,
    };
  }
}
