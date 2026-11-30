import {
  IDP_CLIENT_SECRET_PURPOSE,
  secretSourceOf,
  upstreamHeaderPurpose,
} from '../../domain/secrets/secret-ref.js';
import { type AuditLog } from '../ports/audit-log.js';
import {
  type IdentityProviderRepository,
  type TenantRepository,
  type UpstreamRepository,
} from '../ports/repositories.js';
import { type SecretSealer } from '../ports/secrets.js';

/**
 * Migración de datos heredados: cifra con la llave maestra toda credencial que siga en claro
 * en la base (headers de upstreams y secretos de IdP). Idempotente; se ejecuta al arrancar.
 */
export class SealStoredSecrets {
  constructor(
    private readonly deps: {
      tenants: TenantRepository;
      upstreams: UpstreamRepository;
      identityProviders: IdentityProviderRepository;
      sealer: SecretSealer;
      audit: AuditLog;
    },
  ) {}

  async execute(): Promise<number> {
    const { sealer } = this.deps;
    let total = 0;
    for (const tenant of await this.deps.tenants.list()) {
      let sealed = 0;
      for (const upstream of await this.deps.upstreams.list(tenant.id)) {
        const plain = Object.entries(upstream.headers).filter(([, v]) => secretSourceOf(v) === 'plain');
        if (plain.length === 0) continue;
        const headers = { ...upstream.headers };
        for (const [name, value] of plain) {
          headers[name] = sealer.seal(value, {
            tenantId: tenant.id,
            purpose: upstreamHeaderPurpose(upstream.id, name),
          });
        }
        await this.deps.upstreams.save({ ...upstream, headers });
        sealed += plain.length;
      }
      const idp = await this.deps.identityProviders.findByTenant(tenant.id);
      if (idp && secretSourceOf(idp.clientSecret) === 'plain') {
        const clientSecret = sealer.seal(idp.clientSecret, {
          tenantId: tenant.id,
          purpose: IDP_CLIENT_SECRET_PURPOSE,
        });
        await this.deps.identityProviders.save({ ...idp, clientSecret });
        sealed += 1;
      }
      if (sealed > 0) {
        await this.deps.audit.append({
          tenantId: tenant.id,
          action: 'admin.secrets_sealed',
          outcome: 'success',
          actor: { type: 'system', id: 'secrets-migration' },
          metadata: { sealed, keyId: sealer.keyId },
        });
        total += sealed;
      }
    }
    return total;
  }
}
