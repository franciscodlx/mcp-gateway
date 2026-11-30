import { type SecretResolver, type SecretSealer } from '../../application/ports/secrets.js';
import { type Clock } from '../../application/ports/system.js';
import {
  assertSecretRefInScope,
  parseSecretRef,
  type SecretContext,
  type SecretScopePolicy,
} from '../../domain/secrets/secret-ref.js';
import { type VaultKvClient } from './vault-kv-client.js';

/**
 * Resuelve cada tipo de referencia con su backend. Vuelve a comprobar el aislamiento por
 * tenant (defensa en profundidad: la base podría haber sido modificada por fuera de la API).
 * Los valores de Vault se cachean poco tiempo: una rotación surte efecto sin reiniciar.
 */
export class CompositeSecretResolver implements SecretResolver {
  private readonly cache = new Map<string, { value: string; expiresAt: number }>();

  constructor(
    private readonly deps: {
      policy: SecretScopePolicy;
      allowPlaintext: boolean;
      clock: Clock;
      sealer?: SecretSealer;
      vault?: VaultKvClient;
      env?: NodeJS.ProcessEnv;
      cacheTtlMs?: number;
    },
  ) {}

  async resolve(stored: string, context: SecretContext): Promise<string> {
    const ref = parseSecretRef(stored);
    assertSecretRefInScope(ref, context, this.deps.policy);
    switch (ref.kind) {
      case 'plain':
        if (!this.deps.allowPlaintext) throw new Error(`Secreto en claro no permitido (${context.purpose}).`);
        return ref.value;
      case 'sealed':
        if (!this.deps.sealer)
          throw new Error('Hay secretos cifrados pero no se configuró SECRETS_MASTER_KEY.');
        return this.deps.sealer.unseal(ref.payload, context);
      case 'env': {
        const value = (this.deps.env ?? process.env)[ref.name];
        if (!value) throw new Error(`Variable de entorno ${ref.name} no definida.`);
        return value;
      }
      case 'vault': {
        const { vault } = this.deps;
        if (!vault) throw new Error('Hay referencias a Vault pero no se configuró VAULT_ADDR.');
        const key = stored;
        const now = this.deps.clock.now().getTime();
        const hit = this.cache.get(key);
        if (hit && hit.expiresAt > now) return hit.value;
        const value = await vault.read(ref.mount, ref.path, ref.field);
        this.cache.set(key, { value, expiresAt: now + (this.deps.cacheTtlMs ?? 60_000) });
        return value;
      }
    }
  }
}
