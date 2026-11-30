import {
  assertSecretRefInScope,
  parseSecretRef,
  type SecretContext,
  type SecretScopePolicy,
} from '../../domain/secrets/secret-ref.js';
import { ValidationError } from '../../domain/shared/errors.js';
import { type SecretSealer } from '../ports/secrets.js';

/**
 * Decide cómo se guarda una credencial que llega por la API de administración:
 * - referencias (`vault:`/`env:`) se aceptan si apuntan a secretos del propio tenant;
 * - un valor en claro se cifra con la llave maestra (si hay), o se rechaza si la política
 *   no admite texto plano;
 * - un `enc:v1:` pegado desde fuera se rechaza: solo el gateway produce cifrados.
 */
export class SecretProtector {
  constructor(
    private readonly deps: { sealer?: SecretSealer; allowPlaintext: boolean; policy: SecretScopePolicy },
  ) {}

  get canSeal(): boolean {
    return this.deps.sealer !== undefined;
  }

  protect(value: string, context: SecretContext): string {
    const ref = parseSecretRef(value);
    switch (ref.kind) {
      case 'vault':
      case 'env':
        assertSecretRefInScope(ref, context, this.deps.policy);
        return value;
      case 'sealed':
        throw new ValidationError('No se aceptan valores ya cifrados: envía el secreto o una referencia.');
      case 'plain':
        if (this.deps.sealer) return this.deps.sealer.seal(value, context);
        if (this.deps.allowPlaintext) return value;
        throw new ValidationError(
          'No se admiten secretos en claro: usa una referencia vault:/env: o configura SECRETS_MASTER_KEY.',
        );
    }
  }
}
