import { isTenantAdmin } from '../../domain/access/policy-evaluator.js';
import { type Principal } from '../../domain/access/principal.js';
import { type Scope } from '../../domain/access/scopes.js';
import { AuthorizationError } from '../../domain/shared/errors.js';

/**
 * La API de administración exige *ambas* cosas: rol `admin` en el tenant y el scope adecuado
 * en el token. Así, un agente que actúa en nombre de un admin no hereda poderes de admin
 * salvo que el usuario se los haya delegado explícitamente.
 */
export function requireAdmin(principal: Principal, scope: Scope): void {
  if (!isTenantAdmin(principal)) {
    throw new AuthorizationError('Se requiere rol admin en el tenant.', 'not_admin');
  }
  if (!principal.scopes.has(scope)) {
    throw new AuthorizationError(`El token no tiene el scope ${scope}.`, 'missing_scope', scope);
  }
}
