import { type ToolGrant } from './role.js';
import { type Scope } from './scopes.js';

/**
 * Quién está actuando. `user` = persona que delegó en un agente (authorization_code);
 * `service` = agente autónomo con credenciales propias (client_credentials).
 */
export type PrincipalKind = 'user' | 'service';

export interface Principal {
  readonly kind: PrincipalKind;
  /** userId o clientId según `kind`. */
  readonly subject: string;
  readonly tenantId: string;
  /** Cliente OAuth (el agente) a través del cual actúa. */
  readonly clientId: string;
  readonly displayName: string;
  readonly roles: readonly string[];
  /** Grants directos del sujeto (excepciones por usuario). */
  readonly grants: readonly ToolGrant[];
  readonly scopes: ReadonlySet<Scope>;
}

export function hasScope(principal: Principal, scope: Scope): boolean {
  return principal.scopes.has(scope);
}
