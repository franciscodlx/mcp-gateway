import { type ToolDefinition } from '../catalog/tool.js';
import { type Principal, hasScope } from './principal.js';
import { type Role, type ToolGrant, ADMIN_ROLE } from './role.js';
import { type Scope, Scopes } from './scopes.js';
import { isWildcardPattern, matchesToolPattern } from './tool-pattern.js';

export type ToolAction = 'list' | 'call';

export type DecisionReason =
  'allowed' | 'missing_scope' | 'tool_disabled' | 'explicit_deny' | 'no_matching_grant';

export interface AccessDecision {
  readonly allowed: boolean;
  readonly reason: DecisionReason;
  /** Qué regla decidió, p. ej. `role:analyst allow hr.*`. Va a auditoría. */
  readonly matchedBy?: string;
  readonly requiredScope?: Scope;
}

interface SourcedGrant {
  readonly source: string;
  readonly grant: ToolGrant;
}

const REQUIRED_SCOPE: Record<ToolAction, Scope> = {
  list: Scopes.toolsRead,
  call: Scopes.toolsCall,
};

/**
 * Política de acceso a herramientas (evaluación pura, sin I/O):
 *
 * 1. El token debe tener el scope de la acción (`tools:read` / `tools:call`).
 * 2. La herramienta debe estar habilitada en el catálogo del tenant.
 * 3. Cualquier `deny` aplicable (usuario o rol) gana — deny-overrides.
 * 4. Si no, basta un `allow` aplicable.
 * 5. Por defecto se niega (default-deny).
 *
 * Regla de seguridad adicional: los comodines nunca *conceden* herramientas de riesgo alto;
 * esas se otorgan por nombre exacto. Un `deny` con comodín sí las alcanza.
 */
export function evaluateToolAccess(
  principal: Principal,
  roles: readonly Role[],
  tool: ToolDefinition,
  action: ToolAction,
): AccessDecision {
  const requiredScope = REQUIRED_SCOPE[action];
  if (!hasScope(principal, requiredScope)) {
    return { allowed: false, reason: 'missing_scope', requiredScope };
  }
  if (!tool.enabled) {
    return { allowed: false, reason: 'tool_disabled' };
  }

  const applicable = collectGrants(principal, roles).filter(({ grant }) =>
    matchesToolPattern(grant.pattern, tool.name),
  );

  const deny = applicable.find(({ grant }) => grant.effect === 'deny');
  if (deny) return { allowed: false, reason: 'explicit_deny', matchedBy: describe(deny) };

  const allow = applicable.find(
    ({ grant }) =>
      grant.effect === 'allow' && (tool.riskLevel !== 'high' || !isWildcardPattern(grant.pattern)),
  );
  if (allow) return { allowed: true, reason: 'allowed', matchedBy: describe(allow) };

  return { allowed: false, reason: 'no_matching_grant' };
}

export function isTenantAdmin(principal: Principal): boolean {
  return principal.roles.includes(ADMIN_ROLE);
}

function collectGrants(principal: Principal, roles: readonly Role[]): SourcedGrant[] {
  const assigned = roles.filter(
    (role) => role.tenantId === principal.tenantId && principal.roles.includes(role.name),
  );
  return [
    ...principal.grants.map((grant) => ({ source: `${principal.kind}:${principal.subject}`, grant })),
    ...assigned.flatMap((role) => role.grants.map((grant) => ({ source: `role:${role.name}`, grant }))),
  ];
}

function describe({ source, grant }: SourcedGrant): string {
  return `${source} ${grant.effect} ${grant.pattern}`;
}
