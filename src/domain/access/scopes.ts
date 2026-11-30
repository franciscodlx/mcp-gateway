/**
 * Scopes OAuth que entiende el gateway. Son de grano grueso (qué *tipo* de operación);
 * el permiso fino por herramienta lo deciden roles y grants (ver policy-evaluator).
 */
export const Scopes = {
  toolsRead: 'tools:read',
  toolsCall: 'tools:call',
  auditRead: 'audit:read',
  adminWrite: 'admin:write',
  approvalsWrite: 'approvals:write',
} as const;

export type Scope = (typeof Scopes)[keyof typeof Scopes];

export const ALL_SCOPES: readonly Scope[] = Object.values(Scopes);

/** Lo que obtiene un cliente MCP si no pide scopes explícitos. */
export const DEFAULT_SCOPES: readonly Scope[] = [Scopes.toolsRead, Scopes.toolsCall];

export function isScope(value: string): value is Scope {
  return (ALL_SCOPES as readonly string[]).includes(value);
}

/** Parsea un `scope` OAuth (separado por espacios). Devuelve null si hay alguno desconocido. */
export function parseScopes(raw: string | undefined): Scope[] | null {
  if (raw === undefined || raw.trim() === '') return null;
  const parts = [...new Set(raw.trim().split(/\s+/))];
  return parts.every(isScope) ? parts : null;
}

export function formatScopes(scopes: Iterable<Scope>): string {
  return [...scopes].join(' ');
}
