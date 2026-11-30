import { assertValidToolPattern } from './tool-pattern.js';

export type GrantEffect = 'allow' | 'deny';

/** Permiso sobre un conjunto de herramientas, expresado como patrón glob. */
export interface ToolGrant {
  readonly pattern: string;
  readonly effect: GrantEffect;
}

export interface Role {
  readonly tenantId: string;
  readonly name: string;
  readonly description: string;
  readonly grants: readonly ToolGrant[];
}

/** Rol reservado: habilita la API de administración del propio tenant. */
export const ADMIN_ROLE = 'admin';

export const ROLE_NAME_PATTERN = /^[a-z][a-z0-9_-]{1,39}$/;

export function assertValidGrants(grants: readonly ToolGrant[]): void {
  for (const grant of grants) assertValidToolPattern(grant.pattern);
}
