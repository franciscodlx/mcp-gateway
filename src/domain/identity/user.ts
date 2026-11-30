import { type ToolGrant } from '../access/role.js';

export type UserStatus = 'active' | 'disabled';

export interface User {
  readonly id: string;
  readonly tenantId: string;
  readonly email: string;
  readonly displayName: string;
  /** Ausente en usuarios que solo entran por SSO (creados en su primer login federado). */
  readonly passwordHash?: string;
  /** Identidad en el IdP corporativo (`iss|sub`): vínculo estable aunque cambie el correo. */
  readonly externalId?: string;
  readonly status: UserStatus;
  readonly roles: readonly string[];
  /** Excepciones por usuario (allow/deny) que se suman a las de sus roles. */
  readonly grants: readonly ToolGrant[];
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}
