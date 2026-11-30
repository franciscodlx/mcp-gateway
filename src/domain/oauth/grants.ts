import { type PrincipalKind } from '../access/principal.js';
import { type Scope } from '../access/scopes.js';

/** Código de autorización. Solo se guarda su hash; vive segundos y es de un solo uso. */
export interface AuthorizationCode {
  readonly codeHash: string;
  readonly clientId: string;
  readonly tenantId: string;
  readonly userId: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly scopes: readonly Scope[];
  readonly resource: string;
  readonly expiresAt: Date;
  readonly consumedAt?: Date;
  /** Familia de refresh tokens nacida de este código (para revocar si el código se reusa). */
  readonly familyId: string;
}

/**
 * Refresh token opaco con rotación obligatoria (OAuth 2.1 §4.3.1). Todos los tokens
 * de una misma concesión comparten `familyId`: si se reutiliza uno ya rotado, se revoca la familia.
 */
export interface RefreshToken {
  readonly tokenHash: string;
  readonly familyId: string;
  readonly clientId: string;
  readonly tenantId: string;
  readonly subject: string;
  readonly subjectKind: PrincipalKind;
  readonly scopes: readonly Scope[];
  readonly resource: string;
  readonly createdAt: Date;
  readonly expiresAt: Date;
  readonly rotatedAt?: Date;
  readonly revokedAt?: Date;
}
