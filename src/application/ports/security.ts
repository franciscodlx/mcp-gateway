import { type PrincipalKind } from '../../domain/access/principal.js';
import { type Scope } from '../../domain/access/scopes.js';

export interface PasswordHasher {
  hash(password: string): Promise<string>;
  verify(password: string, hash: string): Promise<boolean>;
}

/** Tokens opacos de alta entropía (códigos, refresh tokens, secretos de cliente). */
export interface SecretGenerator {
  generate(bytes?: number): string;
  /** Hash determinista para guardar/buscar el secreto sin almacenarlo en claro. */
  hash(secret: string): string;
  equals(a: string, b: string): boolean;
}

export interface AccessTokenClaims {
  readonly subject: string;
  readonly subjectKind: PrincipalKind;
  readonly tenantId: string;
  readonly clientId: string;
  readonly scopes: readonly Scope[];
  /** Audiencia (RFC 8707): el recurso MCP para el que vale el token. */
  readonly audience: string;
  readonly tokenId: string;
  readonly expiresAt: Date;
}

export interface AccessTokenService {
  issue(claims: Omit<AccessTokenClaims, 'tokenId' | 'expiresAt'>, ttlSeconds: number): Promise<string>;
  /** Valida firma, emisor, audiencia y expiración. Lanza AuthenticationError si no es válido. */
  verify(token: string): Promise<AccessTokenClaims>;
  jwks(): Promise<{ keys: Record<string, unknown>[] }>;
}
