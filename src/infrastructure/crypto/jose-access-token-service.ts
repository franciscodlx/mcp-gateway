import { randomUUID } from 'node:crypto';
import {
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  importJWK,
  importPKCS8,
  jwtVerify,
  SignJWT,
  errors as joseErrors,
  type CryptoKey,
  type JWK,
} from 'jose';
import { type AccessTokenClaims, type AccessTokenService } from '../../application/ports/security.js';
import { isScope } from '../../domain/access/scopes.js';
import { AuthenticationError } from '../../domain/shared/errors.js';

const ALG = 'ES256';

interface KeyMaterial {
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey | Uint8Array;
  readonly publicJwk: JWK;
  readonly kid: string;
}

/**
 * Access tokens JWT (RFC 9068) firmados con ES256. La clave pública se publica en JWKS
 * para que otros servicios puedan validar tokens sin llamar al gateway.
 */
export class JoseAccessTokenService implements AccessTokenService {
  private constructor(
    private readonly issuer: string,
    private readonly keys: KeyMaterial,
  ) {}

  /** `privateKeyPem` (PKCS#8). Si no se da, se genera una efímera (solo desarrollo). */
  static async create(issuer: string, privateKeyPem?: string): Promise<JoseAccessTokenService> {
    let privateKey: CryptoKey;
    let publicJwk: JWK;
    if (privateKeyPem) {
      privateKey = await importPKCS8(privateKeyPem, ALG, { extractable: true });
      const { d: _private, ...pub } = await exportJWK(privateKey);
      publicJwk = pub;
    } else {
      const pair = await generateKeyPair(ALG, { extractable: true });
      privateKey = pair.privateKey;
      publicJwk = await exportJWK(pair.publicKey);
    }
    const kid = await calculateJwkThumbprint(publicJwk);
    const publicKey = await importJWK(publicJwk, ALG);
    return new JoseAccessTokenService(issuer, {
      privateKey,
      publicKey,
      publicJwk: { ...publicJwk, kid, alg: ALG, use: 'sig' },
      kid,
    });
  }

  async issue(claims: Omit<AccessTokenClaims, 'tokenId' | 'expiresAt'>, ttlSeconds: number): Promise<string> {
    return new SignJWT({
      tid: claims.tenantId,
      client_id: claims.clientId,
      scope: claims.scopes.join(' '),
      sub_kind: claims.subjectKind,
    })
      .setProtectedHeader({ alg: ALG, kid: this.keys.kid, typ: 'at+jwt' })
      .setIssuer(this.issuer)
      .setAudience(claims.audience)
      .setSubject(claims.subject)
      .setJti(randomUUID())
      .setIssuedAt()
      .setExpirationTime(`${ttlSeconds}s`)
      .sign(this.keys.privateKey);
  }

  async verify(token: string): Promise<AccessTokenClaims> {
    try {
      const { payload } = await jwtVerify(token, this.keys.publicKey, {
        issuer: this.issuer,
        algorithms: [ALG],
        typ: 'at+jwt',
        clockTolerance: 5,
        requiredClaims: ['sub', 'aud', 'exp', 'jti'],
      });
      const { tid, client_id: clientId, scope, sub_kind: subKind } = payload as Record<string, unknown>;
      const audience = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;
      const { sub, jti, exp } = payload;
      if (
        typeof sub !== 'string' ||
        typeof jti !== 'string' ||
        typeof exp !== 'number' ||
        typeof tid !== 'string' ||
        typeof clientId !== 'string' ||
        typeof scope !== 'string' ||
        (subKind !== 'user' && subKind !== 'service') ||
        !audience
      ) {
        throw new AuthenticationError('Token con claims incompletos.');
      }
      return {
        subject: sub,
        subjectKind: subKind,
        tenantId: tid,
        clientId,
        scopes: scope.split(' ').filter(isScope),
        audience,
        tokenId: jti,
        expiresAt: new Date(exp * 1000),
      };
    } catch (error) {
      if (error instanceof AuthenticationError) throw error;
      if (error instanceof joseErrors.JOSEError) {
        throw new AuthenticationError(`Token inválido: ${error.code}.`, { cause: error });
      }
      throw error;
    }
  }

  jwks(): Promise<{ keys: Record<string, unknown>[] }> {
    return Promise.resolve({ keys: [this.keys.publicJwk as Record<string, unknown>] });
  }
}
