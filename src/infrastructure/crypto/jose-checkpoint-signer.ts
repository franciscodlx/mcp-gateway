import { jwtVerify, SignJWT } from 'jose';
import { type CheckpointSigner } from '../../application/ports/checkpoints.js';
import { type AuditCheckpoint } from '../../domain/audit/checkpoint.js';
import { SIGNING_ALG, type SigningKeys } from './signing-keys.js';

const TYP = 'audit-checkpoint+jwt';

/**
 * Checkpoints como JWS (ES256) con `typ` propio: no se pueden confundir con access tokens
 * (que exigen `at+jwt`) y cualquiera con el JWKS público puede verificarlos sin el gateway.
 */
export class JoseCheckpointSigner implements CheckpointSigner {
  constructor(
    private readonly issuer: string,
    private readonly keys: SigningKeys,
  ) {}

  sign(checkpoint: AuditCheckpoint): Promise<string> {
    return new SignJWT({ tid: checkpoint.tenantId, seq: checkpoint.sequence, hash: checkpoint.hash })
      .setProtectedHeader({ alg: SIGNING_ALG, kid: this.keys.kid, typ: TYP })
      .setIssuer(this.issuer)
      .setIssuedAt(Math.floor(checkpoint.issuedAt.getTime() / 1000))
      .sign(this.keys.privateKey);
  }

  async verify(jws: string): Promise<AuditCheckpoint | null> {
    try {
      const { payload } = await jwtVerify(jws, this.keys.publicKey, {
        issuer: this.issuer,
        algorithms: [SIGNING_ALG],
        typ: TYP,
        requiredClaims: ['iat'],
      });
      const { tid, seq, hash, iat } = payload as Record<string, unknown>;
      if (
        typeof tid !== 'string' ||
        typeof seq !== 'number' ||
        !Number.isInteger(seq) ||
        seq < 1 ||
        typeof hash !== 'string' ||
        typeof iat !== 'number'
      ) {
        return null;
      }
      return { tenantId: tid, sequence: seq, hash, issuedAt: new Date(iat * 1000) };
    } catch {
      return null;
    }
  }
}
