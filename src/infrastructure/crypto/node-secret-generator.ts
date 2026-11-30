import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { type SecretGenerator } from '../../application/ports/security.js';

/**
 * Secretos opacos de 256 bits. Al ser de alta entropía, SHA-256 basta para almacenarlos
 * (no hace falta un KDF lento como con contraseñas humanas).
 */
export class NodeSecretGenerator implements SecretGenerator {
  generate(bytes = 32): string {
    return randomBytes(bytes).toString('base64url');
  }

  hash(secret: string): string {
    return createHash('sha256').update(secret).digest('hex');
  }

  equals(a: string, b: string): boolean {
    const left = Buffer.from(a);
    const right = Buffer.from(b);
    return left.length === right.length && timingSafeEqual(left, right);
  }
}
