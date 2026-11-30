import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { type SecretSealer } from '../../application/ports/secrets.js';
import { SEALED_PREFIX, type SecretContext } from '../../domain/secrets/secret-ref.js';

const aad = (context: SecretContext) => Buffer.from(`${context.tenantId}|${context.purpose}`, 'utf8');
const keyIdOf = (key: Buffer) => createHash('sha256').update(key).digest('hex').slice(0, 8);

/**
 * Cifrado autenticado AES-256-GCM con la llave maestra del gateway.
 * Formato: `enc:v1:<kid>:<iv>.<ciphertext>.<tag>` (base64url). El contexto (tenant + campo)
 * va como AAD: copiar el cifrado a otro tenant u otro campo hace fallar el descifrado.
 * Rotación: la llave activa cifra; las anteriores (`previousKeys`) solo descifran.
 */
export class AesGcmSealer implements SecretSealer {
  readonly keyId: string;
  private readonly keys: Map<string, Buffer>;

  constructor(
    private readonly activeKey: Buffer,
    previousKeys: readonly Buffer[] = [],
  ) {
    for (const key of [activeKey, ...previousKeys]) {
      if (key.length !== 32) throw new Error('La llave maestra debe tener 32 bytes (AES-256).');
    }
    this.keyId = keyIdOf(activeKey);
    this.keys = new Map([activeKey, ...previousKeys].map((key) => [keyIdOf(key), key]));
  }

  /** Acepta la llave en base64 (lo que genera `pnpm keys:master`). */
  static fromBase64(active: string, previous: readonly string[] = []): AesGcmSealer {
    const decode = (value: string) => Buffer.from(value.trim(), 'base64');
    return new AesGcmSealer(decode(active), previous.map(decode));
  }

  seal(plaintext: string, context: SecretContext): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.activeKey, iv);
    cipher.setAAD(aad(context));
    const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const parts = [iv, ciphertext, cipher.getAuthTag()].map((b) => b.toString('base64url'));
    return `${SEALED_PREFIX}${this.keyId}:${parts.join('.')}`;
  }

  unseal(payload: string, context: SecretContext): string {
    const [kid, body] = payload.split(':', 2);
    const key = kid ? this.keys.get(kid) : undefined;
    if (!key || !body) throw new Error(`Secreto cifrado con una llave desconocida (${kid ?? '?'}).`);
    const [iv, ciphertext, tag] = body.split('.').map((part) => Buffer.from(part, 'base64url'));
    if (!iv || !ciphertext || !tag) throw new Error('Secreto cifrado mal formado.');
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad(context));
    decipher.setAuthTag(tag);
    try {
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    } catch {
      throw new Error('No se pudo descifrar el secreto (llave o contexto incorrectos).');
    }
  }
}
