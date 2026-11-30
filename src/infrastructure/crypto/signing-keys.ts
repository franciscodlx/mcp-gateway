import {
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  importJWK,
  importPKCS8,
  type CryptoKey,
  type JWK,
} from 'jose';

export const SIGNING_ALG = 'ES256';

/** Par de claves del gateway: firma access tokens y checkpoints de auditoría. */
export interface SigningKeys {
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey | Uint8Array;
  readonly publicJwk: JWK;
  readonly kid: string;
}

/** `privateKeyPem` (PKCS#8). Si no se da, se genera una efímera (solo desarrollo/tests). */
export async function loadSigningKeys(privateKeyPem?: string): Promise<SigningKeys> {
  let privateKey: CryptoKey;
  let publicJwk: JWK;
  if (privateKeyPem) {
    privateKey = await importPKCS8(privateKeyPem, SIGNING_ALG, { extractable: true });
    const { d: _private, ...pub } = await exportJWK(privateKey);
    publicJwk = pub;
  } else {
    const pair = await generateKeyPair(SIGNING_ALG, { extractable: true });
    privateKey = pair.privateKey;
    publicJwk = await exportJWK(pair.publicKey);
  }
  const kid = await calculateJwkThumbprint(publicJwk);
  return {
    privateKey,
    publicKey: await importJWK(publicJwk, SIGNING_ALG),
    publicJwk: { ...publicJwk, kid, alg: SIGNING_ALG, use: 'sig' },
    kid,
  };
}
