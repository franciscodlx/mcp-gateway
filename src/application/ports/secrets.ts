import { type SecretContext } from '../../domain/secrets/secret-ref.js';

/** Cifrado envolvente con la llave maestra del gateway (o un KMS). */
export interface SecretSealer {
  /** Identificador de la llave activa (para rotación). */
  readonly keyId: string;
  /** Devuelve `enc:v1:…`, ligado al contexto (AAD): no se puede mover a otro tenant o campo. */
  seal(plaintext: string, context: SecretContext): string;
  /** Recibe lo que sigue a `enc:v1:`. Lanza si la llave no corresponde o el contexto no coincide. */
  unseal(payload: string, context: SecretContext): string;
}

/** Convierte lo guardado (referencia, cifrado o heredado) en el valor real, justo al usarlo. */
export interface SecretResolver {
  resolve(stored: string, context: SecretContext): Promise<string>;
}
