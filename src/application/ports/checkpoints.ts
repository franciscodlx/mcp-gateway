import { type AuditCheckpoint, type SignedCheckpoint } from '../../domain/audit/checkpoint.js';

/** Firma y verifica checkpoints de auditoría con la clave del gateway. */
export interface CheckpointSigner {
  sign(checkpoint: AuditCheckpoint): Promise<string>;
  /** Devuelve null si la firma, el emisor o el formato no son válidos. */
  verify(jws: string): Promise<AuditCheckpoint | null>;
}

/** Destino externo e independiente de la base donde se guardan los checkpoints. */
export interface AnchorSink {
  readonly name: string;
  publish(checkpoints: readonly SignedCheckpoint[]): Promise<void>;
}
