/**
 * Punto de anclaje de la cadena de auditoría: "a esta hora, el evento N del tenant T tenía
 * el hash H". Firmado por el gateway y guardado *fuera* de la base (SIEM, bucket WORM…).
 *
 * La cadena de hashes detecta alteraciones parciales, pero quien controle la base podría
 * reescribirla entera de forma coherente. Un checkpoint externo lo impide: el hash anclado
 * deja de coincidir.
 */
export interface AuditCheckpoint {
  readonly tenantId: string;
  readonly sequence: number;
  readonly hash: string;
  readonly issuedAt: Date;
}

export interface SignedCheckpoint {
  readonly checkpoint: AuditCheckpoint;
  /** JWS compacto verificable con el JWKS público del gateway. */
  readonly jws: string;
}

export type CheckpointProblem =
  'invalid_signature' | 'other_tenant' | 'event_missing' | 'hash_mismatch' | 'chain_broken';

export interface CheckpointVerification {
  readonly valid: boolean;
  readonly checkpoint?: AuditCheckpoint;
  readonly problem?: CheckpointProblem;
}
