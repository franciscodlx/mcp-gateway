import {
  type AuditAction,
  type AuditEvent,
  type AuditEventDraft,
  type AuditOutcome,
} from '../../domain/audit/audit-event.js';

export interface AuditQuery {
  readonly tenantId: string;
  readonly action?: AuditAction;
  readonly outcome?: AuditOutcome;
  readonly actorId?: string;
  readonly resource?: string;
  readonly from?: Date;
  readonly to?: Date;
  /** Paginación descendente por secuencia: devuelve eventos con sequence < before. */
  readonly before?: number;
  readonly limit: number;
}

/** Último eslabón de la cadena de un tenant. */
export interface ChainHead {
  readonly tenantId: string;
  readonly sequence: number;
  readonly hash: string;
}

/**
 * Log de auditoría append-only con cadena de hashes por tenant. La implementación debe
 * serializar los `append` de un mismo tenant (secuencia y prevHash consistentes).
 */
export interface AuditLog {
  append(draft: AuditEventDraft): Promise<AuditEvent>;
  query(query: AuditQuery): Promise<AuditEvent[]>;
  /** Tramo ascendente de la cadena para verificación. */
  readChain(tenantId: string, afterSequence: number, limit: number): Promise<AuditEvent[]>;
  head(tenantId: string): Promise<ChainHead | null>;
  /** Cabezas de todas las cadenas (para anclarlas periódicamente). */
  listHeads(): Promise<ChainHead[]>;
}
