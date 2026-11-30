import { createHash } from 'node:crypto';
import { type AuditEvent } from './audit-event.js';

/** Hash "génesis" con el que arranca la cadena de cada tenant. */
export const GENESIS_HASH = '0'.repeat(64);

type HashableEvent = Omit<AuditEvent, 'hash'>;

/**
 * Cadena de hashes tipo log append-only: cada evento firma su contenido + el hash previo.
 * Alterar, borrar o reordenar cualquier evento rompe la verificación desde ese punto.
 */
export function computeAuditHash(event: HashableEvent): string {
  return createHash('sha256')
    .update(canonicalJson(toHashable(event)))
    .digest('hex');
}

export interface ChainVerification {
  readonly valid: boolean;
  readonly checked: number;
  readonly lastSequence: number;
  readonly lastHash: string;
  readonly brokenAt?: {
    readonly sequence: number;
    readonly problem: 'hash_mismatch' | 'broken_link' | 'gap';
  };
}

/** Verifica un tramo contiguo de la cadena, opcionalmente continuando desde un hash/secuencia anterior. */
export function verifyAuditChain(
  events: readonly AuditEvent[],
  start: { prevHash: string; sequence: number } = { prevHash: GENESIS_HASH, sequence: 0 },
): ChainVerification {
  let prevHash = start.prevHash;
  let sequence = start.sequence;
  let checked = 0;
  for (const event of events) {
    const fail = (problem: 'hash_mismatch' | 'broken_link' | 'gap'): ChainVerification => ({
      valid: false,
      checked,
      lastSequence: sequence,
      lastHash: prevHash,
      brokenAt: { sequence: event.sequence, problem },
    });
    if (event.sequence !== sequence + 1) return fail('gap');
    if (event.prevHash !== prevHash) return fail('broken_link');
    if (computeAuditHash(event) !== event.hash) return fail('hash_mismatch');
    prevHash = event.hash;
    sequence = event.sequence;
    checked += 1;
  }
  return { valid: true, checked, lastSequence: sequence, lastHash: prevHash };
}

function toHashable(event: HashableEvent): Record<string, unknown> {
  return {
    id: event.id,
    tenantId: event.tenantId,
    sequence: event.sequence,
    occurredAt: event.occurredAt.toISOString(),
    action: event.action,
    outcome: event.outcome,
    actor: event.actor,
    resource: event.resource ?? null,
    reason: event.reason ?? null,
    requestId: event.requestId ?? null,
    ip: event.ip ?? null,
    durationMs: event.durationMs ?? null,
    metadata: event.metadata ?? null,
    prevHash: event.prevHash,
  };
}

/** JSON determinista: llaves ordenadas, sin `undefined`. Necesario para que el hash sea estable. */
export function canonicalJson(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`);
  return `{${entries.join(',')}}`;
}
