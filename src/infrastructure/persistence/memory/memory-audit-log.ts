import { type AuditLog, type AuditQuery, type ChainHead } from '../../../application/ports/audit-log.js';
import { type Clock, type IdGenerator } from '../../../application/ports/system.js';
import { type AuditEvent, type AuditEventDraft } from '../../../domain/audit/audit-event.js';
import { computeAuditHash, GENESIS_HASH } from '../../../domain/audit/hash-chain.js';

/** Log de auditoría en memoria con la misma semántica de cadena que el de Postgres. */
export class MemoryAuditLog implements AuditLog {
  private readonly chains = new Map<string, AuditEvent[]>();

  constructor(
    private readonly clock: Clock,
    private readonly ids: IdGenerator,
  ) {}

  append(draft: AuditEventDraft): Promise<AuditEvent> {
    const chain = this.chains.get(draft.tenantId) ?? [];
    const last = chain.at(-1);
    const unsigned = {
      ...draft,
      id: this.ids.next(),
      sequence: (last?.sequence ?? 0) + 1,
      occurredAt: this.clock.now(),
      prevHash: last?.hash ?? GENESIS_HASH,
    };
    const event: AuditEvent = { ...unsigned, hash: computeAuditHash(unsigned) };
    chain.push(event);
    this.chains.set(draft.tenantId, chain);
    return Promise.resolve(event);
  }

  query(q: AuditQuery): Promise<AuditEvent[]> {
    const events = (this.chains.get(q.tenantId) ?? [])
      .filter(
        (e) =>
          (q.action === undefined || e.action === q.action) &&
          (q.outcome === undefined || e.outcome === q.outcome) &&
          (q.actorId === undefined || e.actor.id === q.actorId) &&
          (q.resource === undefined || e.resource === q.resource) &&
          (q.from === undefined || e.occurredAt >= q.from) &&
          (q.to === undefined || e.occurredAt <= q.to) &&
          (q.before === undefined || e.sequence < q.before),
      )
      .reverse()
      .slice(0, q.limit);
    return Promise.resolve(events);
  }

  readChain(tenantId: string, afterSequence: number, limit: number): Promise<AuditEvent[]> {
    const chain = this.chains.get(tenantId) ?? [];
    return Promise.resolve(chain.filter((e) => e.sequence > afterSequence).slice(0, limit));
  }

  head(tenantId: string): Promise<ChainHead | null> {
    const last = this.chains.get(tenantId)?.at(-1);
    return Promise.resolve(last ? { tenantId, sequence: last.sequence, hash: last.hash } : null);
  }

  listHeads(): Promise<ChainHead[]> {
    return Promise.resolve(
      [...this.chains.entries()].flatMap(([tenantId, chain]) => {
        const last = chain.at(-1);
        return last ? [{ tenantId, sequence: last.sequence, hash: last.hash }] : [];
      }),
    );
  }

  /** Solo para tests: permite simular manipulación del almacenamiento. */
  tamper(tenantId: string, sequence: number, patch: Partial<AuditEvent>): void {
    const chain = this.chains.get(tenantId) ?? [];
    const index = chain.findIndex((e) => e.sequence === sequence);
    const current = chain[index];
    if (current) chain[index] = { ...current, ...patch };
  }
}
