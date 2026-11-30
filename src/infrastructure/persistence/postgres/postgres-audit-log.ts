import { type AuditLog, type AuditQuery, type ChainHead } from '../../../application/ports/audit-log.js';
import { type Clock, type IdGenerator } from '../../../application/ports/system.js';
import {
  type AuditAction,
  type AuditActor,
  type AuditEvent,
  type AuditEventDraft,
  type AuditOutcome,
} from '../../../domain/audit/audit-event.js';
import { computeAuditHash, GENESIS_HASH } from '../../../domain/audit/hash-chain.js';
import { type Pool, withTransaction } from './database.js';

type Row = Record<string, unknown>;

const opt = <K extends string>(key: K, value: unknown) =>
  (value === null || value === undefined ? {} : { [key]: value }) as Partial<Record<K, never>>;

function toEvent(r: Row): AuditEvent {
  return {
    id: r['id'] as string,
    tenantId: r['tenant_id'] as string,
    sequence: Number(r['sequence']),
    occurredAt: r['occurred_at'] as Date,
    action: r['action'] as AuditAction,
    outcome: r['outcome'] as AuditOutcome,
    actor: r['actor'] as AuditActor,
    ...opt('resource', r['resource']),
    ...opt('reason', r['reason']),
    ...opt('requestId', r['request_id']),
    ...opt('ip', r['ip']),
    ...opt('durationMs', r['duration_ms']),
    ...opt('metadata', r['metadata']),
    prevHash: r['prev_hash'] as string,
    hash: r['hash'] as string,
  };
}

/**
 * Append serializado por tenant mediante `SELECT … FOR UPDATE` sobre `audit_heads`:
 * tenants distintos escriben en paralelo; el mismo tenant, en orden estricto.
 * La tabla de eventos tiene triggers que bloquean UPDATE/DELETE/TRUNCATE.
 */
export class PostgresAuditLog implements AuditLog {
  constructor(
    private readonly pool: Pool,
    private readonly clock: Clock,
    private readonly ids: IdGenerator,
  ) {}

  append(draft: AuditEventDraft): Promise<AuditEvent> {
    return withTransaction(this.pool, async (client) => {
      await client.query(
        'INSERT INTO audit_heads (tenant_id, last_sequence, last_hash) VALUES ($1, 0, $2) ON CONFLICT DO NOTHING',
        [draft.tenantId, GENESIS_HASH],
      );
      const { rows } = await client.query<{ last_sequence: string; last_hash: string }>(
        'SELECT last_sequence, last_hash FROM audit_heads WHERE tenant_id = $1 FOR UPDATE',
        [draft.tenantId],
      );
      const head = rows[0];
      if (!head) throw new Error(`Cabeza de auditoría ausente para ${draft.tenantId}.`);
      const unsigned = {
        ...draft,
        id: this.ids.next(),
        sequence: Number(head.last_sequence) + 1,
        occurredAt: this.clock.now(),
        prevHash: head.last_hash,
      };
      const event: AuditEvent = { ...unsigned, hash: computeAuditHash(unsigned) };

      await client.query(
        `INSERT INTO audit_events (tenant_id, sequence, id, occurred_at, action, outcome, actor, resource, reason,
           request_id, ip, duration_ms, metadata, prev_hash, hash)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
        [
          event.tenantId,
          event.sequence,
          event.id,
          event.occurredAt,
          event.action,
          event.outcome,
          JSON.stringify(event.actor),
          event.resource ?? null,
          event.reason ?? null,
          event.requestId ?? null,
          event.ip ?? null,
          event.durationMs ?? null,
          event.metadata === undefined ? null : JSON.stringify(event.metadata),
          event.prevHash,
          event.hash,
        ],
      );
      await client.query('UPDATE audit_heads SET last_sequence = $2, last_hash = $3 WHERE tenant_id = $1', [
        event.tenantId,
        event.sequence,
        event.hash,
      ]);
      return event;
    });
  }

  async query(q: AuditQuery): Promise<AuditEvent[]> {
    const where = ['tenant_id = $1'];
    const params: unknown[] = [q.tenantId];
    const add = (clause: string, value: unknown) => {
      params.push(value);
      where.push(clause.replace('?', `$${params.length}`));
    };
    if (q.action) add('action = ?', q.action);
    if (q.outcome) add('outcome = ?', q.outcome);
    if (q.actorId) add("actor->>'id' = ?", q.actorId);
    if (q.resource) add('resource = ?', q.resource);
    if (q.from) add('occurred_at >= ?', q.from);
    if (q.to) add('occurred_at <= ?', q.to);
    if (q.before !== undefined) add('sequence < ?', q.before);
    params.push(q.limit);
    const { rows } = await this.pool.query<Row>(
      `SELECT * FROM audit_events WHERE ${where.join(' AND ')} ORDER BY sequence DESC LIMIT $${params.length}`,
      params,
    );
    return rows.map(toEvent);
  }

  async readChain(tenantId: string, afterSequence: number, limit: number): Promise<AuditEvent[]> {
    const { rows } = await this.pool.query<Row>(
      'SELECT * FROM audit_events WHERE tenant_id = $1 AND sequence > $2 ORDER BY sequence ASC LIMIT $3',
      [tenantId, afterSequence, limit],
    );
    return rows.map(toEvent);
  }

  async head(tenantId: string): Promise<ChainHead | null> {
    const { rows } = await this.pool.query<HeadRow>(
      'SELECT tenant_id, last_sequence, last_hash FROM audit_heads WHERE tenant_id = $1 AND last_sequence > 0',
      [tenantId],
    );
    return rows[0] ? toHead(rows[0]) : null;
  }

  async listHeads(): Promise<ChainHead[]> {
    const { rows } = await this.pool.query<HeadRow>(
      'SELECT tenant_id, last_sequence, last_hash FROM audit_heads WHERE last_sequence > 0',
    );
    return rows.map(toHead);
  }
}

interface HeadRow {
  tenant_id: string;
  last_sequence: string;
  last_hash: string;
}

const toHead = (r: HeadRow): ChainHead => ({
  tenantId: r.tenant_id,
  sequence: Number(r.last_sequence),
  hash: r.last_hash,
});
