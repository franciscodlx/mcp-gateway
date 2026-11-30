import { type Principal } from '../../domain/access/principal.js';
import { Scopes } from '../../domain/access/scopes.js';
import {
  type AuditCheckpoint,
  type CheckpointVerification,
  type SignedCheckpoint,
} from '../../domain/audit/checkpoint.js';
import { GENESIS_HASH, verifyAuditChain } from '../../domain/audit/hash-chain.js';
import { NotFoundError } from '../../domain/shared/errors.js';
import { requireAdmin } from '../admin/admin-guard.js';
import { type AuditLog, type ChainHead } from '../ports/audit-log.js';
import { type AnchorSink, type CheckpointSigner } from '../ports/checkpoints.js';
import { type Clock, type Logger } from '../ports/system.js';

/**
 * Anclaje externo de la cadena de auditoría:
 * - `issue`: checkpoint firmado del estado actual del tenant (lo guarda el auditor/SIEM).
 * - `verify`: comprueba un checkpoint guardado contra la base. Si alguien reescribió la
 *   cadena (aunque de forma coherente), el hash anclado deja de coincidir.
 * - `publishChanged`: tarea periódica que envía a un destino externo las cadenas que avanzaron.
 */
export class AuditAnchoring {
  /** Última secuencia publicada por tenant, para no reenviar cadenas sin cambios. */
  private readonly published = new Map<string, number>();

  constructor(
    private readonly deps: {
      audit: AuditLog;
      signer: CheckpointSigner;
      clock: Clock;
      logger: Logger;
      sink?: AnchorSink;
    },
  ) {}

  async issue(admin: Principal): Promise<SignedCheckpoint> {
    requireAdmin(admin, Scopes.auditRead);
    const head = await this.deps.audit.head(admin.tenantId);
    if (!head) throw new NotFoundError('El tenant aún no tiene eventos de auditoría.');
    return this.sign(head);
  }

  async verify(admin: Principal, jws: string): Promise<CheckpointVerification> {
    requireAdmin(admin, Scopes.auditRead);
    const checkpoint = await this.deps.signer.verify(jws);
    if (!checkpoint) return { valid: false, problem: 'invalid_signature' };
    if (checkpoint.tenantId !== admin.tenantId) return { valid: false, checkpoint, problem: 'other_tenant' };

    // Se lee el evento anclado y su predecesor: además de comparar el hash, se recalcula
    // y se comprueba el eslabón (detecta un evento alterado que conserva su hash viejo).
    const { sequence } = checkpoint;
    const page = await this.deps.audit.readChain(checkpoint.tenantId, Math.max(0, sequence - 2), 2);
    const event = page.find((e) => e.sequence === sequence);
    const previous = page.find((e) => e.sequence === sequence - 1);
    if (!event) return { valid: false, checkpoint, problem: 'event_missing' };
    if (event.hash !== checkpoint.hash) return { valid: false, checkpoint, problem: 'hash_mismatch' };
    const link = verifyAuditChain([event], {
      prevHash: sequence === 1 ? GENESIS_HASH : (previous?.hash ?? ''),
      sequence: sequence - 1,
    });
    return link.valid ? { valid: true, checkpoint } : { valid: false, checkpoint, problem: 'chain_broken' };
  }

  /** Publica checkpoints de las cadenas que avanzaron desde la última publicación. */
  async publishChanged(): Promise<number> {
    const { sink, logger } = this.deps;
    if (!sink) return 0;
    const changed = (await this.deps.audit.listHeads()).filter(
      (head) => this.published.get(head.tenantId) !== head.sequence,
    );
    if (changed.length === 0) return 0;

    const signed = await Promise.all(changed.map((head) => this.sign(head)));
    await sink.publish(signed);
    for (const head of changed) this.published.set(head.tenantId, head.sequence);
    logger.info('Checkpoints de auditoría anclados', { sink: sink.name, tenants: changed.length });
    return changed.length;
  }

  private async sign(head: ChainHead): Promise<SignedCheckpoint> {
    const checkpoint: AuditCheckpoint = { ...head, issuedAt: this.deps.clock.now() };
    return { checkpoint, jws: await this.deps.signer.sign(checkpoint) };
  }
}
