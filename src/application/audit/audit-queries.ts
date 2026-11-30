import { type Principal } from '../../domain/access/principal.js';
import { Scopes } from '../../domain/access/scopes.js';
import { type AuditEvent } from '../../domain/audit/audit-event.js';
import { GENESIS_HASH, verifyAuditChain, type ChainVerification } from '../../domain/audit/hash-chain.js';
import { requireAdmin } from '../admin/admin-guard.js';
import { type AuditLog, type AuditQuery } from '../ports/audit-log.js';

const VERIFY_PAGE = 500;

export class AuditQueries {
  constructor(private readonly deps: { audit: AuditLog }) {}

  async search(admin: Principal, filter: Omit<AuditQuery, 'tenantId'>): Promise<AuditEvent[]> {
    requireAdmin(admin, Scopes.auditRead);
    return this.deps.audit.query({ ...filter, tenantId: admin.tenantId, limit: Math.min(filter.limit, 500) });
  }

  /** Recorre toda la cadena del tenant por páginas y verifica su integridad. */
  async verifyIntegrity(admin: Principal): Promise<ChainVerification> {
    requireAdmin(admin, Scopes.auditRead);
    let cursor = { prevHash: GENESIS_HASH, sequence: 0 };
    let checked = 0;
    for (;;) {
      const page = await this.deps.audit.readChain(admin.tenantId, cursor.sequence, VERIFY_PAGE);
      const result = verifyAuditChain(page, cursor);
      checked += result.checked;
      if (!result.valid || page.length < VERIFY_PAGE) return { ...result, checked };
      cursor = { prevHash: result.lastHash, sequence: result.lastSequence };
    }
  }
}
