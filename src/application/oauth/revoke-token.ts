import { type OAuthClient } from '../../domain/oauth/oauth-client.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type RefreshTokenRepository } from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';
import { type SecretGenerator } from '../ports/security.js';
import { type Clock } from '../ports/system.js';

/**
 * Revocación (RFC 7009). Revocar un refresh token invalida toda su familia. Los access tokens
 * son JWT de vida corta: no se listan, pero quedan inútiles cuando el Principal deja de ser válido.
 * Siempre responde OK para no filtrar qué tokens existen.
 */
export class RevokeToken {
  constructor(
    private readonly deps: {
      refreshTokens: RefreshTokenRepository;
      secrets: SecretGenerator;
      clock: Clock;
      audit: AuditLog;
    },
  ) {}

  async execute(input: { client: OAuthClient; token?: string }, ctx: RequestContext): Promise<void> {
    if (!input.token) return;
    const stored = await this.deps.refreshTokens.findByHash(this.deps.secrets.hash(input.token));
    if (stored?.clientId !== input.client.clientId || stored.revokedAt) return;

    const revoked = await this.deps.refreshTokens.revokeFamily(stored.familyId, this.deps.clock.now());
    await this.deps.audit.append({
      tenantId: stored.tenantId,
      action: 'oauth.token_revoked',
      outcome: 'success',
      actor: { type: stored.subjectKind, id: stored.subject, clientId: stored.clientId },
      requestId: ctx.requestId,
      ...(ctx.ip ? { ip: ctx.ip } : {}),
      metadata: { familyId: stored.familyId, revoked },
    });
  }
}
