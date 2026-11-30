import { evaluateToolAccess, type AccessDecision } from '../../domain/access/policy-evaluator.js';
import { type Principal } from '../../domain/access/principal.js';
import { type AuditEventDraft, type AuditOutcome } from '../../domain/audit/audit-event.js';
import { redactForAudit } from '../../domain/audit/redaction.js';
import { type ToolDefinition } from '../../domain/catalog/tool.js';
import { resolveQuotaChecks } from '../../domain/quota/quota.js';
import {
  AuthorizationError,
  DomainError,
  NotFoundError,
  RateLimitExceededError,
  UpstreamError,
} from '../../domain/shared/errors.js';
import { assertTenantActive } from '../../domain/tenancy/tenant.js';
import { actorOf } from '../shared/audit-actor.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type RateLimiter } from '../ports/rate-limiter.js';
import {
  type RoleRepository,
  type TenantRepository,
  type ToolCatalogRepository,
  type UpstreamRepository,
} from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';
import { type ToolCallResult, type ToolInvoker } from '../ports/tool-invoker.js';
import { type Clock, type Logger } from '../ports/system.js';

export interface InvokeToolCommand {
  readonly toolName: string;
  readonly arguments: Record<string, unknown>;
}

/**
 * `tools/call`: el corazón del gateway. Pipeline (cada paso puede cortar y siempre se audita):
 *
 *   tenant activo → herramienta existe → política (scope + roles + grants) → cuotas → upstream → auditoría
 */
export class InvokeTool {
  constructor(
    private readonly deps: {
      tenants: TenantRepository;
      catalog: ToolCatalogRepository;
      roles: RoleRepository;
      upstreams: UpstreamRepository;
      rateLimiter: RateLimiter;
      invoker: ToolInvoker;
      audit: AuditLog;
      clock: Clock;
      logger: Logger;
    },
  ) {}

  async execute(
    principal: Principal,
    command: InvokeToolCommand,
    ctx: RequestContext,
  ): Promise<ToolCallResult> {
    const startedAt = this.deps.clock.now().getTime();
    const audit = (outcome: AuditOutcome, extra: Partial<AuditEventDraft> = {}) =>
      this.deps.audit.append({
        tenantId: principal.tenantId,
        action: 'tool.call',
        outcome,
        actor: actorOf(principal),
        resource: command.toolName,
        requestId: ctx.requestId,
        ...(ctx.ip ? { ip: ctx.ip } : {}),
        durationMs: this.deps.clock.now().getTime() - startedAt,
        ...extra,
        metadata: { arguments: redactForAudit(command.arguments), ...extra.metadata },
      });

    const tenant = await this.deps.tenants.findById(principal.tenantId);
    if (!tenant) throw new NotFoundError('Tenant inexistente.');
    assertTenantActive(tenant);

    const [tool, roles] = await Promise.all([
      this.deps.catalog.findByName(principal.tenantId, command.toolName),
      this.deps.roles.findByNames(principal.tenantId, principal.roles),
    ]);

    // Herramienta inexistente y no autorizada responden igual: no revelamos el catálogo.
    const decision: AccessDecision = tool
      ? evaluateToolAccess(principal, roles, tool, 'call')
      : { allowed: false, reason: 'no_matching_grant' };
    if (!tool || !decision.allowed) {
      await audit('denied', {
        reason: tool ? decision.reason : 'unknown_tool',
        ...(decision.matchedBy ? { metadata: { matchedBy: decision.matchedBy } } : {}),
      });
      throw new AuthorizationError(
        `No tienes permiso para usar la herramienta "${command.toolName}".`,
        decision.reason,
        decision.requiredScope,
      );
    }

    for (const check of resolveQuotaChecks(tenant.quotas, principal, tool.name)) {
      const result = await this.deps.rateLimiter.consume(check.key, check.rule);
      if (!result.allowed) {
        await audit('rate_limited', {
          reason: `quota_${check.scope}`,
          metadata: { retryAfterMs: result.retryAfterMs },
        });
        throw new RateLimitExceededError(
          `Límite de uso alcanzado (${check.scope}). Reintenta en ${Math.ceil(result.retryAfterMs / 1000)} s.`,
          result.retryAfterMs,
          check.scope,
        );
      }
    }

    return this.callUpstream(principal, tool, command, ctx, decision, audit);
  }

  private async callUpstream(
    principal: Principal,
    tool: ToolDefinition,
    command: InvokeToolCommand,
    ctx: RequestContext,
    decision: AccessDecision,
    audit: (outcome: AuditOutcome, extra?: Partial<AuditEventDraft>) => Promise<unknown>,
  ): Promise<ToolCallResult> {
    const base = { riskLevel: tool.riskLevel, matchedBy: decision.matchedBy };
    const upstream = await this.deps.upstreams.findById(principal.tenantId, tool.upstreamId);
    if (!upstream?.enabled) {
      await audit('error', { reason: 'upstream_unavailable', metadata: base });
      throw new UpstreamError(`El sistema que provee "${tool.name}" no está disponible.`);
    }

    try {
      const result = await this.deps.invoker.callTool(upstream, tool.remoteName, command.arguments, {
        principal,
        requestId: ctx.requestId,
        ...(ctx.signal ? { signal: ctx.signal } : {}),
      });
      await audit(result.isError ? 'error' : 'success', {
        ...(result.isError ? { reason: 'tool_reported_error' } : {}),
        metadata: base,
      });
      return result;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.deps.logger.warn('Fallo invocando upstream', {
        tool: tool.name,
        upstream: upstream.namespace,
        message,
      });
      await audit('error', {
        reason: 'upstream_failure',
        metadata: { ...base, error: message.slice(0, 300) },
      });
      if (error instanceof DomainError) throw error;
      throw new UpstreamError(`Fallo al invocar "${tool.name}" en el sistema interno.`, { cause: error });
    }
  }
}
