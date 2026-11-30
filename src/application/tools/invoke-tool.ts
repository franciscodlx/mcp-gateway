import { evaluateToolAccess, type AccessDecision } from '../../domain/access/policy-evaluator.js';
import { type Principal } from '../../domain/access/principal.js';
import { hashToolArguments, type ApprovalRequest } from '../../domain/approval/approval-request.js';
import { type AuditEventDraft, type AuditOutcome } from '../../domain/audit/audit-event.js';
import { redactForAudit } from '../../domain/audit/redaction.js';
import { type ToolDefinition } from '../../domain/catalog/tool.js';
import { resolveQuotaChecks } from '../../domain/quota/quota.js';
import {
  ApprovalRequiredError,
  AuthorizationError,
  DomainError,
  NotFoundError,
  RateLimitExceededError,
  UpstreamError,
} from '../../domain/shared/errors.js';
import { assertTenantActive, type TenantQuotas } from '../../domain/tenancy/tenant.js';
import { actorOf } from '../shared/audit-actor.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type RateLimiter } from '../ports/rate-limiter.js';
import {
  type ApprovalRepository,
  type RoleRepository,
  type TenantRepository,
  type ToolCatalogRepository,
  type UpstreamRepository,
} from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';
import { type ToolCallResult, type ToolInvoker } from '../ports/tool-invoker.js';
import { type Clock, type IdGenerator, type Logger } from '../ports/system.js';

type AuditFn = (outcome: AuditOutcome, extra?: Partial<AuditEventDraft>) => Promise<unknown>;

export interface InvokeToolCommand {
  readonly toolName: string;
  readonly arguments: Record<string, unknown>;
}

/**
 * `tools/call`: el corazón del gateway. Pipeline (cada paso puede cortar y siempre se audita):
 *
 *   tenant activo → herramienta existe → política (scope + roles + grants) → cuotas
 *     → aprobación humana (si la herramienta la exige) → upstream → auditoría
 */
export class InvokeTool {
  constructor(
    private readonly deps: {
      tenants: TenantRepository;
      catalog: ToolCatalogRepository;
      roles: RoleRepository;
      upstreams: UpstreamRepository;
      approvals: ApprovalRepository;
      rateLimiter: RateLimiter;
      invoker: ToolInvoker;
      audit: AuditLog;
      clock: Clock;
      ids: IdGenerator;
      logger: Logger;
      /** Vigencia de una solicitud de aprobación (pendiente o aprobada sin usar). */
      approvalTtlSeconds: number;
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

    // La compuerta de aprobación va antes de las cuotas: esperar una aprobación no gasta cuota.
    const approval = tool.requiresApproval
      ? await this.findApprovalOrRequest(principal, tool, command, audit)
      : undefined;

    await this.enforceQuotas(tenant.quotas, principal, tool.name, audit);

    if (approval && !(await this.consumeApproval(approval))) {
      // Otra llamada concurrente la usó primero: esta necesita su propia aprobación.
      return this.execute(principal, command, ctx);
    }

    return this.callUpstream(principal, tool, command, ctx, decision, audit, approval?.id);
  }

  private async enforceQuotas(
    quotas: TenantQuotas,
    principal: Principal,
    toolName: string,
    audit: AuditFn,
  ): Promise<void> {
    for (const check of resolveQuotaChecks(quotas, principal, toolName)) {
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
  }

  /**
   * Compuerta four-eyes. Devuelve la aprobación vigente para *estos mismos argumentos*;
   * si no la hay, crea (o reutiliza) una solicitud pendiente y corta con ApprovalRequiredError.
   */
  private async findApprovalOrRequest(
    principal: Principal,
    tool: ToolDefinition,
    command: InvokeToolCommand,
    audit: AuditFn,
  ): Promise<ApprovalRequest> {
    const { approvals, clock } = this.deps;
    const now = clock.now();
    const argumentsHash = hashToolArguments(command.arguments);
    const open = await approvals.findOpen(
      principal.tenantId,
      principal.subject,
      tool.name,
      argumentsHash,
      now,
    );
    if (open?.status === 'approved') return open;

    const request: ApprovalRequest = open ?? {
      id: this.deps.ids.next(),
      tenantId: principal.tenantId,
      toolName: tool.name,
      argumentsHash,
      argumentsPreview: redactForAudit(command.arguments) as Record<string, unknown>,
      requester: {
        kind: principal.kind,
        subject: principal.subject,
        clientId: principal.clientId,
        displayName: principal.displayName,
      },
      status: 'pending',
      createdAt: now,
      expiresAt: new Date(now.getTime() + this.deps.approvalTtlSeconds * 1000),
    };
    if (!open) await approvals.save(request);

    await audit('pending', {
      action: 'tool.approval_requested',
      reason: 'awaiting_approval',
      metadata: { approvalId: request.id, reused: request === open },
    });
    throw new ApprovalRequiredError(
      `"${tool.name}" requiere aprobación humana. Solicitud ${request.id} pendiente: ` +
        'pide a un aprobador que la revise y vuelve a invocar la herramienta con exactamente ' +
        `los mismos argumentos. Vence ${request.expiresAt.toISOString()}.`,
      request.id,
      request.expiresAt,
    );
  }

  /** Uso único y atómico: solo una llamada puede pasar `approved → consumed`. */
  private consumeApproval(approval: ApprovalRequest): Promise<boolean> {
    return this.deps.approvals.transition(
      { ...approval, status: 'consumed', consumedAt: this.deps.clock.now() },
      'approved',
    );
  }

  private async callUpstream(
    principal: Principal,
    tool: ToolDefinition,
    command: InvokeToolCommand,
    ctx: RequestContext,
    decision: AccessDecision,
    audit: AuditFn,
    approvalId: string | undefined,
  ): Promise<ToolCallResult> {
    const base = {
      riskLevel: tool.riskLevel,
      matchedBy: decision.matchedBy,
      ...(approvalId ? { approvalId } : {}),
    };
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
