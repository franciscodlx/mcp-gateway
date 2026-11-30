import { type Principal } from '../../domain/access/principal.js';
import { Scopes } from '../../domain/access/scopes.js';
import {
  decideApproval,
  effectiveStatus,
  isApprover,
  type ApprovalDecision,
  type ApprovalRequest,
  type ApprovalStatus,
} from '../../domain/approval/approval-request.js';
import { AuthorizationError, ConflictError, NotFoundError } from '../../domain/shared/errors.js';
import { actorOf } from '../shared/audit-actor.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type ApprovalRepository } from '../ports/repositories.js';
import { type Clock } from '../ports/system.js';

const MAX_SCAN = 500;

/** Vista con el estado efectivo (una solicitud pendiente y vencida se muestra como `expired`). */
export type ApprovalView = ApprovalRequest;

export interface DecideApprovalCommand {
  readonly approvalId: string;
  readonly decision: ApprovalDecision;
  readonly note?: string;
}

/**
 * Bandeja de aprobaciones para personas con rol `approver` o `admin`. Igual que la API de
 * administración, exige además un scope explícito (`approvals:write`): un agente que actúa
 * en nombre de un aprobador no puede aprobar nada salvo que se le haya delegado ese poder.
 */
export class ManageApprovals {
  constructor(private readonly deps: { approvals: ApprovalRepository; audit: AuditLog; clock: Clock }) {}

  async list(
    approver: Principal,
    filter: { status?: ApprovalStatus; limit: number },
  ): Promise<ApprovalView[]> {
    requireApprover(approver);
    const now = this.deps.clock.now();
    // `expired` no se almacena: se deriva de las solicitudes abiertas ya vencidas.
    const requests = await this.deps.approvals.list(approver.tenantId, {
      ...(filter.status && filter.status !== 'expired' ? { status: filter.status } : {}),
      limit: filter.status === 'expired' ? MAX_SCAN : filter.limit,
    });
    return requests
      .map((request) => ({ ...request, status: effectiveStatus(request, now) }))
      .filter((request) => !filter.status || request.status === filter.status)
      .slice(0, filter.limit);
  }

  async get(approver: Principal, approvalId: string): Promise<ApprovalView> {
    requireApprover(approver);
    const request = await this.deps.approvals.findById(approver.tenantId, approvalId);
    if (!request) throw new NotFoundError('Solicitud de aprobación inexistente.');
    return { ...request, status: effectiveStatus(request, this.deps.clock.now()) };
  }

  async decide(approver: Principal, command: DecideApprovalCommand): Promise<ApprovalView> {
    requireApprover(approver);
    const now = this.deps.clock.now();
    const request = await this.deps.approvals.findById(approver.tenantId, command.approvalId);
    if (!request) throw new NotFoundError('Solicitud de aprobación inexistente.');

    const audit = (outcome: 'success' | 'denied', reason?: string) =>
      this.deps.audit.append({
        tenantId: approver.tenantId,
        action: 'tool.approval_decided',
        outcome,
        actor: actorOf(approver),
        resource: request.toolName,
        ...(reason ? { reason } : {}),
        metadata: {
          approvalId: request.id,
          decision: command.decision,
          requester: request.requester.subject,
          ...(command.note ? { note: command.note } : {}),
        },
      });

    let decided: ApprovalRequest;
    try {
      decided = decideApproval(request, approver, command.decision, now, command.note);
    } catch (error) {
      if (error instanceof AuthorizationError) await audit('denied', error.reason);
      throw error;
    }
    if (!(await this.deps.approvals.transition(decided, 'pending'))) {
      throw new ConflictError('Otra persona decidió esta solicitud al mismo tiempo.');
    }
    await audit('success');
    return decided;
  }
}

function requireApprover(principal: Principal): void {
  if (!isApprover(principal)) {
    throw new AuthorizationError('Se requiere una persona con rol approver o admin.', 'not_approver');
  }
  if (!principal.scopes.has(Scopes.approvalsWrite)) {
    throw new AuthorizationError(
      `El token no tiene el scope ${Scopes.approvalsWrite}.`,
      'missing_scope',
      Scopes.approvalsWrite,
    );
  }
}
