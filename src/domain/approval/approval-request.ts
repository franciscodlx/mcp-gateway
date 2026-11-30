import { createHash } from 'node:crypto';
import { type Principal, type PrincipalKind } from '../access/principal.js';
import { ADMIN_ROLE } from '../access/role.js';
import { canonicalJson } from '../audit/hash-chain.js';
import { AuthorizationError, ConflictError } from '../shared/errors.js';

/**
 * Aprobación humana ("four-eyes") para herramientas sensibles.
 *
 * Ciclo de vida:  pending ──approve──▶ approved ──(el agente reintenta)──▶ consumed
 *                    │                    │
 *                    └──reject──▶ rejected └──(vence)──▶ expired
 *
 * La aprobación queda ligada al *hash exacto de los argumentos*: aprobar "pagar INV-1"
 * no autoriza "pagar INV-2". Es de un solo uso y caduca.
 */
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'consumed' | 'expired';
export type ApprovalDecision = 'approve' | 'reject';

/** Rol reservado que permite decidir aprobaciones sin ser admin del tenant. */
export const APPROVER_ROLE = 'approver';

export interface ApprovalRequester {
  readonly kind: PrincipalKind;
  readonly subject: string;
  readonly clientId: string;
  readonly displayName: string;
}

export interface ApprovalRequest {
  readonly id: string;
  readonly tenantId: string;
  readonly toolName: string;
  /** SHA-256 del JSON canónico de los argumentos: lo que de verdad se aprueba. */
  readonly argumentsHash: string;
  /** Argumentos ya redactados, para que el aprobador sepa qué está aprobando. */
  readonly argumentsPreview: Readonly<Record<string, unknown>>;
  readonly requester: ApprovalRequester;
  readonly status: ApprovalStatus;
  readonly createdAt: Date;
  readonly expiresAt: Date;
  readonly decidedAt?: Date;
  readonly decidedBy?: string;
  readonly decisionNote?: string;
  readonly consumedAt?: Date;
}

export function hashToolArguments(args: Readonly<Record<string, unknown>>): string {
  return createHash('sha256').update(canonicalJson(args)).digest('hex');
}

/** Estado real considerando el reloj: una solicitud abierta y vencida está `expired`. */
export function effectiveStatus(request: ApprovalRequest, now: Date): ApprovalStatus {
  const open = request.status === 'pending' || request.status === 'approved';
  return open && now.getTime() >= request.expiresAt.getTime() ? 'expired' : request.status;
}

export function isApprover(principal: Principal): boolean {
  return (
    principal.kind === 'user' &&
    (principal.roles.includes(ADMIN_ROLE) || principal.roles.includes(APPROVER_ROLE))
  );
}

/**
 * Aplica la decisión de un aprobador. Reglas:
 * - solo personas con rol `admin` o `approver` del mismo tenant;
 * - nadie aprueba su propia solicitud (separación de funciones);
 * - solo se decide lo que sigue pendiente y no ha vencido.
 */
export function decideApproval(
  request: ApprovalRequest,
  approver: Principal,
  decision: ApprovalDecision,
  now: Date,
  note?: string,
): ApprovalRequest {
  if (!isApprover(approver) || approver.tenantId !== request.tenantId) {
    throw new AuthorizationError('Se requiere una persona con rol approver o admin.', 'not_approver');
  }
  if (approver.subject === request.requester.subject) {
    throw new AuthorizationError('No puedes decidir tu propia solicitud.', 'self_approval');
  }
  const status = effectiveStatus(request, now);
  if (status !== 'pending') {
    throw new ConflictError(`La solicitud ya no está pendiente (estado: ${status}).`);
  }
  return {
    ...request,
    status: decision === 'approve' ? 'approved' : 'rejected',
    decidedAt: now,
    decidedBy: approver.subject,
    ...(note ? { decisionNote: note } : {}),
  };
}
