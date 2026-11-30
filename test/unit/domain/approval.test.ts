import { describe, expect, it } from 'vitest';
import {
  decideApproval,
  effectiveStatus,
  hashToolArguments,
  type ApprovalRequest,
} from '../../../src/domain/approval/approval-request.js';
import { AuthorizationError, ConflictError } from '../../../src/domain/shared/errors.js';
import { aPrincipal } from '../../support/fixtures.js';

const now = new Date('2026-01-01T00:00:00Z');
const request = (overrides: Partial<ApprovalRequest> = {}): ApprovalRequest => ({
  id: 'apr_1',
  tenantId: 'tnt_a',
  toolName: 'finance.approve_payment',
  argumentsHash: hashToolArguments({ invoiceId: 'INV-1' }),
  argumentsPreview: { invoiceId: 'INV-1' },
  requester: { kind: 'user', subject: 'usr_requester', clientId: 'c1', displayName: 'Req' },
  status: 'pending',
  createdAt: now,
  expiresAt: new Date(now.getTime() + 60_000),
  ...overrides,
});
const approver = aPrincipal({ subject: 'usr_approver', roles: ['approver'] });

describe('aprobaciones (dominio)', () => {
  it('el hash de argumentos no depende del orden de las llaves', () => {
    expect(hashToolArguments({ a: 1, b: { c: 2, d: 3 } })).toBe(
      hashToolArguments({ b: { d: 3, c: 2 }, a: 1 }),
    );
    expect(hashToolArguments({ a: 1 })).not.toBe(hashToolArguments({ a: 2 }));
  });

  it('una solicitud abierta y vencida está expirada; una cerrada conserva su estado', () => {
    const later = new Date(now.getTime() + 60_000);
    expect(effectiveStatus(request(), now)).toBe('pending');
    expect(effectiveStatus(request(), later)).toBe('expired');
    expect(effectiveStatus(request({ status: 'approved' }), later)).toBe('expired');
    expect(effectiveStatus(request({ status: 'consumed' }), later)).toBe('consumed');
  });

  it('un aprobador decide y queda registrado quién y cuándo', () => {
    expect(decideApproval(request(), approver, 'approve', now, 'ok')).toMatchObject({
      status: 'approved',
      decidedBy: 'usr_approver',
      decidedAt: now,
      decisionNote: 'ok',
    });
    expect(decideApproval(request(), approver, 'reject', now).status).toBe('rejected');
  });

  it('separación de funciones: nadie aprueba lo propio', () => {
    const self = aPrincipal({ subject: 'usr_requester', roles: ['admin'] });
    expect(() => decideApproval(request(), self, 'approve', now)).toThrow(
      expect.objectContaining({ reason: 'self_approval' }),
    );
  });

  it('exige rol approver/admin, persona (no servicio) y mismo tenant', () => {
    const cases = [
      aPrincipal({ subject: 'x', roles: ['analyst'] }),
      aPrincipal({ subject: 'x', roles: ['admin'], kind: 'service' }),
      aPrincipal({ subject: 'x', roles: ['admin'], tenantId: 'tnt_b' }),
    ];
    for (const principal of cases) {
      expect(() => decideApproval(request(), principal, 'approve', now)).toThrow(AuthorizationError);
    }
  });

  it('solo se decide lo que sigue pendiente y vigente', () => {
    expect(() => decideApproval(request({ status: 'approved' }), approver, 'reject', now)).toThrow(
      ConflictError,
    );
    const expiredAt = new Date(now.getTime() + 61_000);
    expect(() => decideApproval(request(), approver, 'approve', expiredAt)).toThrow(/expired/);
  });
});
