import { describe, expect, it } from 'vitest';
import { evaluateToolAccess } from '../../../src/domain/access/policy-evaluator.js';
import { Scopes } from '../../../src/domain/access/scopes.js';
import { aPrincipal, aRole, aTool } from '../../support/fixtures.js';

describe('evaluateToolAccess', () => {
  const analyst = aRole('analyst', [{ pattern: 'hr.*', effect: 'allow' }]);

  it('niega por defecto si ninguna regla aplica (default-deny)', () => {
    const decision = evaluateToolAccess(aPrincipal(), [], aTool(), 'call');
    expect(decision).toEqual({ allowed: false, reason: 'no_matching_grant' });
  });

  it('permite cuando un rol asignado concede la herramienta', () => {
    const decision = evaluateToolAccess(aPrincipal({ roles: ['analyst'] }), [analyst], aTool(), 'call');
    expect(decision.allowed).toBe(true);
    expect(decision.matchedBy).toBe('role:analyst allow hr.*');
  });

  it('ignora roles que el principal no tiene asignados', () => {
    expect(evaluateToolAccess(aPrincipal(), [analyst], aTool(), 'call').allowed).toBe(false);
  });

  it('ignora roles de otro tenant aunque coincida el nombre', () => {
    const foreign = aRole('analyst', [{ pattern: '*', effect: 'allow' }], 'tnt_b');
    expect(evaluateToolAccess(aPrincipal({ roles: ['analyst'] }), [foreign], aTool(), 'call').allowed).toBe(
      false,
    );
  });

  it('un deny a nivel de usuario gana sobre el allow del rol (deny-overrides)', () => {
    const principal = aPrincipal({
      roles: ['analyst'],
      grants: [{ pattern: 'hr.search_employees', effect: 'deny' }],
    });
    const decision = evaluateToolAccess(principal, [analyst], aTool(), 'call');
    expect(decision).toMatchObject({
      allowed: false,
      reason: 'explicit_deny',
      matchedBy: 'user:usr_1 deny hr.search_employees',
    });
  });

  it('exige el scope de la acción', () => {
    const principal = aPrincipal({ roles: ['analyst'], scopes: new Set([Scopes.toolsRead]) });
    expect(evaluateToolAccess(principal, [analyst], aTool(), 'list').allowed).toBe(true);
    expect(evaluateToolAccess(principal, [analyst], aTool(), 'call')).toMatchObject({
      allowed: false,
      reason: 'missing_scope',
      requiredScope: Scopes.toolsCall,
    });
  });

  it('niega herramientas deshabilitadas aunque haya grant', () => {
    const decision = evaluateToolAccess(
      aPrincipal({ roles: ['analyst'] }),
      [analyst],
      aTool({ enabled: false }),
      'call',
    );
    expect(decision.reason).toBe('tool_disabled');
  });

  describe('herramientas de riesgo alto', () => {
    const risky = aTool({ name: 'hr.update_salary', riskLevel: 'high' });

    it('no se conceden con comodines', () => {
      const admin = aRole('admin', [{ pattern: '*', effect: 'allow' }]);
      expect(
        evaluateToolAccess(aPrincipal({ roles: ['admin', 'analyst'] }), [admin, analyst], risky, 'call')
          .allowed,
      ).toBe(false);
    });

    it('se conceden por nombre exacto', () => {
      const approver = aRole('approver', [{ pattern: 'hr.update_salary', effect: 'allow' }]);
      expect(evaluateToolAccess(aPrincipal({ roles: ['approver'] }), [approver], risky, 'call').allowed).toBe(
        true,
      );
    });

    it('un deny con comodín sí las alcanza', () => {
      const approver = aRole('approver', [{ pattern: 'hr.update_salary', effect: 'allow' }]);
      const principal = aPrincipal({ roles: ['approver'], grants: [{ pattern: 'hr.*', effect: 'deny' }] });
      expect(evaluateToolAccess(principal, [approver], risky, 'call').reason).toBe('explicit_deny');
    });
  });
});
