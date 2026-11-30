import { describe, expect, it } from 'vitest';
import { assertValidToolPattern, matchesToolPattern } from '../../../src/domain/access/tool-pattern.js';
import { ValidationError } from '../../../src/domain/shared/errors.js';

describe('matchesToolPattern', () => {
  it.each([
    ['*', 'hr.get_employee', true],
    ['hr.*', 'hr.get_employee', true],
    ['hr.*', 'finance.get_invoice', false],
    ['hr.get_*', 'hr.get_employee', true],
    ['hr.get_employee', 'hr.get_employee', true],
    ['hr.get_employee', 'hr.get_employees', false],
    ['hr.*', 'hrx.get', false],
  ])('%s vs %s → %s', (pattern, tool, expected) => {
    expect(matchesToolPattern(pattern, tool)).toBe(expected);
  });

  it('trata los puntos de forma literal (no como comodín de regex)', () => {
    expect(matchesToolPattern('hr.get', 'hrXget')).toBe(false);
  });

  it('rechaza patrones con caracteres no permitidos', () => {
    expect(() => {
      assertValidToolPattern('hr.(.*)');
    }).toThrow(ValidationError);
    expect(() => matchesToolPattern('a b', 'a b')).toThrow(ValidationError);
  });
});
