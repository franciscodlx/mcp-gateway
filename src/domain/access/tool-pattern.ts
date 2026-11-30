import { ValidationError } from '../shared/errors.js';

/**
 * Patrones de herramienta tipo glob: `*` (todo), `hr.*` (todo el namespace), `hr.get_*`,
 * o el nombre exacto `hr.get_employee`. Solo `*` es comodín.
 */
const PATTERN_SYNTAX = /^[A-Za-z0-9_.*-]{1,128}$/;
const cache = new Map<string, RegExp>();

export function assertValidToolPattern(pattern: string): void {
  if (!PATTERN_SYNTAX.test(pattern)) {
    throw new ValidationError(`Patrón de herramienta inválido: "${pattern}".`);
  }
}

export function isWildcardPattern(pattern: string): boolean {
  return pattern.includes('*');
}

export function matchesToolPattern(pattern: string, toolName: string): boolean {
  let regex = cache.get(pattern);
  if (!regex) {
    assertValidToolPattern(pattern);
    const source = pattern
      .split('*')
      .map((part) => part.replace(/[.+?^${}()|[\]\\-]/g, '\\$&'))
      .join('.*');
    regex = new RegExp(`^${source}$`);
    cache.set(pattern, regex);
  }
  return regex.test(toolName);
}
