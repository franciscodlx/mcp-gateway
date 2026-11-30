import { describe, expect, it } from 'vitest';
import { assertValidUpstream, riskFor, type Upstream } from '../../../src/domain/catalog/upstream.js';
import { parseScopes } from '../../../src/domain/access/scopes.js';
import { ValidationError } from '../../../src/domain/shared/errors.js';

describe('Upstream', () => {
  const valid = { namespace: 'hr', url: 'https://hr.internal/mcp', timeoutMs: 5000 };

  it('acepta una definición válida', () => {
    expect(() => {
      assertValidUpstream(valid);
    }).not.toThrow();
  });

  it.each([
    [{ ...valid, namespace: 'HR' }],
    [{ ...valid, url: 'no-url' }],
    [{ ...valid, url: 'ftp://hr.internal' }],
    [{ ...valid, timeoutMs: 10 }],
  ])('rechaza %o', (input) => {
    expect(() => {
      assertValidUpstream(input);
    }).toThrow(ValidationError);
  });

  it('resuelve el riesgo con override por herramienta', () => {
    const upstream = { defaultRiskLevel: 'medium', riskOverrides: { pay: 'high' } } as unknown as Upstream;
    expect(riskFor(upstream, 'pay')).toBe('high');
    expect(riskFor(upstream, 'list')).toBe('medium');
  });
});

describe('parseScopes', () => {
  it('normaliza, deduplica y rechaza desconocidos', () => {
    expect(parseScopes(' tools:read  tools:read tools:call ')).toEqual(['tools:read', 'tools:call']);
    expect(parseScopes('tools:read root')).toBeNull();
    expect(parseScopes('')).toBeNull();
    expect(parseScopes(undefined)).toBeNull();
  });
});
