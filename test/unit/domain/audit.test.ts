import { describe, expect, it } from 'vitest';
import { type AuditEvent } from '../../../src/domain/audit/audit-event.js';
import {
  canonicalJson,
  computeAuditHash,
  GENESIS_HASH,
  verifyAuditChain,
} from '../../../src/domain/audit/hash-chain.js';
import { REDACTED, redactForAudit } from '../../../src/domain/audit/redaction.js';

function buildChain(n: number): AuditEvent[] {
  const events: AuditEvent[] = [];
  let prevHash = GENESIS_HASH;
  for (let i = 1; i <= n; i++) {
    const unsigned = {
      id: `e${i}`,
      tenantId: 't',
      sequence: i,
      occurredAt: new Date(Date.UTC(2026, 0, 1, 0, 0, i)),
      action: 'tool.call' as const,
      outcome: 'success' as const,
      actor: { type: 'user' as const, id: 'u1' },
      resource: 'hr.search_employees',
      metadata: { arguments: { query: `q${i}` } },
      prevHash,
    };
    const event = { ...unsigned, hash: computeAuditHash(unsigned) };
    events.push(event);
    prevHash = event.hash;
  }
  return events;
}

describe('cadena de auditoría', () => {
  it('verifica una cadena íntegra', () => {
    expect(verifyAuditChain(buildChain(5))).toMatchObject({ valid: true, checked: 5, lastSequence: 5 });
  });

  it('detecta la alteración del contenido de un evento', () => {
    const chain = buildChain(5);
    chain[2] = { ...chain[2]!, outcome: 'denied' };
    expect(verifyAuditChain(chain)).toMatchObject({
      valid: false,
      checked: 2,
      brokenAt: { sequence: 3, problem: 'hash_mismatch' },
    });
  });

  it('detecta eventos borrados (hueco en la secuencia)', () => {
    const chain = buildChain(5);
    chain.splice(1, 1);
    expect(verifyAuditChain(chain).brokenAt).toEqual({ sequence: 3, problem: 'gap' });
  });

  it('detecta un evento re-firmado que no enlaza con el anterior', () => {
    const chain = buildChain(3);
    const forged = { ...chain[1]!, prevHash: 'f'.repeat(64) };
    chain[1] = { ...forged, hash: computeAuditHash(forged) };
    expect(verifyAuditChain(chain).brokenAt?.problem).toBe('broken_link');
  });

  it('continúa la verificación desde un punto intermedio (paginación)', () => {
    const chain = buildChain(6);
    const first = verifyAuditChain(chain.slice(0, 3));
    const second = verifyAuditChain(chain.slice(3), {
      prevHash: first.lastHash,
      sequence: first.lastSequence,
    });
    expect(second).toMatchObject({ valid: true, checked: 3, lastSequence: 6 });
  });

  it('canonicalJson es independiente del orden de llaves', () => {
    expect(canonicalJson({ b: 1, a: { d: [1, undefined], c: null } })).toBe(
      canonicalJson({ a: { c: null, d: [1, undefined] }, b: 1 }),
    );
  });
});

describe('redactForAudit', () => {
  it('oculta llaves sensibles a cualquier profundidad', () => {
    expect(
      redactForAudit({ user: 'x', password: 'p', nested: { apiKey: 'k', items: [{ token: 't' }] } }),
    ).toEqual({
      user: 'x',
      password: REDACTED,
      nested: { apiKey: REDACTED, items: [{ token: REDACTED }] },
    });
  });

  it('acota textos largos y arreglos grandes', () => {
    const result = redactForAudit({
      text: 'a'.repeat(600),
      list: Array.from({ length: 60 }, (_, i) => i),
    }) as {
      text: string;
      list: unknown[];
    };
    expect(result.text).toMatch(/…\[\+88\]$/);
    expect(result.list).toHaveLength(51);
  });
});
