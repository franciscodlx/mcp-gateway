import { describe, expect, it } from 'vitest';
import { resolveQuotaChecks } from '../../../src/domain/quota/quota.js';
import { aPrincipal, aTenant } from '../../support/fixtures.js';

describe('resolveQuotaChecks', () => {
  const tenant = aTenant({
    quotas: {
      tenant: { capacity: 100, refillPerMinute: 100 },
      perUser: { capacity: 10, refillPerMinute: 10 },
      perTool: [
        { pattern: 'finance.approve_payment', rule: { capacity: 1, refillPerMinute: 1 } },
        { pattern: 'finance.*', rule: { capacity: 5, refillPerMinute: 5 } },
      ],
    },
  });

  it('ordena de lo específico a lo general y aísla por tenant/sujeto', () => {
    const checks = resolveQuotaChecks(tenant.quotas, aPrincipal(), 'finance.approve_payment');
    expect(checks.map((c) => c.key)).toEqual([
      'tool:tnt_a:usr_1:finance.approve_payment',
      'user:tnt_a:usr_1',
      'tenant:tnt_a',
    ]);
    expect(checks[0]?.rule.capacity).toBe(1); // gana la primera regla que coincide
  });

  it('omite la cuota por herramienta si ninguna regla coincide', () => {
    expect(resolveQuotaChecks(tenant.quotas, aPrincipal(), 'hr.search').map((c) => c.scope)).toEqual([
      'user',
      'tenant',
    ]);
  });
});
