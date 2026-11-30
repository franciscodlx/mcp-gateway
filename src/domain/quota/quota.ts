import { matchesToolPattern } from '../access/tool-pattern.js';
import { type Principal } from '../access/principal.js';
import { type TenantQuotas } from '../tenancy/tenant.js';

/** Regla de token bucket: `capacity` = ráfaga máxima, `refillPerMinute` = ritmo sostenido. */
export interface QuotaRule {
  readonly capacity: number;
  readonly refillPerMinute: number;
}

export type QuotaScope = 'tenant' | 'user' | 'tool';

export interface QuotaCheck {
  readonly scope: QuotaScope;
  /** Llave única del bucket; incluye el tenant para garantizar aislamiento. */
  readonly key: string;
  readonly rule: QuotaRule;
}

/**
 * Determina qué buckets debe consumir una invocación. El orden importa: del más específico
 * al más general, para que un usuario ruidoso se frene antes de agotar el bucket del tenant.
 */
export function resolveQuotaChecks(
  quotas: TenantQuotas,
  principal: Principal,
  toolName: string,
): QuotaCheck[] {
  const checks: QuotaCheck[] = [];
  const toolRule = quotas.perTool.find((entry) => matchesToolPattern(entry.pattern, toolName));
  if (toolRule) {
    checks.push({
      scope: 'tool',
      key: `tool:${principal.tenantId}:${principal.subject}:${toolName}`,
      rule: toolRule.rule,
    });
  }
  checks.push({
    scope: 'user',
    key: `user:${principal.tenantId}:${principal.subject}`,
    rule: quotas.perUser,
  });
  checks.push({ scope: 'tenant', key: `tenant:${principal.tenantId}`, rule: quotas.tenant });
  return checks;
}
