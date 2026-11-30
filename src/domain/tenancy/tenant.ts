import { AuthorizationError } from '../shared/errors.js';
import { type QuotaRule } from '../quota/quota.js';

export type TenantStatus = 'active' | 'suspended';

/**
 * Cuotas del tenant (token bucket). `perTool` aplica por usuario y herramienta; la llave es un
 * patrón de herramienta (`finance.*`, `hr.update_salary`) y gana el primero que coincida.
 */
export interface TenantQuotas {
  readonly tenant: QuotaRule;
  readonly perUser: QuotaRule;
  readonly perTool: readonly { readonly pattern: string; readonly rule: QuotaRule }[];
}

export interface Tenant {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly status: TenantStatus;
  readonly quotas: TenantQuotas;
  readonly createdAt: Date;
}

export const TENANT_SLUG_PATTERN = /^[a-z][a-z0-9-]{1,39}$/;

export function assertTenantActive(tenant: Tenant): void {
  if (tenant.status !== 'active') {
    throw new AuthorizationError(`El tenant "${tenant.slug}" está suspendido.`, 'tenant_suspended');
  }
}
