export type RiskLevel = 'low' | 'medium' | 'high';

export const RISK_LEVELS: readonly RiskLevel[] = ['low', 'medium', 'high'];

/**
 * Herramienta publicada por el gateway. `name` está calificado con el namespace del upstream
 * (`hr.get_employee`) para evitar colisiones entre sistemas internos.
 */
export interface ToolDefinition {
  readonly tenantId: string;
  readonly upstreamId: string;
  readonly name: string;
  readonly remoteName: string;
  readonly title?: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
  readonly riskLevel: RiskLevel;
  readonly enabled: boolean;
  /** Cada invocación necesita la aprobación previa de otra persona (four-eyes). */
  readonly requiresApproval: boolean;
}

export function qualifyToolName(namespace: string, remoteName: string): string {
  return `${namespace}.${remoteName}`;
}
