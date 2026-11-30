import { ValidationError } from '../shared/errors.js';
import { type RiskLevel } from './tool.js';

/**
 * Servidor MCP interno detrás del gateway. Los agentes nunca lo ven directamente:
 * el gateway es quien se autentica contra él (`headers`) y le propaga la identidad.
 */
export interface Upstream {
  readonly id: string;
  readonly tenantId: string;
  readonly namespace: string;
  readonly displayName: string;
  readonly url: string;
  readonly enabled: boolean;
  /** Credenciales de servicio hacia el upstream. Nunca se exponen por la API. */
  readonly headers: Readonly<Record<string, string>>;
  readonly defaultRiskLevel: RiskLevel;
  /** Clasificación de riesgo por herramienta remota (nombre sin namespace). */
  readonly riskOverrides: Readonly<Record<string, RiskLevel>>;
  readonly timeoutMs: number;
}

export const NAMESPACE_PATTERN = /^[a-z][a-z0-9_-]{1,31}$/;

export function assertValidUpstream(upstream: Pick<Upstream, 'namespace' | 'url' | 'timeoutMs'>): void {
  if (!NAMESPACE_PATTERN.test(upstream.namespace)) {
    throw new ValidationError(`Namespace inválido: "${upstream.namespace}".`);
  }
  let url: URL;
  try {
    url = new URL(upstream.url);
  } catch {
    throw new ValidationError(`URL de upstream inválida: "${upstream.url}".`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new ValidationError('El upstream debe ser http(s).');
  }
  if (upstream.timeoutMs < 100 || upstream.timeoutMs > 120_000) {
    throw new ValidationError('timeoutMs debe estar entre 100 y 120000.');
  }
}

export function riskFor(upstream: Upstream, remoteName: string): RiskLevel {
  return upstream.riskOverrides[remoteName] ?? upstream.defaultRiskLevel;
}
