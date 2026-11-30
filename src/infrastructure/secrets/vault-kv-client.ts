import { type HealthCheck } from '../../application/ports/system.js';

/**
 * Lectura de secretos de HashiCorp Vault (motor KV v2) por HTTP.
 * Autenticación por token (`VAULT_TOKEN`); en producción, un sidecar/agent de Vault con
 * AppRole o Kubernetes auth es quien renueva ese token.
 */
export class VaultKvClient {
  constructor(
    private readonly options: {
      address: string;
      token: string;
      namespace?: string;
      timeoutMs?: number;
      fetchFn?: typeof fetch;
    },
  ) {}

  async read(mount: string, path: string, field: string): Promise<string> {
    const url = `${this.options.address.replace(/\/+$/, '')}/v1/${mount}/data/${path}`;
    let response: Response;
    try {
      response = await (this.options.fetchFn ?? fetch)(url, {
        headers: {
          'X-Vault-Token': this.options.token,
          ...(this.options.namespace ? { 'X-Vault-Namespace': this.options.namespace } : {}),
        },
        redirect: 'error',
        signal: AbortSignal.timeout(this.options.timeoutMs ?? 3_000),
      });
    } catch (error) {
      throw new Error('Vault no disponible.', { cause: error });
    }
    if (response.status === 404) throw new Error(`Secreto inexistente en Vault: ${mount}/${path}.`);
    if (!response.ok) throw new Error(`Vault respondió ${response.status} para ${mount}/${path}.`);
    const body = (await response.json()) as { data?: { data?: Record<string, unknown> } };
    const value = body.data?.data?.[field];
    if (typeof value !== 'string')
      throw new Error(`El secreto ${mount}/${path} no tiene el campo "${field}".`);
    return value;
  }
}

/** `/readyz`: Vault inicializado y desellado. */
export class VaultHealthCheck implements HealthCheck {
  readonly name = 'vault';
  constructor(private readonly address: string) {}
  async check(): Promise<void> {
    const response = await fetch(`${this.address.replace(/\/+$/, '')}/v1/sys/health`, {
      signal: AbortSignal.timeout(2_000),
    });
    if (!response.ok) throw new Error(`Vault no está listo (${response.status}).`);
  }
}
