import { appendFile, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { type AnchorSink } from '../../application/ports/checkpoints.js';
import { type SignedCheckpoint } from '../../domain/audit/checkpoint.js';

const toRecord = ({ checkpoint, jws }: SignedCheckpoint) => ({
  tenantId: checkpoint.tenantId,
  sequence: checkpoint.sequence,
  hash: checkpoint.hash,
  issuedAt: checkpoint.issuedAt.toISOString(),
  jws,
});

/**
 * Añade cada checkpoint como una línea JSON. Pensado para un volumen separado de la base
 * (idealmente montado en un almacenamiento WORM o replicado por el agente del SIEM).
 */
export class FileAnchorSink implements AnchorSink {
  readonly name = 'file';

  constructor(private readonly path: string) {}

  async publish(checkpoints: readonly SignedCheckpoint[]): Promise<void> {
    await mkdir(dirname(this.path), { recursive: true });
    await appendFile(this.path, checkpoints.map((c) => `${JSON.stringify(toRecord(c))}\n`).join(''), {
      mode: 0o640,
    });
  }
}

/** Envía los checkpoints a un colector HTTP (SIEM, función serverless, otro equipo…). */
export class WebhookAnchorSink implements AnchorSink {
  readonly name = 'webhook';

  constructor(
    private readonly url: string,
    private readonly options: { token?: string; timeoutMs?: number; fetchFn?: typeof fetch } = {},
  ) {}

  async publish(checkpoints: readonly SignedCheckpoint[]): Promise<void> {
    const fetchFn = this.options.fetchFn ?? fetch;
    const response = await fetchFn(this.url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(this.options.token ? { authorization: `Bearer ${this.options.token}` } : {}),
      },
      body: JSON.stringify({ checkpoints: checkpoints.map(toRecord) }),
      signal: AbortSignal.timeout(this.options.timeoutMs ?? 10_000),
    });
    if (!response.ok) throw new Error(`El colector respondió ${response.status}.`);
  }
}
