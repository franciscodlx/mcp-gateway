import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { McpError } from '@modelcontextprotocol/sdk/types.js';
import { type SecretResolver } from '../../application/ports/secrets.js';
import { type Logger } from '../../application/ports/system.js';
import {
  type InvocationContext,
  type RemoteTool,
  type ToolCallResult,
  type ToolInvoker,
} from '../../application/ports/tool-invoker.js';
import { type Upstream } from '../../domain/catalog/upstream.js';
import { upstreamHeaderPurpose } from '../../domain/secrets/secret-ref.js';

/** Clave `_meta` con la que el gateway propaga la identidad al upstream. */
export const IDENTITY_META_KEY = 'io.mcp-gateway/identity';

/**
 * Cliente MCP (Streamable HTTP) hacia los upstreams, con un pool de conexiones por upstream.
 *
 * - La identidad del usuario final viaja en `_meta` (no en headers), así la conexión se reutiliza.
 * - Las credenciales de servicio (`upstream.headers`) solo las conoce el gateway: en la base hay
 *   referencias/cifrados que se resuelven al conectar, y las conexiones se renuevan cada
 *   `maxConnectionAgeMs` para que una rotación de secretos surta efecto.
 * - `tools/call` NUNCA se reintenta automáticamente: las herramientas pueden no ser idempotentes
 *   (p. ej. aprobar un pago). Solo se descarta la conexión rota para la próxima llamada.
 */
export class McpUpstreamInvoker implements ToolInvoker {
  private readonly pool = new Map<string, { client: Promise<Client>; createdAt: number }>();

  constructor(
    private readonly logger: Logger,
    private readonly clientInfo: { name: string; version: string },
    private readonly secrets: SecretResolver,
    private readonly maxConnectionAgeMs = 5 * 60_000,
  ) {}

  async listTools(upstream: Upstream): Promise<RemoteTool[]> {
    const run = async () => {
      const client = await this.connection(upstream);
      const tools: RemoteTool[] = [];
      let cursor: string | undefined;
      do {
        const page = await client.listTools(cursor ? { cursor } : undefined, { timeout: upstream.timeoutMs });
        tools.push(
          ...page.tools.map((tool) => ({
            name: tool.name,
            ...(tool.title ? { title: tool.title } : {}),
            ...(tool.description ? { description: tool.description } : {}),
            inputSchema: tool.inputSchema,
          })),
        );
        cursor = page.nextCursor;
      } while (cursor);
      return tools;
    };
    try {
      return await run();
    } catch (error) {
      // listTools es idempotente: un reintento con conexión nueva es seguro.
      this.evict(upstream, error);
      return run();
    }
  }

  async callTool(
    upstream: Upstream,
    remoteName: string,
    args: Record<string, unknown>,
    context: InvocationContext,
  ): Promise<ToolCallResult> {
    const client = await this.connection(upstream);
    try {
      const result = await client.callTool(
        {
          name: remoteName,
          arguments: args,
          _meta: {
            [IDENTITY_META_KEY]: {
              tenantId: context.principal.tenantId,
              subject: context.principal.subject,
              subjectKind: context.principal.kind,
              displayName: context.principal.displayName,
              clientId: context.principal.clientId,
              requestId: context.requestId,
            },
          },
        },
        undefined,
        { timeout: upstream.timeoutMs, ...(context.signal ? { signal: context.signal } : {}) },
      );
      // El SDK tipa también el formato legado `toolResult`; normalizamos al actual.
      const structured = result.structuredContent as Record<string, unknown> | undefined;
      return {
        content: 'content' in result && Array.isArray(result.content) ? result.content : [],
        ...(structured ? { structuredContent: structured } : {}),
        ...(result.isError ? { isError: true } : {}),
      };
    } catch (error) {
      this.evict(upstream, error);
      throw error;
    }
  }

  async close(): Promise<void> {
    const clients = await Promise.allSettled([...this.pool.values()].map((entry) => entry.client));
    this.pool.clear();
    await Promise.allSettled(clients.flatMap((c) => (c.status === 'fulfilled' ? [c.value.close()] : [])));
  }

  private connection(upstream: Upstream): Promise<Client> {
    const key = poolKey(upstream);
    const existing = this.pool.get(key);
    if (existing && Date.now() - existing.createdAt < this.maxConnectionAgeMs) return existing.client;
    if (existing) this.retire(key, existing.client);

    const client = this.connect(upstream);
    client.catch(() => this.pool.delete(key));
    this.pool.set(key, { client, createdAt: Date.now() });
    return client;
  }

  private async connect(upstream: Upstream): Promise<Client> {
    const headers: Record<string, string> = {};
    for (const [name, stored] of Object.entries(upstream.headers)) {
      headers[name] = await this.secrets.resolve(stored, {
        tenantId: upstream.tenantId,
        purpose: upstreamHeaderPurpose(upstream.id, name),
      });
    }
    const client = new Client(this.clientInfo, { capabilities: {} });
    const transport = new StreamableHTTPClientTransport(new URL(upstream.url), {
      requestInit: { headers },
    });
    await client.connect(transport, { timeout: upstream.timeoutMs });
    this.logger.info('Conectado a upstream MCP', {
      upstream: upstream.namespace,
      tenantId: upstream.tenantId,
    });
    return client;
  }

  /** Errores de protocolo (McpError) no invalidan la conexión; los de red/transporte sí. */
  private evict(upstream: Upstream, error: unknown): void {
    if (error instanceof McpError) return;
    const key = poolKey(upstream);
    const entry = this.pool.get(key);
    if (entry) this.retire(key, entry.client);
  }

  private retire(key: string, client: Promise<Client>): void {
    this.pool.delete(key);
    void client.then((c) => c.close()).catch(() => undefined);
  }
}

function poolKey(upstream: Upstream): string {
  // Si cambian URL o referencias de credenciales, se abre una conexión nueva.
  return `${upstream.id}|${upstream.url}|${JSON.stringify(upstream.headers)}`;
}
