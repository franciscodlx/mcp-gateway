import { type Principal } from '../../domain/access/principal.js';
import { type Upstream } from '../../domain/catalog/upstream.js';

export interface RemoteTool {
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly inputSchema: Record<string, unknown>;
}

/** Resultado MCP tal cual lo devolvió el upstream (contenido opaco para el gateway). */
export interface ToolCallResult {
  readonly content: readonly unknown[];
  readonly structuredContent?: Record<string, unknown>;
  readonly isError?: boolean;
}

export interface InvocationContext {
  readonly principal: Principal;
  readonly requestId: string;
  readonly signal?: AbortSignal;
}

/** Cliente hacia los servidores MCP internos. */
export interface ToolInvoker {
  listTools(upstream: Upstream): Promise<RemoteTool[]>;
  callTool(
    upstream: Upstream,
    remoteName: string,
    args: Record<string, unknown>,
    context: InvocationContext,
  ): Promise<ToolCallResult>;
}
