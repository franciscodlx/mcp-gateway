/* eslint-disable @typescript-eslint/no-deprecated -- Se usa el `Server` de bajo nivel a propósito (ver abajo). */
// Se usa el `Server` de bajo nivel a propósito: el catálogo es dinámico (por tenant/usuario) y
// los inputSchema llegan como JSON Schema de los upstreams, algo que McpServer (basado en zod) no modela.
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult,
  type Tool,
} from '@modelcontextprotocol/sdk/types.js';
import { type RequestContext } from '../../application/ports/request-context.js';
import { type Logger } from '../../application/ports/system.js';
import { type InvokeTool } from '../../application/tools/invoke-tool.js';
import { type ListAuthorizedTools } from '../../application/tools/list-authorized-tools.js';
import { type Principal } from '../../domain/access/principal.js';
import { type ToolDefinition } from '../../domain/catalog/tool.js';
import { ApprovalRequiredError, DomainError, RateLimitExceededError } from '../../domain/shared/errors.js';

export interface GatewayMcpDeps {
  readonly listTools: ListAuthorizedTools;
  readonly invokeTool: InvokeTool;
  readonly logger: Logger;
  readonly serverInfo: { name: string; version: string };
}

const INSTRUCTIONS =
  'Gateway corporativo de herramientas internas. Solo verás las herramientas que tu usuario tiene permitidas. ' +
  'Cada llamada se audita y está sujeta a límites de uso; si recibes "rate_limited", espera antes de reintentar. ' +
  'Algunas herramientas requieren aprobación humana: si recibes "approval_required", informa al usuario del id ' +
  'de la solicitud y reintenta con los mismos argumentos cuando te confirme que fue aprobada.';

/**
 * Servidor MCP efímero por petición, ya ligado al Principal autenticado (modo stateless).
 * Es solo un adaptador: toda la lógica vive en los casos de uso.
 */
export function createGatewayMcpServer(
  deps: GatewayMcpDeps,
  principal: Principal,
  ctx: RequestContext,
): Server {
  const server = new Server(deps.serverInfo, {
    capabilities: { tools: { listChanged: false } },
    instructions: INSTRUCTIONS,
  });

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const tools = await deps.listTools.execute(principal, ctx);
    return { tools: tools.map(toMcpTool) };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request, extra): Promise<CallToolResult> => {
    try {
      const result = await deps.invokeTool.execute(
        principal,
        { toolName: request.params.name, arguments: request.params.arguments ?? {} },
        { ...ctx, signal: extra.signal },
      );
      return result as CallToolResult;
    } catch (error) {
      return toToolError(error, ctx, deps.logger);
    }
  });

  return server;
}

function toMcpTool(tool: ToolDefinition): Tool {
  return {
    name: tool.name,
    ...(tool.title ? { title: tool.title } : {}),
    description: tool.description,
    inputSchema: tool.inputSchema as Tool['inputSchema'],
    annotations: {
      ...(tool.title ? { title: tool.title } : {}),
      destructiveHint: tool.riskLevel === 'high',
      readOnlyHint: tool.riskLevel === 'low',
    },
    _meta: {
      'io.mcp-gateway/risk': tool.riskLevel,
      'io.mcp-gateway/requires-approval': tool.requiresApproval,
    },
  };
}

/**
 * Los fallos de herramienta se devuelven como resultado `isError` (no como error JSON-RPC):
 * así el modelo los ve y puede reaccionar (pedir permisos, esperar, cambiar de estrategia).
 */
function toToolError(error: unknown, ctx: RequestContext, logger: Logger): CallToolResult {
  if (error instanceof DomainError) {
    const retry = error instanceof RateLimitExceededError ? { retryAfterMs: error.retryAfterMs } : {};
    const approval =
      error instanceof ApprovalRequiredError
        ? { approvalId: error.approvalId, expiresAt: error.expiresAt.toISOString() }
        : {};
    return {
      isError: true,
      content: [{ type: 'text', text: `[${error.code}] ${error.message}` }],
      structuredContent: {
        error: error.code,
        message: error.message,
        requestId: ctx.requestId,
        ...retry,
        ...approval,
      },
    };
  }
  logger.error('Error inesperado en tools/call', {
    requestId: ctx.requestId,
    error: error instanceof Error ? error.message : String(error),
  });
  return {
    isError: true,
    content: [
      { type: 'text', text: `[internal_error] Error interno del gateway (requestId ${ctx.requestId}).` },
    ],
  };
}
