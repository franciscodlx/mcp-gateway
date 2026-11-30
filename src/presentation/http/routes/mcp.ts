import express, { Router } from 'express';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createGatewayMcpServer } from '../../mcp/create-gateway-server.js';
import { handle } from '../async-handler.js';
import { contextOf, principalOf } from '../context.js';
import { type HttpDependencies } from '../dependencies.js';
import { bearerAuth } from '../middleware/bearer-auth.js';
import { resourceMetadataUrl } from './well-known.js';

/**
 * Endpoint MCP (Streamable HTTP) en modo stateless: cada POST trae su Bearer token y se
 * atiende con un servidor recién creado para ese Principal. Escala horizontalmente sin
 * sesiones pegajosas.
 */
export function mcpRoutes(deps: HttpDependencies): Router {
  const router = Router();
  const path = new URL(deps.settings.resource).pathname;
  const auth = bearerAuth(deps.useCases.resolvePrincipal, resourceMetadataUrl(deps.settings));

  router.post(
    path,
    auth,
    express.json({ limit: '1mb' }),
    handle(async (req, res) => {
      const server = createGatewayMcpServer(
        {
          listTools: deps.useCases.listTools,
          invokeTool: deps.useCases.invokeTool,
          logger: deps.logger,
          serverInfo: deps.serverInfo,
        },
        principalOf(res),
        contextOf(res),
      );
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      res.on('close', () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    }),
  );

  // Sin sesiones no hay stream GET ni DELETE de sesión.
  router.all(path, auth, (_req, res) => {
    res.setHeader('Allow', 'POST');
    res.status(405).json({
      jsonrpc: '2.0',
      error: { code: -32000, message: 'Método no permitido (modo stateless).' },
      id: null,
    });
  });

  return router;
}
