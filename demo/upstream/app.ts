import express, { type Express, type Request, type Response } from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { EMPLOYEES, INVOICES } from './data.js';

/**
 * Servidor MCP "interno" de demostración. Representa sistemas corporativos (RR. HH., Finanzas)
 * que NO se exponen a los agentes: solo el gateway puede llamarlos (header de servicio) y les
 * propaga quién es el usuario final en `_meta`.
 */

const IDENTITY_META_KEY = 'io.mcp-gateway/identity';

interface Identity {
  tenantId: string;
  subject: string;
  displayName?: string;
  requestId?: string;
}

function identityOf(meta: Record<string, unknown> | undefined): Identity {
  const raw = meta?.[IDENTITY_META_KEY] as Partial<Identity> | undefined;
  if (!raw?.tenantId || !raw.subject) throw new Error('Llamada sin identidad del gateway.');
  return raw as Identity;
}

const json = (data: unknown, requestedBy: Identity) => ({
  content: [
    {
      type: 'text' as const,
      text: JSON.stringify({ data, requestedBy: requestedBy.displayName ?? requestedBy.subject }, null, 2),
    },
  ],
  structuredContent: { data, requestedBy: requestedBy.subject } as Record<string, unknown>,
});

function hrServer(): McpServer {
  const server = new McpServer({ name: 'demo-hr', version: '1.0.0' });

  server.registerTool(
    'search_employees',
    {
      title: 'Buscar empleados',
      description: 'Busca empleados por nombre o departamento. Devuelve datos de directorio (sin salario).',
      inputSchema: { query: z.string().min(1).describe('Texto a buscar en nombre o departamento') },
    },
    ({ query }, extra) => {
      const who = identityOf(extra._meta);
      const q = query.toLowerCase();
      const results = (EMPLOYEES[who.tenantId] ?? [])
        .filter((e) => e.name.toLowerCase().includes(q) || e.department.toLowerCase().includes(q))
        .map(({ salary: _s, ...directory }) => directory);
      return json(results, who);
    },
  );

  server.registerTool(
    'get_employee',
    {
      title: 'Ficha de empleado',
      description: 'Ficha completa de un empleado, incluido el salario (dato sensible).',
      inputSchema: { employeeId: z.string().describe('ID del empleado, p. ej. E-100') },
    },
    ({ employeeId }, extra) => {
      const who = identityOf(extra._meta);
      const employee = (EMPLOYEES[who.tenantId] ?? []).find((e) => e.id === employeeId);
      if (!employee)
        return { isError: true, content: [{ type: 'text', text: `Empleado ${employeeId} no encontrado.` }] };
      return json(employee, who);
    },
  );

  server.registerTool(
    'update_salary',
    {
      title: 'Actualizar salario',
      description: 'Modifica el salario de un empleado. Operación de alto riesgo.',
      inputSchema: { employeeId: z.string(), newSalary: z.number().positive() },
      annotations: { destructiveHint: true },
    },
    ({ employeeId, newSalary }, extra) => {
      const who = identityOf(extra._meta);
      const employee = (EMPLOYEES[who.tenantId] ?? []).find((e) => e.id === employeeId);
      if (!employee)
        return { isError: true, content: [{ type: 'text', text: `Empleado ${employeeId} no encontrado.` }] };
      employee.salary = newSalary;
      return json({ employeeId, newSalary }, who);
    },
  );
  return server;
}

function financeServer(): McpServer {
  const server = new McpServer({ name: 'demo-finance', version: '1.0.0' });

  server.registerTool(
    'get_invoice',
    {
      title: 'Consultar factura',
      description: 'Devuelve el detalle de una factura de proveedor.',
      inputSchema: { invoiceId: z.string().describe('ID de factura, p. ej. INV-2026-001') },
    },
    ({ invoiceId }, extra) => {
      const who = identityOf(extra._meta);
      const invoice = (INVOICES[who.tenantId] ?? []).find((i) => i.id === invoiceId);
      if (!invoice)
        return { isError: true, content: [{ type: 'text', text: `Factura ${invoiceId} no encontrada.` }] };
      return json(invoice, who);
    },
  );

  server.registerTool(
    'list_overdue_invoices',
    {
      title: 'Facturas vencidas',
      description: 'Lista facturas pendientes cuya fecha de vencimiento ya pasó.',
      inputSchema: {},
    },
    (_args, extra) => {
      const who = identityOf(extra._meta);
      const today = new Date().toISOString().slice(0, 10);
      return json(
        (INVOICES[who.tenantId] ?? []).filter((i) => i.status === 'pending' && i.dueDate < today),
        who,
      );
    },
  );

  server.registerTool(
    'approve_payment',
    {
      title: 'Aprobar pago',
      description: 'Aprueba el pago de una factura pendiente. Operación de alto riesgo.',
      inputSchema: { invoiceId: z.string(), comment: z.string().max(500).optional() },
      annotations: { destructiveHint: true },
    },
    ({ invoiceId, comment }, extra) => {
      const who = identityOf(extra._meta);
      const invoice = (INVOICES[who.tenantId] ?? []).find((i) => i.id === invoiceId);
      if (!invoice)
        return { isError: true, content: [{ type: 'text', text: `Factura ${invoiceId} no encontrada.` }] };
      if (invoice.status !== 'pending') {
        return {
          isError: true,
          content: [{ type: 'text', text: `La factura ${invoiceId} ya está ${invoice.status}.` }],
        };
      }
      invoice.status = 'approved';
      return json(
        { invoiceId, status: invoice.status, approvedBy: who.subject, comment: comment ?? null },
        who,
      );
    },
  );
  return server;
}

export function createDemoUpstreamApp(apiKey: string): Express {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Solo el gateway conoce esta llave de servicio.
  app.use((req, res, next) => {
    if (req.path === '/healthz') {
      next();
      return;
    }
    if (req.get('x-upstream-key') !== apiKey) {
      res.status(401).json({ error: 'Solo el MCP Gateway puede llamar a este servicio.' });
      return;
    }
    next();
  });

  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok' });
  });

  const mount = (path: string, factory: () => McpServer) => {
    app.post(path, async (req: Request, res: Response) => {
      const server = factory();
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
    });
    app.all(path, (_req, res) => {
      res.status(405).json({ error: 'Solo POST (stateless).' });
    });
  };
  mount('/hr/mcp', hrServer);
  mount('/finance/mcp', financeServer);
  return app;
}
