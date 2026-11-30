import express, { Router } from 'express';
import { z } from 'zod';
import { type AuditEvent } from '../../../domain/audit/audit-event.js';
import { handle } from '../async-handler.js';
import { principalOf } from '../context.js';
import { type HttpDependencies } from '../dependencies.js';
import { bearerAuth } from '../middleware/bearer-auth.js';
import { resourceMetadataUrl } from './well-known.js';

const grantSchema = z.object({ pattern: z.string().min(1).max(128), effect: z.enum(['allow', 'deny']) });
const riskSchema = z.enum(['low', 'medium', 'high']);

const roleBody = z.object({
  description: z.string().max(500).default(''),
  grants: z.array(grantSchema).max(200),
});
const accessBody = z.object({ roles: z.array(z.string()).max(50), grants: z.array(grantSchema).max(200) });
const upstreamBody = z.object({
  namespace: z.string(),
  displayName: z.string().min(1).max(100),
  url: z.url(),
  headers: z.record(z.string(), z.string()).optional(),
  defaultRiskLevel: riskSchema.optional(),
  riskOverrides: z.record(z.string(), riskSchema).optional(),
  timeoutMs: z.number().int().optional(),
});
const upstreamPatch = z
  .object({
    displayName: z.string().min(1).max(100).optional(),
    url: z.url().optional(),
    enabled: z.boolean().optional(),
    timeoutMs: z.number().int().optional(),
    headers: z.record(z.string().min(1).max(100), z.string().min(1).max(4096)).optional(),
  })
  .refine((p) => Object.keys(p).length > 0, 'Nada que actualizar.');
const toolPatch = z
  .object({
    enabled: z.boolean().optional(),
    riskLevel: riskSchema.optional(),
    requiresApproval: z.boolean().optional(),
  })
  .refine(
    (p) => p.enabled !== undefined || p.riskLevel !== undefined || p.requiresApproval !== undefined,
    'Nada que actualizar.',
  );
const approvalFilter = z.object({
  status: z.enum(['pending', 'approved', 'rejected', 'consumed', 'expired']).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
});
const decisionBody = z.object({
  decision: z.enum(['approve', 'reject']),
  note: z.string().trim().min(1).max(500).optional(),
});
const checkpointBody = z.object({ jws: z.string().min(20).max(4096) });
const identityProviderBody = z.object({
  displayName: z.string().min(1).max(100),
  issuer: z.url(),
  clientId: z.string().min(1).max(200),
  clientSecret: z.string().min(1).max(500).optional(),
  endpoints: z
    .object({ authorizationEndpoint: z.url(), tokenEndpoint: z.url(), jwksUri: z.url() })
    .partial()
    .optional(),
  scopes: z.array(z.string().min(1).max(100)).max(20).optional(),
  allowedEmailDomains: z.array(z.string().min(1).max(253)).max(50).optional(),
  groupsClaim: z.string().min(1).max(100).optional(),
  roleMappings: z.record(z.string(), z.array(z.string()).max(20)).optional(),
  jitProvisioning: z.boolean().optional(),
  syncRoles: z.boolean().optional(),
  enforceSso: z.boolean().optional(),
  enabled: z.boolean().optional(),
});
const auditFilter = z.object({
  action: z.string().optional(),
  outcome: z.enum(['success', 'denied', 'error', 'rate_limited', 'pending']).optional(),
  actor: z.string().optional(),
  resource: z.string().optional(),
  from: z.coerce.date().optional(),
  to: z.coerce.date().optional(),
  before: z.coerce.number().int().positive().optional(),
  limit: z.coerce.number().int().min(1).max(500).default(50),
});

/** API REST de administración, siempre acotada al tenant del administrador autenticado. */
export function adminRoutes(deps: HttpDependencies): Router {
  const {
    manageAccess,
    manageCatalog,
    auditQueries,
    auditAnchoring,
    manageApprovals,
    manageIdentityProvider,
  } = deps.useCases;
  const router = Router();
  router.use(bearerAuth(deps.useCases.resolvePrincipal, resourceMetadataUrl(deps.settings)));
  router.use(express.json({ limit: '256kb' }));

  router.get('/me', (_req, res) => {
    const p = principalOf(res);
    res.json({
      kind: p.kind,
      subject: p.subject,
      tenantId: p.tenantId,
      clientId: p.clientId,
      displayName: p.displayName,
      roles: p.roles,
      grants: p.grants,
      scopes: [...p.scopes],
    });
  });

  router.get(
    '/audit',
    handle(async (req, res) => {
      const f = auditFilter.parse(req.query);
      const events = await auditQueries.search(principalOf(res), {
        limit: f.limit,
        ...(f.action ? { action: f.action as AuditEvent['action'] } : {}),
        ...(f.outcome ? { outcome: f.outcome } : {}),
        ...(f.actor ? { actorId: f.actor } : {}),
        ...(f.resource ? { resource: f.resource } : {}),
        ...(f.from ? { from: f.from } : {}),
        ...(f.to ? { to: f.to } : {}),
        ...(f.before ? { before: f.before } : {}),
      });
      const last = events.at(-1);
      res.json({ events, nextBefore: events.length === f.limit && last ? last.sequence : null });
    }),
  );
  router.get(
    '/audit/verify',
    handle(async (_req, res) => {
      res.json(await auditQueries.verifyIntegrity(principalOf(res)));
    }),
  );

  router.post(
    '/audit/checkpoints',
    handle(async (_req, res) => {
      res.status(201).json(await auditAnchoring.issue(principalOf(res)));
    }),
  );
  router.post(
    '/audit/checkpoints/verify',
    handle(async (req, res) => {
      const { jws } = checkpointBody.parse(req.body);
      res.json(await auditAnchoring.verify(principalOf(res), jws));
    }),
  );

  router.get(
    '/approvals',
    handle(async (req, res) => {
      const { status, limit } = approvalFilter.parse(req.query);
      res.json({
        approvals: await manageApprovals.list(principalOf(res), { limit, ...(status ? { status } : {}) }),
      });
    }),
  );
  router.get(
    '/approvals/:id',
    handle(async (req, res) => {
      res.json(await manageApprovals.get(principalOf(res), String(req.params['id'])));
    }),
  );
  router.post(
    '/approvals/:id/decision',
    handle(async (req, res) => {
      const { decision, note } = decisionBody.parse(req.body);
      res.json(
        await manageApprovals.decide(principalOf(res), {
          approvalId: String(req.params['id']),
          decision,
          ...(note ? { note } : {}),
        }),
      );
    }),
  );

  router.get(
    '/identity-provider',
    handle(async (_req, res) => {
      res.json(await manageIdentityProvider.get(principalOf(res)));
    }),
  );
  router.put(
    '/identity-provider',
    handle(async (req, res) => {
      const body = identityProviderBody.parse(req.body);
      res.json(await manageIdentityProvider.configure(principalOf(res), stripUndefined(body)));
    }),
  );
  router.delete(
    '/identity-provider',
    handle(async (_req, res) => {
      await manageIdentityProvider.remove(principalOf(res));
      res.status(204).end();
    }),
  );

  router.get(
    '/roles',
    handle(async (_req, res) => {
      res.json({ roles: await manageAccess.listRoles(principalOf(res)) });
    }),
  );
  router.put(
    '/roles/:name',
    handle(async (req, res) => {
      const body = roleBody.parse(req.body);
      res.json(
        await manageAccess.upsertRole(principalOf(res), { name: String(req.params['name']), ...body }),
      );
    }),
  );

  router.get(
    '/users',
    handle(async (_req, res) => {
      res.json({ users: await manageAccess.listUsers(principalOf(res)) });
    }),
  );
  router.put(
    '/users/:id/access',
    handle(async (req, res) => {
      await manageAccess.updateUserAccess(
        principalOf(res),
        String(req.params['id']),
        accessBody.parse(req.body),
      );
      res.status(204).end();
    }),
  );

  router.get(
    '/upstreams',
    handle(async (_req, res) => {
      res.json({ upstreams: await manageCatalog.listUpstreams(principalOf(res)) });
    }),
  );
  router.post(
    '/upstreams',
    handle(async (req, res) => {
      const body = upstreamBody.parse(req.body);
      const { headers, defaultRiskLevel, riskOverrides, timeoutMs, ...required } = body;
      res.status(201).json(
        await manageCatalog.registerUpstream(principalOf(res), {
          ...required,
          ...(headers ? { headers } : {}),
          ...(defaultRiskLevel ? { defaultRiskLevel } : {}),
          ...(riskOverrides ? { riskOverrides } : {}),
          ...(timeoutMs ? { timeoutMs } : {}),
        }),
      );
    }),
  );
  router.patch(
    '/upstreams/:id',
    handle(async (req, res) => {
      const patch = stripUndefined(upstreamPatch.parse(req.body));
      res.json(await manageCatalog.updateUpstream(principalOf(res), String(req.params['id']), patch));
    }),
  );
  router.post(
    '/upstreams/:id/sync',
    handle(async (req, res) => {
      res.json(await manageCatalog.syncUpstream(principalOf(res), String(req.params['id'])));
    }),
  );

  router.get(
    '/tools',
    handle(async (_req, res) => {
      res.json({ tools: await manageCatalog.listTools(principalOf(res)) });
    }),
  );
  router.patch(
    '/tools/:name',
    handle(async (req, res) => {
      const patch = toolPatch.parse(req.body);
      res.json(
        await manageCatalog.updateTool(principalOf(res), String(req.params['name']), {
          ...(patch.enabled !== undefined ? { enabled: patch.enabled } : {}),
          ...(patch.riskLevel ? { riskLevel: patch.riskLevel } : {}),
          ...(patch.requiresApproval !== undefined ? { requiresApproval: patch.requiresApproval } : {}),
        }),
      );
    }),
  );

  return router;
}

/** zod deja `undefined` en los opcionales ausentes; los casos de uso usan exactOptionalPropertyTypes. */
function stripUndefined<T extends Record<string, unknown>>(
  value: T,
): { [K in keyof T]: Exclude<T[K], undefined> } {
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined)) as {
    [K in keyof T]: Exclude<T[K], undefined>;
  };
}
