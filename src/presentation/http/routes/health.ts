import { Router } from 'express';
import { handle } from '../async-handler.js';
import { type HttpDependencies } from '../dependencies.js';

/** `/healthz`: el proceso vive. `/readyz`: sus dependencias (DB, Redis) responden. */
export function healthRoutes(deps: HttpDependencies): Router {
  const router = Router();
  router.get('/healthz', (_req, res) => {
    res.json({ status: 'ok', version: deps.serverInfo.version });
  });
  router.get(
    '/readyz',
    handle(async (_req, res) => {
      const results = await Promise.all(
        deps.healthChecks.map(async (check) => {
          try {
            await check.check();
            return { name: check.name, ok: true };
          } catch (error) {
            return {
              name: check.name,
              ok: false,
              error: error instanceof Error ? error.message : String(error),
            };
          }
        }),
      );
      const ready = results.every((r) => r.ok);
      res.status(ready ? 200 : 503).json({ status: ready ? 'ready' : 'degraded', checks: results });
    }),
  );
  return router;
}
