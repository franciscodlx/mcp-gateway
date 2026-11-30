import express, { type Express } from 'express';
import helmet from 'helmet';
import { requestContextMiddleware } from './context.js';
import { type HttpDependencies } from './dependencies.js';
import { apiCors } from './middleware/cors.js';
import { errorHandler } from './middleware/error-handler.js';
import { adminRoutes } from './routes/admin.js';
import { healthRoutes } from './routes/health.js';
import { mcpRoutes } from './routes/mcp.js';
import { oauthRoutes } from './routes/oauth.js';
import { wellKnownRoutes } from './routes/well-known.js';

export function createHttpApp(deps: HttpDependencies): Express {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', deps.trustProxy);

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          'default-src': ["'self'"],
          'style-src': ["'unsafe-inline'"],
          'frame-ancestors': ["'none'"],
          // Tras el POST de /authorize se redirige al redirect_uri del cliente (loopback o esquema
          // propio); restringir form-action rompería ese redirect en Chrome.
          'form-action': null,
        },
      },
    }),
  );
  app.use(requestContextMiddleware);
  app.use((req, res, next) => {
    const start = process.hrtime.bigint();
    res.on('finish', () => {
      deps.logger.info('http', {
        requestId: res.getHeader('x-request-id'),
        method: req.method,
        path: req.path,
        status: res.statusCode,
        ms: Number((process.hrtime.bigint() - start) / 1_000_000n),
      });
    });
    next();
  });

  const cors = apiCors(deps.corsAllowedOrigins);
  const mcpPath = new URL(deps.settings.resource).pathname;
  app.use(['/.well-known', '/register', '/token', '/revoke', mcpPath, '/admin/v1'], cors);

  app.use(healthRoutes(deps));
  app.use(wellKnownRoutes(deps));
  app.use(oauthRoutes(deps));
  app.use(mcpRoutes(deps));
  app.use('/admin/v1', adminRoutes(deps));

  app.use((_req, res) => {
    res.status(404).json({ error: 'not_found' });
  });
  app.use(errorHandler(deps.logger));
  return app;
}
