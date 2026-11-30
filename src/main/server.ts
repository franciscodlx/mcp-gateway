import { type Server } from 'node:http';
import { createHttpApp } from '../presentation/http/app.js';
import { loadConfig } from './config.js';
import { buildContainer, type Container } from './container.js';
import { seedDemoData, syncDemoCatalogs } from './demo-seed.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const container = await buildContainer(config);
  const { logger } = container;

  if (config.SEED_DEMO) {
    await seedDemoData(container, {
      upstreamUrl: config.DEMO_UPSTREAM_URL,
      idpUrl: config.DEMO_IDP_URL,
      ...(config.DEMO_IDP_INTERNAL_URL ? { idpInternalUrl: config.DEMO_IDP_INTERNAL_URL } : {}),
    });
  }
  // Antes de usar cualquier credencial: cifra las heredadas en claro (idempotente).
  if (container.sealSecrets) {
    const sealed = await container.sealSecrets.execute();
    if (sealed > 0) logger.info('Credenciales en claro cifradas con la llave maestra', { sealed });
  }
  if (config.SEED_DEMO) await syncDemoCatalogs(container);

  const app = createHttpApp(container.http);
  const server: Server = app.listen(config.PORT, config.HOST, () => {
    logger.info('MCP Gateway escuchando', {
      url: config.issuer,
      mcp: config.resource,
      storage: config.STORAGE_DRIVER,
      rateLimit: config.RATE_LIMIT_DRIVER,
    });
  });
  const stopAnchoring = scheduleAuditAnchoring(container, config.AUDIT_ANCHOR_INTERVAL_SECONDS);
  server.headersTimeout = 65_000;
  server.requestTimeout = 120_000;

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info('Apagando…', { signal });
    stopAnchoring();
    server.close(() => {
      // Último anclaje antes de salir, para no dejar eventos recientes sin checkpoint externo.
      void container.anchoring
        .publishChanged()
        .catch(() => undefined)
        .then(() => container.close())
        .then(() => process.exit(0));
    });
    setTimeout(() => process.exit(1), 15_000).unref();
  };
  process.on('SIGTERM', () => {
    shutdown('SIGTERM');
  });
  process.on('SIGINT', () => {
    shutdown('SIGINT');
  });
}

/** Publica checkpoints de auditoría periódicamente (si hay un destino configurado). */
function scheduleAuditAnchoring(container: Container, intervalSeconds: number): () => void {
  if (container.config.AUDIT_ANCHOR_SINK === 'none') return () => undefined;
  const run = () => {
    container.anchoring.publishChanged().catch((error: unknown) => {
      container.logger.error('Fallo anclando la auditoría', {
        error: error instanceof Error ? error.message : String(error),
      });
    });
  };
  const timer = setInterval(run, intervalSeconds * 1000);
  timer.unref();
  run();
  return () => {
    clearInterval(timer);
  };
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
