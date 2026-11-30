import { createServer, type Server } from 'node:http';
import { type AddressInfo } from 'node:net';
import { createDemoUpstreamApp } from '../../demo/upstream/app.js';
import { loadConfig } from '../../src/main/config.js';
import { buildContainer, type Container } from '../../src/main/container.js';
import { DEMO_UPSTREAM_KEY, seedDemoData, syncDemoCatalogs } from '../../src/main/demo-seed.js';
import { createHttpApp } from '../../src/presentation/http/app.js';
import { silentLogger } from './fixtures.js';

function listen(server: Server): Promise<string> {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    });
  });
}

const closeServer = (server: Server) =>
  new Promise<void>((resolve) => {
    server.closeAllConnections();
    server.close(() => {
      resolve();
    });
  });

export interface Stack {
  readonly base: string;
  readonly mcp: string;
  readonly container: Container;
  close(): Promise<void>;
}

/** Gateway + upstream demo reales en puertos efímeros, con almacenamiento en memoria. */
export async function startStack(): Promise<Stack> {
  const upstream = createServer(createDemoUpstreamApp(DEMO_UPSTREAM_KEY));
  const upstreamBase = await listen(upstream);

  const gateway = createServer();
  const base = await listen(gateway);
  const config = loadConfig({
    NODE_ENV: 'test',
    PUBLIC_BASE_URL: base,
    STORAGE_DRIVER: 'memory',
    RATE_LIMIT_DRIVER: 'memory',
    SEED_DEMO: 'true',
    DEMO_UPSTREAM_URL: upstreamBase,
  });
  const container = await buildContainer(config, { logger: silentLogger });
  await seedDemoData(container, upstreamBase);
  await syncDemoCatalogs(container);
  gateway.on('request', createHttpApp(container.http));

  return {
    base,
    mcp: `${base}/mcp`,
    container,
    async close() {
      await container.close();
      await Promise.all([closeServer(gateway), closeServer(upstream)]);
    },
  };
}
