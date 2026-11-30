import { createPino, PinoLogger } from '../infrastructure/logging/pino-logger.js';
import { createPool, migrate } from '../infrastructure/persistence/postgres/database.js';
import { loadConfig } from './config.js';

/** `pnpm db:migrate` — útil como paso previo en CI/CD o como init-container. */
const config = loadConfig();
if (!config.DATABASE_URL) throw new Error('DATABASE_URL es requerido.');
const pool = createPool(config.DATABASE_URL);
const applied = await migrate(pool, new PinoLogger(createPino(config.LOG_LEVEL, config.LOG_PRETTY)));
console.log(applied.length ? `Migraciones aplicadas: ${applied.join(', ')}` : 'Base de datos al día.');
await pool.end();
