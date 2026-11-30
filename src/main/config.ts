import { readFileSync } from 'node:fs';
import { z } from 'zod';

const bool = z.enum(['true', 'false', '1', '0']).transform((v) => v === 'true' || v === '1');

const schema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().positive().default(7400),
    HOST: z.string().default('0.0.0.0'),
    PUBLIC_BASE_URL: z.url().default('http://localhost:7400'),
    TRUST_PROXY: bool.default(false),
    /** Orígenes de navegador admitidos (coma). `*` es seguro: la API usa Bearer, no cookies. */
    CORS_ALLOWED_ORIGINS: z
      .string()
      .default('*')
      .transform((v) =>
        v
          .split(',')
          .map((o) => o.trim())
          .filter(Boolean),
      ),
    LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
    LOG_PRETTY: bool.default(false),

    STORAGE_DRIVER: z.enum(['memory', 'postgres']).default('memory'),
    DATABASE_URL: z.string().optional(),
    RATE_LIMIT_DRIVER: z.enum(['memory', 'redis']).default('memory'),
    REDIS_URL: z.string().optional(),

    JWT_PRIVATE_KEY: z.string().optional(),
    JWT_PRIVATE_KEY_FILE: z.string().optional(),
    ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(600),
    REFRESH_TOKEN_TTL_SECONDS: z.coerce
      .number()
      .int()
      .min(300)
      .default(60 * 60 * 24 * 30),
    AUTH_CODE_TTL_SECONDS: z.coerce.number().int().min(10).max(600).default(60),
    ALLOW_DYNAMIC_CLIENT_REGISTRATION: bool.default(true),
    /** Anti fuerza bruta en el login: intentos en ráfaga por IP y por cuenta (recarga a la mitad por minuto). */
    LOGIN_ATTEMPTS_BURST: z.coerce.number().int().min(1).max(10_000).default(20),

    /** Secretos: llave maestra AES-256 (base64, 32 bytes) para cifrar credenciales en la base. */
    SECRETS_MASTER_KEY: z.string().optional(),
    SECRETS_MASTER_KEY_FILE: z.string().optional(),
    /** Llaves anteriores (base64, separadas por coma): solo descifran, para rotar sin cortes. */
    SECRETS_PREVIOUS_MASTER_KEYS: z.string().optional(),
    /** Admitir credenciales en claro (heredadas). Por defecto: sí en desarrollo, no en producción. */
    SECRETS_ALLOW_PLAINTEXT: bool.optional(),
    SECRETS_CACHE_TTL_SECONDS: z.coerce.number().int().min(0).max(3600).default(60),
    /** HashiCorp Vault (KV v2) para referencias `vault:`. */
    VAULT_ADDR: z.url().optional(),
    VAULT_TOKEN: z.string().optional(),
    VAULT_TOKEN_FILE: z.string().optional(),
    VAULT_NAMESPACE: z.string().optional(),
    /** Cada tenant solo puede leer `<raíz>/<tenantId>/…`. */
    VAULT_TENANT_ROOT: z.string().default('secret/mcp-gateway'),

    /** Vigencia de una solicitud de aprobación humana (pendiente o aprobada sin usar). */
    APPROVAL_TTL_SECONDS: z.coerce
      .number()
      .int()
      .min(60)
      .max(60 * 60 * 24)
      .default(900),

    /** Anclaje externo de la auditoría: dónde publicar checkpoints firmados y cada cuánto. */
    AUDIT_ANCHOR_SINK: z.enum(['none', 'file', 'webhook']).default('none'),
    AUDIT_ANCHOR_FILE: z.string().default('./.data/audit-anchors.jsonl'),
    AUDIT_ANCHOR_WEBHOOK_URL: z.url().optional(),
    AUDIT_ANCHOR_WEBHOOK_TOKEN: z.string().optional(),
    AUDIT_ANCHOR_INTERVAL_SECONDS: z.coerce.number().int().min(10).default(300),

    /** Siembra tenants/usuarios/upstreams de demostración al arrancar (idempotente). */
    SEED_DEMO: bool.default(false),
    DEMO_UPSTREAM_URL: z.url().default('http://localhost:7401'),
    /** IdP OIDC demo: URL pública (la que abre el navegador y figura como issuer)… */
    DEMO_IDP_URL: z.url().default('http://localhost:7402'),
    /** …y URL de back-channel desde el gateway (en Docker, el nombre del servicio). */
    DEMO_IDP_INTERNAL_URL: z.url().optional(),
  })
  .superRefine((env, ctx) => {
    if (env.STORAGE_DRIVER === 'postgres' && !env.DATABASE_URL) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_URL'],
        message: 'Requerido con STORAGE_DRIVER=postgres',
      });
    }
    if (env.RATE_LIMIT_DRIVER === 'redis' && !env.REDIS_URL) {
      ctx.addIssue({ code: 'custom', path: ['REDIS_URL'], message: 'Requerido con RATE_LIMIT_DRIVER=redis' });
    }
    if (env.VAULT_ADDR && !env.VAULT_TOKEN && !env.VAULT_TOKEN_FILE) {
      ctx.addIssue({ code: 'custom', path: ['VAULT_TOKEN'], message: 'Requerido con VAULT_ADDR' });
    }
    if (env.AUDIT_ANCHOR_SINK === 'webhook' && !env.AUDIT_ANCHOR_WEBHOOK_URL) {
      ctx.addIssue({
        code: 'custom',
        path: ['AUDIT_ANCHOR_WEBHOOK_URL'],
        message: 'Requerido con AUDIT_ANCHOR_SINK=webhook',
      });
    }
    if (env.NODE_ENV === 'production') {
      if (!env.JWT_PRIVATE_KEY && !env.JWT_PRIVATE_KEY_FILE) {
        ctx.addIssue({
          code: 'custom',
          path: ['JWT_PRIVATE_KEY'],
          message: 'En producción la clave de firma es obligatoria',
        });
      }
      if (env.STORAGE_DRIVER === 'memory' || env.RATE_LIMIT_DRIVER === 'memory') {
        ctx.addIssue({
          code: 'custom',
          path: ['STORAGE_DRIVER'],
          message: 'En producción usa postgres + redis',
        });
      }
    }
  });

export type AppConfig = Readonly<
  z.infer<typeof schema> & {
    issuer: string;
    resource: string;
    jwtPrivateKeyPem: string | undefined;
    secretsMasterKey: string | undefined;
    vaultToken: string | undefined;
    allowPlaintextSecrets: boolean;
  }
>;

/** Configuración validada al arrancar (fail fast): un error de config nunca llega a runtime. */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `  - ${i.path.join('.')}: ${i.message}`).join('\n');
    throw new Error(`Configuración inválida:\n${issues}`);
  }
  const cfg = parsed.data;
  const issuer = cfg.PUBLIC_BASE_URL.replace(/\/+$/, '');
  const jwtPrivateKeyPem =
    cfg.JWT_PRIVATE_KEY?.replace(/\\n/g, '\n') ??
    (cfg.JWT_PRIVATE_KEY_FILE ? readFileSync(cfg.JWT_PRIVATE_KEY_FILE, 'utf8') : undefined);
  const fromFile = (path: string | undefined) => (path ? readFileSync(path, 'utf8').trim() : undefined);
  return {
    ...cfg,
    issuer,
    resource: `${issuer}/mcp`,
    jwtPrivateKeyPem,
    secretsMasterKey: cfg.SECRETS_MASTER_KEY ?? fromFile(cfg.SECRETS_MASTER_KEY_FILE),
    vaultToken: cfg.VAULT_TOKEN ?? fromFile(cfg.VAULT_TOKEN_FILE),
    allowPlaintextSecrets: cfg.SECRETS_ALLOW_PLAINTEXT ?? cfg.NODE_ENV !== 'production',
  };
}
