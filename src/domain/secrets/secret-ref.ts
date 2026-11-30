import { ValidationError } from '../shared/errors.js';

/**
 * Cómo se guarda una credencial (de upstream o de IdP) en la base. Nunca debería ser el
 * valor en claro: o una *referencia* a un gestor de secretos, o el valor *cifrado*.
 *
 *   vault:<mount>/<ruta>#<campo>   HashiCorp Vault KV v2      vault:secret/mcp-gateway/tnt_acme/hr#api_key
 *   env:<NOMBRE>                   variable de entorno         env:MCPGW_SECRET_TNT_ACME_HR_KEY
 *   enc:v1:<kid>:<iv>.<ct>.<tag>   AES-256-GCM, llave maestra  (lo genera el gateway)
 *   cualquier otra cosa            texto plano (heredado; solo si la configuración lo permite)
 */
export type SecretRef =
  | { readonly kind: 'vault'; readonly mount: string; readonly path: string; readonly field: string }
  | { readonly kind: 'env'; readonly name: string }
  | { readonly kind: 'sealed'; readonly payload: string }
  | { readonly kind: 'plain'; readonly value: string };

export type SecretSource = SecretRef['kind'];

/** A qué pertenece un secreto. Se usa para acotarlo al tenant y como AAD del cifrado. */
export interface SecretContext {
  readonly tenantId: string;
  /** Campo concreto, p. ej. `upstream:ups_1:header:x-api-key` o `idp:client_secret`. */
  readonly purpose: string;
}

/** Política de aislamiento: cada tenant solo puede referenciar *sus* secretos. */
export interface SecretScopePolicy {
  /** Raíz en Vault bajo la que vive cada tenant: `<raíz>/<tenantId>/…`. */
  readonly vaultTenantRoot: string;
}

const VAULT_REF = /^vault:([a-z0-9][a-z0-9_-]*)\/([A-Za-z0-9_./-]+)#([A-Za-z0-9_.-]+)$/;
const ENV_REF = /^env:([A-Z][A-Z0-9_]*)$/;
export const SEALED_PREFIX = 'enc:v1:';

export function parseSecretRef(value: string): SecretRef {
  const vault = VAULT_REF.exec(value);
  if (vault?.[1] && vault[2] && vault[3]) {
    return { kind: 'vault', mount: vault[1], path: vault[2], field: vault[3] };
  }
  const env = ENV_REF.exec(value);
  if (env?.[1]) return { kind: 'env', name: env[1] };
  if (value.startsWith(SEALED_PREFIX)) return { kind: 'sealed', payload: value.slice(SEALED_PREFIX.length) };
  if (/^(vault|env|enc):/.test(value)) throw new ValidationError('Referencia de secreto mal formada.');
  return { kind: 'plain', value };
}

export function secretSourceOf(value: string): SecretSource {
  try {
    return parseSecretRef(value).kind;
  } catch {
    return 'plain';
  }
}

/** Prefijo obligatorio de las variables de entorno que puede usar un tenant. */
export function envPrefixFor(tenantId: string): string {
  return `MCPGW_SECRET_${tenantId.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_`;
}

/**
 * Impide que el admin de un tenant apunte a secretos ajenos: la ruta de Vault de otro
 * tenant, o variables del propio gateway (`env:DATABASE_URL`) que luego se enviarían
 * a un upstream que él controla. Se comprueba al guardar *y* al resolver.
 */
export function assertSecretRefInScope(
  ref: SecretRef,
  context: SecretContext,
  policy: SecretScopePolicy,
): void {
  if (ref.kind === 'vault') {
    const full = `${ref.mount}/${ref.path}`;
    const root = `${policy.vaultTenantRoot.replace(/\/+$/, '')}/${context.tenantId}/`;
    if (!full.startsWith(root) || full.split('/').includes('..')) {
      throw new ValidationError(`La referencia de Vault debe estar bajo "${root}".`);
    }
  }
  if (ref.kind === 'env' && !ref.name.startsWith(envPrefixFor(context.tenantId))) {
    throw new ValidationError(`La variable debe empezar por ${envPrefixFor(context.tenantId)}.`);
  }
}

export const upstreamHeaderPurpose = (upstreamId: string, header: string) =>
  `upstream:${upstreamId}:header:${header.toLowerCase()}`;
export const IDP_CLIENT_SECRET_PURPOSE = 'idp:client_secret';
