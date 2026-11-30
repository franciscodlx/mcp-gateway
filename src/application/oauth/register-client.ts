import { ALL_SCOPES, parseScopes } from '../../domain/access/scopes.js';
import { SYSTEM_TENANT } from '../../domain/audit/audit-event.js';
import { isRegistrableRedirectUri } from '../../domain/oauth/redirect-uri.js';
import { type ClientAuthMethod, type GrantType, type OAuthClient } from '../../domain/oauth/oauth-client.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type OAuthClientRepository } from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';
import { type SecretGenerator } from '../ports/security.js';
import { type Clock, type IdGenerator } from '../ports/system.js';
import { OAuthError } from './oauth-error.js';
import { type OAuthSettings } from './oauth-settings.js';

export interface RegisterClientCommand {
  readonly redirectUris: readonly string[];
  readonly clientName?: string;
  readonly grantTypes?: readonly GrantType[];
  readonly tokenEndpointAuthMethod?: ClientAuthMethod;
  readonly scope?: string;
}

export interface RegisteredClient {
  readonly client: OAuthClient;
  /** Solo se entrega una vez, en la respuesta de registro. */
  readonly clientSecret?: string;
}

const DCR_GRANT_TYPES: readonly GrantType[] = ['authorization_code', 'refresh_token'];

/**
 * Registro dinámico de clientes (RFC 7591), el mecanismo que usan los clientes MCP para
 * darse de alta solos. Por diseño solo crea clientes que actúan *en nombre de un usuario*:
 * los agentes de servicio (client_credentials) los da de alta un administrador.
 */
export class RegisterClient {
  constructor(
    private readonly deps: {
      clients: OAuthClientRepository;
      secrets: SecretGenerator;
      ids: IdGenerator;
      clock: Clock;
      audit: AuditLog;
      settings: OAuthSettings;
    },
  ) {}

  async execute(command: RegisterClientCommand, ctx: RequestContext): Promise<RegisteredClient> {
    if (!this.deps.settings.allowDynamicRegistration) {
      throw new OAuthError('access_denied', 'El registro dinámico de clientes está deshabilitado.', 403);
    }
    if (command.redirectUris.length === 0) {
      throw new OAuthError('invalid_redirect_uri', 'Se requiere al menos un redirect_uri.');
    }
    const invalidUri = command.redirectUris.find((uri) => !isRegistrableRedirectUri(uri));
    if (invalidUri !== undefined) {
      throw new OAuthError('invalid_redirect_uri', `redirect_uri no permitido: ${invalidUri}`);
    }

    const grantTypes = command.grantTypes ?? DCR_GRANT_TYPES;
    if (!grantTypes.includes('authorization_code') || grantTypes.some((g) => !DCR_GRANT_TYPES.includes(g))) {
      throw new OAuthError(
        'invalid_client_metadata',
        'grant_types permitidos por registro dinámico: authorization_code, refresh_token.',
      );
    }

    const scopes = command.scope === undefined ? [...ALL_SCOPES] : parseScopes(command.scope);
    if (!scopes) throw new OAuthError('invalid_client_metadata', 'scope contiene valores desconocidos.');

    const authMethod = command.tokenEndpointAuthMethod ?? 'none';
    const clientSecret = authMethod === 'none' ? undefined : this.deps.secrets.generate(32);

    const client: OAuthClient = {
      clientId: `mcp_${this.deps.ids.next()}`,
      clientName: nonEmpty(command.clientName?.trim().slice(0, 100)) ?? 'Cliente MCP',
      redirectUris: [...new Set(command.redirectUris)],
      grantTypes: [...new Set(grantTypes)],
      tokenEndpointAuthMethod: authMethod,
      ...(clientSecret ? { clientSecretHash: this.deps.secrets.hash(clientSecret) } : {}),
      allowedScopes: scopes,
      serviceRoles: [],
      createdAt: this.deps.clock.now(),
    };
    await this.deps.clients.save(client);

    await this.deps.audit.append({
      tenantId: SYSTEM_TENANT,
      action: 'oauth.client_registered',
      outcome: 'success',
      actor: { type: 'anonymous', id: ctx.ip ?? 'unknown', clientId: client.clientId },
      resource: `client:${client.clientId}`,
      requestId: ctx.requestId,
      ...(ctx.ip ? { ip: ctx.ip } : {}),
      metadata: { clientName: client.clientName, redirectUris: client.redirectUris, authMethod },
    });

    return clientSecret ? { client, clientSecret } : { client };
  }
}

function nonEmpty(value: string | undefined): string | undefined {
  return value === '' ? undefined : value;
}
