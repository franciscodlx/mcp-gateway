import { type Scope } from '../access/scopes.js';

export type GrantType = 'authorization_code' | 'refresh_token' | 'client_credentials';
export type ClientAuthMethod = 'none' | 'client_secret_basic' | 'client_secret_post';

/**
 * Cliente OAuth = el agente. Los públicos (`none`) se registran dinámicamente (RFC 7591)
 * y actúan en nombre de un usuario. Los confidenciales con `client_credentials` son agentes
 * de servicio: pertenecen a un tenant y tienen roles propios.
 */
export interface OAuthClient {
  readonly clientId: string;
  readonly clientName: string;
  readonly redirectUris: readonly string[];
  readonly grantTypes: readonly GrantType[];
  readonly tokenEndpointAuthMethod: ClientAuthMethod;
  readonly clientSecretHash?: string;
  readonly allowedScopes: readonly Scope[];
  /** Solo para agentes de servicio. */
  readonly tenantId?: string;
  readonly serviceRoles: readonly string[];
  readonly createdAt: Date;
}

export function isConfidential(client: OAuthClient): boolean {
  return client.tokenEndpointAuthMethod !== 'none';
}
