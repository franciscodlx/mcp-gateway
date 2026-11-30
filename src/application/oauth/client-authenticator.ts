import { isConfidential, type OAuthClient } from '../../domain/oauth/oauth-client.js';
import { type OAuthClientRepository } from '../ports/repositories.js';
import { type SecretGenerator } from '../ports/security.js';
import { OAuthError } from './oauth-error.js';

export interface ClientCredentialsInput {
  readonly clientId?: string;
  readonly clientSecret?: string;
  /** Cómo llegó el secreto (para exigir el método registrado). */
  readonly method: 'client_secret_basic' | 'client_secret_post' | 'none';
}

/** Autenticación del cliente en /token y /revoke (RFC 6749 §2.3). */
export class ClientAuthenticator {
  constructor(
    private readonly deps: {
      clients: OAuthClientRepository;
      secrets: SecretGenerator;
    },
  ) {}

  async authenticate(input: ClientCredentialsInput): Promise<OAuthClient> {
    const invalid = () => new OAuthError('invalid_client', 'Autenticación de cliente fallida.', 401);
    if (!input.clientId) throw invalid();
    const client = await this.deps.clients.findById(input.clientId);
    if (!client) throw invalid();

    if (!isConfidential(client)) {
      if (input.method !== 'none') throw invalid();
      return client;
    }
    if (input.method !== client.tokenEndpointAuthMethod || !input.clientSecret || !client.clientSecretHash) {
      throw invalid();
    }
    if (!this.deps.secrets.equals(this.deps.secrets.hash(input.clientSecret), client.clientSecretHash)) {
      throw invalid();
    }
    return client;
  }
}
