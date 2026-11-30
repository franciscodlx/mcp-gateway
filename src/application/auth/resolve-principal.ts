import { type Principal } from '../../domain/access/principal.js';
import { type AccessTokenService } from '../ports/security.js';
import { type PrincipalLoader } from './principal-loader.js';

/** Bearer token → Principal. Puerta de entrada de toda petición autenticada (MCP y admin). */
export class ResolvePrincipal {
  constructor(
    private readonly deps: {
      tokens: AccessTokenService;
      principals: PrincipalLoader;
    },
  ) {}

  async execute(bearerToken: string): Promise<Principal> {
    const claims = await this.deps.tokens.verify(bearerToken);
    return this.deps.principals.load(claims);
  }
}
