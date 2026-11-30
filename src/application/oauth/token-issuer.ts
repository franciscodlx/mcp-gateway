import { type PrincipalKind } from '../../domain/access/principal.js';
import { formatScopes, type Scope } from '../../domain/access/scopes.js';
import { type RefreshTokenRepository } from '../ports/repositories.js';
import { type AccessTokenService, type SecretGenerator } from '../ports/security.js';
import { type Clock } from '../ports/system.js';
import { type OAuthSettings } from './oauth-settings.js';

export interface TokenGrant {
  readonly subject: string;
  readonly subjectKind: PrincipalKind;
  readonly tenantId: string;
  readonly clientId: string;
  readonly scopes: readonly Scope[];
  readonly resource: string;
  /** Si viene, se emite también refresh token en esa familia. */
  readonly refreshFamilyId?: string;
}

/** Respuesta de /token (RFC 6749 §5.1), ya en snake_case de protocolo. */
export interface TokenResponse {
  readonly access_token: string;
  readonly token_type: 'Bearer';
  readonly expires_in: number;
  readonly scope: string;
  readonly refresh_token?: string;
}

export class TokenIssuer {
  constructor(
    private readonly deps: {
      tokens: AccessTokenService;
      refreshTokens: RefreshTokenRepository;
      secrets: SecretGenerator;
      clock: Clock;
      settings: OAuthSettings;
    },
  ) {}

  async issue(grant: TokenGrant): Promise<TokenResponse> {
    const { settings } = this.deps;
    const accessToken = await this.deps.tokens.issue(
      {
        subject: grant.subject,
        subjectKind: grant.subjectKind,
        tenantId: grant.tenantId,
        clientId: grant.clientId,
        scopes: grant.scopes,
        audience: grant.resource,
      },
      settings.accessTokenTtlSeconds,
    );

    const response: TokenResponse = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: settings.accessTokenTtlSeconds,
      scope: formatScopes(grant.scopes),
    };
    if (grant.refreshFamilyId === undefined) return response;

    const refreshToken = this.deps.secrets.generate(32);
    const now = this.deps.clock.now();
    await this.deps.refreshTokens.save({
      tokenHash: this.deps.secrets.hash(refreshToken),
      familyId: grant.refreshFamilyId,
      clientId: grant.clientId,
      tenantId: grant.tenantId,
      subject: grant.subject,
      subjectKind: grant.subjectKind,
      scopes: grant.scopes,
      resource: grant.resource,
      createdAt: now,
      expiresAt: new Date(now.getTime() + settings.refreshTokenTtlSeconds * 1000),
    });
    return { ...response, refresh_token: refreshToken };
  }
}
