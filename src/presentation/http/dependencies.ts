import { type ManageApprovals } from '../../application/approvals/manage-approvals.js';
import { type AuditAnchoring } from '../../application/audit/audit-anchoring.js';
import { type AuditQueries } from '../../application/audit/audit-queries.js';
import { type ManageIdentityProvider } from '../../application/admin/manage-identity-provider.js';
import { type CompleteSsoLogin, type StartSsoLogin } from '../../application/auth/sso-login.js';
import { type ManageAccess } from '../../application/admin/manage-access.js';
import { type ManageCatalog } from '../../application/admin/manage-catalog.js';
import { type ResolvePrincipal } from '../../application/auth/resolve-principal.js';
import {
  type CompleteAuthorization,
  type ValidateAuthorizationRequest,
} from '../../application/oauth/authorize.js';
import { type ClientAuthenticator } from '../../application/oauth/client-authenticator.js';
import { type OAuthSettings } from '../../application/oauth/oauth-settings.js';
import { type RegisterClient } from '../../application/oauth/register-client.js';
import { type RevokeToken } from '../../application/oauth/revoke-token.js';
import {
  type ClientCredentialsGrant,
  type ExchangeAuthorizationCode,
  type RefreshAccessToken,
} from '../../application/oauth/token-grants.js';
import { type RateLimiter } from '../../application/ports/rate-limiter.js';
import { type AccessTokenService } from '../../application/ports/security.js';
import { type HealthCheck, type Logger } from '../../application/ports/system.js';
import { type InvokeTool } from '../../application/tools/invoke-tool.js';
import { type ListAuthorizedTools } from '../../application/tools/list-authorized-tools.js';

/** Todo lo que la capa HTTP necesita, inyectado desde la raíz de composición. */
export interface HttpDependencies {
  readonly settings: OAuthSettings;
  readonly serverInfo: { name: string; version: string };
  readonly logger: Logger;
  readonly healthChecks: readonly HealthCheck[];
  readonly rateLimiter: RateLimiter;
  readonly tokens: AccessTokenService;
  /** HTML con credenciales demo que se muestra en el login (solo entornos de prueba). */
  readonly demoHint?: string;
  readonly trustProxy: boolean;
  /** Orígenes de navegador admitidos en las APIs (`*` = cualquiera; seguro con Bearer tokens). */
  readonly corsAllowedOrigins: readonly string[];
  readonly useCases: {
    readonly resolvePrincipal: ResolvePrincipal;
    readonly registerClient: RegisterClient;
    readonly validateAuthorization: ValidateAuthorizationRequest;
    readonly completeAuthorization: CompleteAuthorization;
    readonly startSso: StartSsoLogin;
    readonly completeSso: CompleteSsoLogin;
    readonly manageIdentityProvider: ManageIdentityProvider;
    readonly clientAuthenticator: ClientAuthenticator;
    readonly exchangeCode: ExchangeAuthorizationCode;
    readonly refreshToken: RefreshAccessToken;
    readonly clientCredentials: ClientCredentialsGrant;
    readonly revokeToken: RevokeToken;
    readonly listTools: ListAuthorizedTools;
    readonly invokeTool: InvokeTool;
    readonly manageAccess: ManageAccess;
    readonly manageCatalog: ManageCatalog;
    readonly auditQueries: AuditQueries;
    readonly auditAnchoring: AuditAnchoring;
    readonly manageApprovals: ManageApprovals;
  };
}
