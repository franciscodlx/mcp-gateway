import { type QuotaRule } from '../../domain/quota/quota.js';

export interface OAuthSettings {
  /** Identificador del Authorization Server (RFC 8414), p. ej. https://gateway.example.com */
  readonly issuer: string;
  /** URI canónica del recurso protegido MCP (RFC 8707/9728), p. ej. https://gateway.example.com/mcp */
  readonly resource: string;
  readonly accessTokenTtlSeconds: number;
  readonly refreshTokenTtlSeconds: number;
  readonly authorizationCodeTtlSeconds: number;
  readonly allowDynamicRegistration: boolean;
  /** Freno anti fuerza bruta en el login (por IP y por cuenta). */
  readonly loginQuota: QuotaRule;
}
