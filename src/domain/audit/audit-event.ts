export type AuditAction =
  | 'auth.login'
  | 'auth.user_provisioned'
  | 'auth.user_synced'
  | 'oauth.client_registered'
  | 'oauth.token_issued'
  | 'oauth.token_refreshed'
  | 'oauth.refresh_reuse_detected'
  | 'oauth.code_reuse_detected'
  | 'oauth.token_revoked'
  | 'tool.list'
  | 'tool.call'
  | 'tool.approval_requested'
  | 'tool.approval_decided'
  | 'admin.role_upserted'
  | 'admin.user_access_updated'
  | 'admin.upstream_registered'
  | 'admin.catalog_synced'
  | 'admin.tool_updated'
  | 'admin.identity_provider_updated'
  | 'admin.identity_provider_deleted'
  | 'admin.upstream_updated'
  | 'admin.secrets_sealed';

export type AuditOutcome = 'success' | 'denied' | 'error' | 'rate_limited' | 'pending';

export interface AuditActor {
  readonly type: 'user' | 'service' | 'anonymous' | 'system';
  readonly id: string;
  readonly clientId?: string;
}

/** Lo que aporta quien registra el evento. El log asigna id, secuencia, fecha y hashes. */
export interface AuditEventDraft {
  readonly tenantId: string;
  readonly action: AuditAction;
  readonly outcome: AuditOutcome;
  readonly actor: AuditActor;
  readonly resource?: string;
  readonly reason?: string;
  readonly requestId?: string;
  readonly ip?: string;
  readonly durationMs?: number;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface AuditEvent extends AuditEventDraft {
  readonly id: string;
  /** Secuencia monótona por tenant (1, 2, 3…). Un hueco delata borrado. */
  readonly sequence: number;
  readonly occurredAt: Date;
  readonly prevHash: string;
  readonly hash: string;
}

/** Tenant técnico para eventos sin tenant resuelto (p. ej. registro dinámico de clientes). */
export const SYSTEM_TENANT = '_system';
