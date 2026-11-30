/**
 * Errores de dominio. Cada uno tiene un `code` estable que las capas externas traducen
 * a su protocolo (HTTP, JSON-RPC/MCP, OAuth) sin depender del mensaje.
 */
export abstract class DomainError extends Error {
  abstract readonly code: string;

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

export class ValidationError extends DomainError {
  readonly code = 'validation_error';
}

export class NotFoundError extends DomainError {
  readonly code = 'not_found';
}

export class ConflictError extends DomainError {
  readonly code = 'conflict';
}

/** Falta o es inválida la identidad (→ 401). */
export class AuthenticationError extends DomainError {
  readonly code = 'unauthenticated';
}

/** La identidad es válida pero no tiene permiso (→ 403). */
export class AuthorizationError extends DomainError {
  readonly code = 'forbidden';

  constructor(
    message: string,
    readonly reason: string,
    readonly requiredScope?: string,
  ) {
    super(message);
  }
}

export class RateLimitExceededError extends DomainError {
  readonly code = 'rate_limited';

  constructor(
    message: string,
    readonly retryAfterMs: number,
    readonly bucket: string,
  ) {
    super(message);
  }
}

/**
 * La herramienta exige aprobación humana y aún no la tiene. No es un fallo: el agente debe
 * esperar a que un aprobador decida y reintentar con los mismos argumentos.
 */
export class ApprovalRequiredError extends DomainError {
  readonly code = 'approval_required';

  constructor(
    message: string,
    readonly approvalId: string,
    readonly expiresAt: Date,
  ) {
    super(message);
  }
}

/** Falla de un sistema del que dependemos (upstream MCP caído, timeout…). */
export class UpstreamError extends DomainError {
  readonly code = 'upstream_error';
}
