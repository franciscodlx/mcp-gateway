import { type ErrorRequestHandler } from 'express';
import { ZodError } from 'zod';
import { OAuthError } from '../../../application/oauth/oauth-error.js';
import { type Logger } from '../../../application/ports/system.js';
import {
  AuthenticationError,
  AuthorizationError,
  ConflictError,
  DomainError,
  NotFoundError,
  RateLimitExceededError,
  UpstreamError,
  ValidationError,
} from '../../../domain/shared/errors.js';
import { contextOf } from '../context.js';

/** Traducción única de errores de aplicación/dominio a HTTP. Nunca filtra detalles internos. */
export function errorHandler(logger: Logger): ErrorRequestHandler {
  return (error: unknown, _req, res, _next) => {
    const { requestId } = contextOf(res);

    if (error instanceof OAuthError) {
      res.setHeader('Cache-Control', 'no-store');
      if (error.error === 'invalid_client') res.setHeader('WWW-Authenticate', 'Basic realm="mcp-gateway"');
      res.status(error.status).json({ error: error.error, error_description: error.description });
      return;
    }
    if (error instanceof ZodError) {
      res.status(400).json({
        error: 'validation_error',
        error_description: 'Petición inválida.',
        details: error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
      return;
    }
    if (error instanceof DomainError) {
      if (error instanceof RateLimitExceededError) {
        res.setHeader('Retry-After', Math.ceil(error.retryAfterMs / 1000).toString());
      }
      if (error instanceof AuthorizationError && error.requiredScope) {
        res.setHeader(
          'WWW-Authenticate',
          `Bearer error="insufficient_scope", scope="${error.requiredScope}"`,
        );
      }
      res.status(statusOf(error)).json({
        error: error.code,
        error_description: error.message,
        ...(error instanceof AuthorizationError ? { reason: error.reason } : {}),
        requestId,
      });
      return;
    }

    logger.error('Error no controlado', {
      requestId,
      error: error instanceof Error ? { message: error.message, stack: error.stack } : error,
    });
    res.status(500).json({ error: 'internal_error', error_description: 'Error interno.', requestId });
  };
}

function statusOf(error: DomainError): number {
  if (error instanceof ValidationError) return 400;
  if (error instanceof AuthenticationError) return 401;
  if (error instanceof AuthorizationError) return 403;
  if (error instanceof NotFoundError) return 404;
  if (error instanceof ConflictError) return 409;
  if (error instanceof RateLimitExceededError) return 429;
  if (error instanceof UpstreamError) return 502;
  return 400;
}
