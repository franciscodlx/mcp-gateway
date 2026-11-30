import { type RequestHandler } from 'express';
import { type RateLimiter } from '../../../application/ports/rate-limiter.js';
import { type QuotaRule } from '../../../domain/quota/quota.js';

/** Límite por IP para endpoints anónimos (registro de clientes, /token) frente a abuso. */
export function ipThrottle(limiter: RateLimiter, bucket: string, rule: QuotaRule): RequestHandler {
  return (req, res, next) => {
    limiter
      .consume(`ip:${bucket}:${req.ip ?? 'unknown'}`, rule)
      .then((result) => {
        if (result.allowed) {
          next();
          return;
        }
        res.setHeader('Retry-After', Math.ceil(result.retryAfterMs / 1000).toString());
        res.status(429).json({ error: 'rate_limited', error_description: 'Demasiadas solicitudes.' });
      })
      .catch(next);
  };
}
