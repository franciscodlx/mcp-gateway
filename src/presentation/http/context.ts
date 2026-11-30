import { randomUUID } from 'node:crypto';
import { type NextFunction, type Request, type Response } from 'express';
import { type RequestContext } from '../../application/ports/request-context.js';
import { type Principal } from '../../domain/access/principal.js';

/*
 * Acceso tipado a `res.locals`. Centralizarlo evita casts dispersos por las rutas.
 */

const REQUEST_ID = /^[A-Za-z0-9._-]{8,128}$/;

/** Asigna requestId (respetando uno entrante válido para trazabilidad end-to-end), IP y señal de cancelación. */
export function requestContextMiddleware(req: Request, res: Response, next: NextFunction): void {
  const incoming = req.get('x-request-id');
  const requestId = incoming && REQUEST_ID.test(incoming) ? incoming : randomUUID();
  const abort = new AbortController();
  res.on('close', () => {
    if (!res.writableFinished) abort.abort();
  });
  const ctx: RequestContext = { requestId, signal: abort.signal, ...(req.ip ? { ip: req.ip } : {}) };
  res.locals['ctx'] = ctx;
  res.setHeader('x-request-id', requestId);
  next();
}

export function contextOf(res: Response): RequestContext {
  const ctx = res.locals['ctx'] as RequestContext | undefined;
  if (!ctx) throw new Error('requestContextMiddleware no se ejecutó.');
  return ctx;
}

export function setPrincipal(res: Response, principal: Principal): void {
  res.locals['principal'] = principal;
}

export function principalOf(res: Response): Principal {
  const principal = res.locals['principal'] as Principal | undefined;
  if (!principal) throw new Error('Ruta protegida sin middleware de autenticación.');
  return principal;
}
