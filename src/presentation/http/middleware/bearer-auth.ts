import { type NextFunction, type Request, type RequestHandler, type Response } from 'express';
import { type ResolvePrincipal } from '../../../application/auth/resolve-principal.js';
import { AuthenticationError } from '../../../domain/shared/errors.js';
import { setPrincipal } from '../context.js';

/**
 * Protege un recurso con Bearer token. Ante falta de credenciales responde 401 con
 * `WWW-Authenticate: Bearer resource_metadata=…` (RFC 9728): así los clientes MCP
 * descubren solos dónde autenticarse.
 */
export function bearerAuth(resolve: ResolvePrincipal, resourceMetadataUrl: string): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const header = req.get('authorization') ?? '';
    const [scheme, token] = header.split(' ');
    if (scheme?.toLowerCase() !== 'bearer' || !token) {
      res.setHeader('WWW-Authenticate', `Bearer resource_metadata="${resourceMetadataUrl}"`);
      res.status(401).json({ error: 'unauthorized', error_description: 'Se requiere un Bearer token.' });
      return;
    }
    resolve
      .execute(token)
      .then((principal) => {
        setPrincipal(res, principal);
        next();
      })
      .catch((error: unknown) => {
        if (error instanceof AuthenticationError) {
          res.setHeader(
            'WWW-Authenticate',
            `Bearer error="invalid_token", error_description="${error.message.replace(/"/g, "'")}", resource_metadata="${resourceMetadataUrl}"`,
          );
          res.status(401).json({ error: 'invalid_token', error_description: error.message });
          return;
        }
        next(error);
      });
  };
}
