import { type RequestHandler } from 'express';

/**
 * CORS para los endpoints que los clientes MCP consumen *desde el navegador* (MCP Inspector,
 * clientes web): descubrimiento, registro, token, revocación, `/mcp` y API admin.
 *
 * Permitir cualquier origen es seguro aquí porque la autenticación es por Bearer token
 * (nunca cookies) y no se envía `Access-Control-Allow-Credentials`. Con una lista explícita
 * solo se refleja el origen si está en ella.
 *
 * Las pantallas de login (/authorize, /sso/callback) no lo necesitan: son navegación, no fetch.
 */
export function apiCors(allowedOrigins: readonly string[]): RequestHandler {
  const any = allowedOrigins.includes('*');
  return (req, res, next) => {
    const origin = req.get('origin');
    if (origin && (any || allowedOrigins.includes(origin))) {
      res.setHeader('Access-Control-Allow-Origin', any ? '*' : origin);
      if (!any) res.append('Vary', 'Origin');
      res.setHeader(
        'Access-Control-Expose-Headers',
        'WWW-Authenticate, Mcp-Session-Id, Retry-After, X-Request-Id',
      );
      // helmet pone CORP same-origin; estas respuestas sí deben poder leerse cross-origin.
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
    }
    if (req.method === 'OPTIONS' && req.get('access-control-request-method')) {
      if (origin && (any || allowedOrigins.includes(origin))) {
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
        res.setHeader(
          'Access-Control-Allow-Headers',
          req.get('access-control-request-headers') ??
            'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id, Last-Event-Id',
        );
        res.setHeader('Access-Control-Max-Age', '600');
      }
      res.status(204).end();
      return;
    }
    next();
  };
}
