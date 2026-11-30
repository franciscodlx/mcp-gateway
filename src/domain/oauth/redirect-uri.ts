const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);

function parse(uri: string): URL | null {
  try {
    return new URL(uri);
  } catch {
    return null;
  }
}

function isLoopback(url: URL): boolean {
  return url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
}

/**
 * Reglas de registro (OAuth 2.1 §2.3.1 / BCP para apps nativas):
 * https, http solo en loopback, o esquema privado (`cursor://…`). Nunca fragmentos.
 */
export function isRegistrableRedirectUri(uri: string): boolean {
  const url = parse(uri);
  if (url?.hash !== '') return false; // también cubre url === null
  if (url.protocol === 'https:') return true;
  if (url.protocol === 'http:') return isLoopback(url);
  // Esquema privado tipo reverse-DNS o de app (`vscode:`, `com.example.app:`).
  return (
    /^[a-z][a-z0-9+.-]*:$/.test(url.protocol) && !['javascript:', 'data:', 'file:'].includes(url.protocol)
  );
}

/**
 * Comparación exacta (OAuth 2.1 prohíbe coincidencias parciales). Única excepción:
 * en loopback se ignora el puerto, porque las apps nativas lo eligen al vuelo (RFC 8252 §7.3).
 */
export function isRedirectUriAllowed(registered: readonly string[], requested: string): boolean {
  if (registered.includes(requested)) return true;
  const req = parse(requested);
  if (!req || !isLoopback(req)) return false;
  return registered.some((candidate) => {
    const reg = parse(candidate);
    return (
      reg !== null &&
      isLoopback(reg) &&
      reg.hostname === req.hostname &&
      reg.pathname === req.pathname &&
      reg.search === req.search
    );
  });
}
