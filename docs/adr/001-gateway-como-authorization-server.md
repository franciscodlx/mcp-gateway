# ADR-001 — El gateway es su propio Authorization Server OAuth 2.1

**Estado:** aceptada

## Contexto

La especificación de autorización de MCP define al servidor MCP como _Resource Server_ OAuth 2.1 y espera
que los clientes descubran el Authorization Server (RFC 9728 → RFC 8414), se registren dinámicamente (RFC 7591)
y usen authorization code + PKCE. Muchos IdP corporativos no soportan registro dinámico ni `resource` (RFC 8707).

## Decisión

El gateway implementa ambos roles (AS + RS) con un perfil estricto de OAuth 2.1:
solo `code`+S256, redirect_uri exacto, refresh tokens rotados con detección de reuso, `iss` en la respuesta,
tokens con audiencia ligada a `<base>/mcp`, JWT ES256 de vida corta. El login de usuario queda detrás de
`AuthenticateUser`, que es el punto para federar con el IdP corporativo.

## Consecuencias

- Funciona con cualquier cliente MCP estándar sin configuración manual.
- Control total del ciclo de vida de los tokens y de su auditoría.
  − El gateway es infraestructura de seguridad crítica: requiere gestión de claves (`JWT_PRIVATE_KEY_FILE`) y rotación.
