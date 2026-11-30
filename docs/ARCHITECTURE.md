# Arquitectura

Clean Architecture / hexagonal. La dependencia apunta solo hacia dentro y **ESLint la hace cumplir**
(`no-restricted-imports` por capa en `eslint.config.mjs`).

```
src/
├── domain/          Reglas puras, sin I/O ni frameworks
│   ├── access/      Principal, scopes, roles/grants, patrones glob, evaluador de política
│   ├── audit/       Evento, cadena de hashes, redacción
│   ├── catalog/     Herramientas y upstreams (namespaces, riesgo)
│   ├── identity/    Usuario
│   ├── oauth/       Cliente, códigos, refresh tokens, PKCE, reglas de redirect_uri
│   ├── quota/       Reglas de token bucket y resolución de buckets
│   └── tenancy/     Tenant y cuotas
├── application/     Casos de uso + puertos (interfaces)
│   ├── ports/       Repositorios, AuditLog, RateLimiter, ToolInvoker, AccessTokenService…
│   ├── oauth/       Registro, authorize, grants de token, revocación
│   ├── auth/        Login, Bearer → Principal
│   ├── tools/       ListAuthorizedTools, InvokeTool
│   ├── catalog/     Sincronización de catálogos
│   ├── admin/       Roles, usuarios, upstreams, herramientas
│   └── audit/       Búsqueda y verificación de integridad
├── infrastructure/  Adaptadores: Postgres | memoria, Redis | memoria, jose, scrypt, SDK MCP, pino
├── presentation/    Express (OAuth, MCP, admin, health) y adaptador MCP
└── main/            Config (zod, fail-fast), raíz de composición, entrypoints
```

## Login federado (SSO OIDC)

```
Agente ─/authorize─▶ Gateway (pantalla de consentimiento) ─«SSO»─▶ StartSsoLogin
   guarda en servidor: state (hash, 1 uso) + nonce + PKCE + petición original del agente
   ▶ navegador → IdP corporativo (login) → GET /sso/callback?code&state
   ▶ CompleteSsoLogin: consume state → canjea code (Basic + PKCE) → valida ID token (JWKS, iss, aud, nonce)
       → resolveSsoUser: sub vinculado | correo verificado + dominio permitido | alta JIT | rechazo
       → grupos → roles (nunca admin) → auditoría → código del gateway → redirect_uri del agente
```

## Pipeline de `tools/call`

```
Bearer JWT ──verify(iss, aud, exp, firma)──▶ PrincipalLoader (estado ACTUAL: tenant activo, usuario activo, roles)
   ▶ InvokeTool
       1. tenant activo
       2. herramienta existe en el catálogo del tenant      (inexistente ≡ no autorizada: no se filtra el catálogo)
       3. evaluateToolAccess: scope → habilitada → deny-overrides → allow → default-deny
       4. aprobación humana si la herramienta la exige     (sin aprobación vigente para ESTOS args → solicitud + approval_required)
       5. cuotas: herramienta → usuario → tenant            (de lo específico a lo general)
       6. consumir la aprobación (approved → consumed, atómico, uso único)
       7. upstream habilitado → McpUpstreamInvoker (identidad en _meta, credencial de servicio en headers)
       8. auditoría del resultado (success | denied | rate_limited | pending | error) con args redactados
```

Los fallos se devuelven al agente como resultado MCP `isError` (con código estable), no como error JSON-RPC:
así el modelo los entiende y puede reaccionar.

## Decisiones clave

- [ADR-001](adr/001-gateway-como-authorization-server.md) — El gateway es su propio Authorization Server OAuth 2.1.
- [ADR-002](adr/002-modelo-de-autorizacion.md) — Modelo de autorización: scopes gruesos + política fina por herramienta.
- [ADR-003](adr/003-auditoria-con-cadena-de-hashes.md) — Auditoría append-only con cadena de hashes por tenant.
- [ADR-004](adr/004-mcp-stateless.md) — Endpoint MCP stateless y pool de conexiones a upstreams.
- [ADR-005](adr/005-aprobacion-humana.md) — Aprobación humana ligada a argumentos y de uso único.
- [ADR-006](adr/006-anclaje-externo-de-auditoria.md) — Checkpoints firmados de la auditoría fuera de la base.
- [ADR-007](adr/007-sso-federado-oidc.md) — Login federado OIDC por tenant (el gateway como Relying Party).
- [ADR-008](adr/008-secretos-fuera-de-la-base.md) — Credenciales como referencias a Vault/env o cifradas con llave maestra.

## Puntos de extensión

| Necesidad                                          | Dónde                                                                             |
| -------------------------------------------------- | --------------------------------------------------------------------------------- |
| Federación SAML (además de OIDC)                   | Nuevo adaptador junto a `OidcClient` + casos de uso `Start/CompleteSsoLogin`      |
| Desaprovisionar usuarios (SCIM)                    | Endpoint SCIM que cambie `User.status`; el `PrincipalLoader` ya lo respeta        |
| Secretos de upstream en Vault/KMS                  | `Upstream.headers` → resolver en `McpUpstreamInvoker`                             |
| Exportar eventos de auditoría a SIEM               | Decorador de `AuditLog` que publique en una cola tras el `append`                 |
| KMS en la nube (AWS KMS, Azure Key Vault, GCP KMS) | Implementar `SecretSealer` (cifrado envolvente) y elegirlo en `main/container.ts` |
| Otro gestor de secretos (AWS Secrets Manager…)     | Nuevo esquema en `SecretRef` + backend en `CompositeSecretResolver`               |
| Otro destino de anclaje (S3 Object Lock, Kafka…)   | Implementar `AnchorSink` y elegirlo en `main/container.ts`                        |
| Avisar a aprobadores (Slack, correo)               | Suscriptor del evento `tool.approval_requested` / puerto de notificación          |
| Otro almacenamiento / limitador                    | Implementar el puerto y elegirlo en `main/container.ts`                           |
