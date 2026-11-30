# MCP Gateway empresarial

Puerta de entrada única para que los agentes de IA usen herramientas internas vía **Model Context Protocol**.
Los agentes hablan con **un** endpoint MCP; el gateway autentica (OAuth 2.1), decide qué puede usar cada
usuario/agente, aplica límites de uso, audita cada operación en un log a prueba de manipulación y enruta la
llamada al sistema interno correcto — aislando a cada tenant.

```
 Agente (Claude, Cursor, bot…)                    ┌──────────── MCP Gateway ────────────┐        Sistemas internos
 ───────────────────────────── OAuth 2.1 + PKCE ─▶│ AuthZ server  ─  JWT ES256 (aud=mcp) │
                                                  │                                     │
 POST /mcp  (Bearer)  ───────────────────────────▶│ Principal ▶ Política ▶ Cuotas ▶ ────┼──▶ hr/mcp       (RR. HH.)
                                                  │    ▲          │          │          │──▶ finance/mcp  (Finanzas)
                                                  │    └── Auditoría (cadena de hashes) │──▶ …
                                                  └─────────────────────────────────────┘
                                                     Postgres (estado + auditoría)  Redis (rate limit)
```

## Capacidades

| Requisito                                  | Implementación                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **OAuth 2.1**                              | Authorization Server propio: solo `code` + **PKCE S256** obligatorio, sin implícito ni password; redirect_uri exacto (loopback con puerto libre, RFC 8252); **refresh tokens rotados con detección de reutilización** (revoca la familia completa); reuso de código → revocación; `iss` en la respuesta (RFC 9207); audiencia ligada al recurso (RFC 8707); registro dinámico (RFC 7591); revocación (RFC 7009); metadatos RFC 8414 y **RFC 9728** (los clientes MCP descubren solos dónde autenticarse); `client_credentials` para agentes de servicio. Access tokens JWT ES256 (`at+jwt`, RFC 9068) con JWKS publicado.            |
| **Permisos por herramienta y por usuario** | Roles con grants glob (`hr.*`, `finance.get_*`) + excepciones por usuario. **Default-deny, deny-overrides**. Los comodines **nunca** conceden herramientas de riesgo alto. `tools/list` se filtra: cada agente solo _ve_ lo que puede usar. Scopes OAuth de grano grueso (`tools:read`, `tools:call`, `audit:read`, `admin:write`) + política fina por herramienta. Los permisos se reevalúan en cada petición: quitar un rol surte efecto aunque el token siga vigente.                                                                                                                                                             |
| **Auditoría completa**                     | Cada login, emisión/rotación/revocación de token, `tools/list`, `tools/call` (permitida, denegada, limitada o fallida) y cambio administrativo. Argumentos redactados (llaves sensibles, tamaño acotado). **Cadena de hashes SHA-256 por tenant** con secuencia monótona: alterar, borrar o reordenar se detecta (`GET /admin/v1/audit/verify`). En Postgres la tabla es append-only por triggers.                                                                                                                                                                                                                                   |
| **Límites de uso**                         | Token bucket por tenant, por usuario y por herramienta (reglas glob). Redis + Lua atómico (multi-réplica) o memoria. Además: anti fuerza bruta en login y límites por IP en `/register` y `/token`.                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| **Aprobación humana (four-eyes)**          | Las herramientas con `requiresApproval` (por defecto, toda herramienta nueva de riesgo alto) no se ejecutan a la primera: se crea una solicitud ligada al **hash exacto de los argumentos**. Una persona con rol `approver`/`admin` (y scope `approvals:write`), distinta de quien la pidió, la aprueba o rechaza; el agente reintenta con los mismos argumentos y la aprobación se **consume una sola vez**. Caduca (`APPROVAL_TTL_SECONDS`). Funciona con cualquier cliente MCP: el agente recibe `approval_required` con el id de la solicitud. Esperar una aprobación no gasta cuota.                                            |
| **Anclaje externo de la auditoría**        | Checkpoints `{tenant, secuencia, hash}` firmados con la clave del gateway (JWS `audit-checkpoint+jwt`, verificables con el JWKS público). Se publican periódicamente a un destino fuera de la base (`AUDIT_ANCHOR_SINK=file\|webhook`) y se pueden verificar contra la base: detecta incluso una reescritura coherente de toda la cadena por un superusuario de BD.                                                                                                                                                                                                                                                                  |
| **SSO corporativo (OIDC)**                 | Federación por tenant con el IdP de la empresa (Entra ID, Okta, Keycloak…): el gateway es Relying Party con code + PKCE, `state` de un solo uso guardado en servidor y `nonce`; valida el ID token (firma con el JWKS del IdP, `iss`, `aud`, `exp`, `nonce`; nunca `alg: none`). Vincula por `sub` o por correo **verificado** de un dominio permitido, crea usuarios en su primer login (JIT) y **traduce grupos del IdP a roles**. El rol `admin` nunca llega desde el IdP. `enforceSso` desactiva el login con contraseña, salvo para admins (acceso de emergencia auditado). Configurable por API, con OpenID Connect Discovery. |
| **Secretos fuera de la base**              | Las credenciales de upstreams e IdP se guardan como referencia `vault:` (HashiCorp Vault KV v2), `env:` o cifradas `enc:v1:` (AES-256-GCM con llave maestra, ligadas a su tenant y campo; rotación de llave sin cortes). Se resuelven al usarlas con caché corta: rotar en Vault no requiere reiniciar. Lo heredado en claro se cifra solo al arrancar. **Aislamiento:** un admin solo puede referenciar `secret/mcp-gateway/<su-tenant>/…` o `MCPGW_SECRET_<SU_TENANT>_*`, nunca secretos de otro tenant ni del gateway. La API solo muestra el origen (`vault`/`env`/`sealed`), nunca el valor.                                    |
| **Multi-tenant**                           | Toda consulta lleva `tenantId` en la firma del repositorio. Usuarios, roles, upstreams, catálogo, cuotas y cadena de auditoría son por tenant. Un mismo upstream puede servir a varios tenants: el gateway le propaga la identidad en `_meta`. Tenants suspendibles al instante.                                                                                                                                                                                                                                                                                                                                                     |

## Probarlo

### Opción A — todo en Docker (modo producción: Postgres + Redis)

```bash
pnpm install
mkdir -p .data && pnpm keys:generate > .data/jwt.pem   # clave de firma (una vez)
pnpm -s keys:master > .data/secrets-master.key         # llave maestra de secretos (una vez)
docker compose up -d --build                           # gateway en http://localhost:7400
pnpm demo                                              # recorrido guiado de todas las capacidades
```

### Opción B — sin Docker (todo en memoria, hot reload)

```bash
pnpm dev:upstream   # terminal 1: sistemas internos demo en :7401
pnpm dev:idp        # terminal 1b: IdP OIDC demo en :7402 (para «Autorizar con el SSO»)
pnpm dev            # terminal 2: gateway en :7400 con datos demo
pnpm demo           # terminal 3
```

### Usuarios demo (contraseña `Passw0rd!`)

| Tenant   | Usuario                                               | Qué demuestra                                                                             |
| -------- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `acme`   | `alice@acme.test`                                     | Admin: API de administración y auditoría (pide scopes `audit:read admin:write`).          |
| `acme`   | `bob@acme.test`                                       | Analista RR. HH. + Finanzas, con **deny por usuario** a `hr.get_employee`.                |
| `acme`   | `carol@acme.test`                                     | Pagos: única con `finance.approve_payment` (riesgo alto, **3/min**, requiere aprobación). |
| `acme`   | `olga@acme.test`                                      | Aprobadora (rol `approver`): decide solicitudes (pide scope `approvals:write`).           |
| `acme`   | `dave@acme.test`                                      | Usuario deshabilitado: no puede iniciar sesión.                                           |
| `globex` | `eve@globex.test`, `frank@globex.test`                | Otro tenant, mismo upstream, datos distintos.                                             |
| `acme`   | `svc-reporting-bot` / `demo-service-secret-change-me` | Agente de servicio (`client_credentials`).                                                |

**SSO (IdP demo en :7402, misma contraseña):** en la pantalla de autorización escribe `acme` y pulsa
«Autorizar con el SSO de mi organización». `nina@acme.test` se crea al entrar (grupo `hr-team` → `hr-analyst`);
`olga@acme.test` se vincula a su cuenta existente; `pedro@acme.test` (correo sin verificar) y
`mallory@contractor.test` (dominio ajeno) son rechazados por el gateway aunque el IdP los autentique.

### Conectar un cliente MCP real

```bash
# MCP Inspector: abre la UI, elige "Streamable HTTP", URL http://localhost:7400/mcp y usa el flujo OAuth.
npx @modelcontextprotocol/inspector

# Claude Code
claude mcp add --transport http mcp-gateway http://localhost:7400/mcp
```

El cliente recibe un 401 con `resource_metadata`, descubre el Authorization Server, se registra solo y abre
el login en el navegador.

## API

| Endpoint                                                                         | Descripción                                                                         |
| -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `POST /mcp`                                                                      | Endpoint MCP (Streamable HTTP, stateless). Requiere `Authorization: Bearer`.        |
| `GET /.well-known/oauth-protected-resource[/mcp]`                                | Metadatos del recurso (RFC 9728).                                                   |
| `GET /.well-known/oauth-authorization-server`                                    | Metadatos del AS (RFC 8414).                                                        |
| `GET /.well-known/jwks.json`                                                     | Clave pública para validar tokens.                                                  |
| `GET/POST /authorize`, `POST /token`, `POST /register`, `POST /revoke`           | OAuth 2.1.                                                                          |
| `GET /admin/v1/me`                                                               | Identidad efectiva del token.                                                       |
| `GET /admin/v1/audit?action=&outcome=&actor=&resource=&from=&to=&before=&limit=` | Búsqueda en auditoría (`audit:read`).                                               |
| `GET /admin/v1/audit/verify`                                                     | Verifica la integridad de toda la cadena del tenant.                                |
| `POST /admin/v1/audit/checkpoints`                                               | Emite un checkpoint firmado del estado actual de la cadena (`audit:read`).          |
| `POST /admin/v1/audit/checkpoints/verify` `{ jws }`                              | Comprueba un checkpoint guardado externamente contra la base.                       |
| `GET /admin/v1/approvals?status=`, `GET /admin/v1/approvals/:id`                 | Bandeja de aprobaciones (`approver`/`admin` + `approvals:write`).                   |
| `POST /admin/v1/approvals/:id/decision` `{ decision: approve\|reject, note? }`   | Decide una solicitud (nunca la propia).                                             |
| `GET/PUT/DELETE /admin/v1/identity-provider`                                     | IdP OIDC del tenant (secreto nunca devuelto; discovery si se omiten endpoints).     |
| `GET /admin/v1/roles`, `PUT /admin/v1/roles/:name`                               | Roles y grants (`admin:write`).                                                     |
| `GET /admin/v1/users`, `PUT /admin/v1/users/:id/access`                          | Roles y excepciones por usuario.                                                    |
| `PATCH /admin/v1/upstreams/:id` `{ headers?, url?, enabled?, … }`                | Rotar credenciales (valor → se cifra; o referencia `vault:`/`env:`).                |
| `GET/POST /admin/v1/upstreams`, `POST /admin/v1/upstreams/:id/sync`              | Sistemas internos y descubrimiento de herramientas.                                 |
| `GET /admin/v1/tools`, `PATCH /admin/v1/tools/:name`                             | Habilitar/deshabilitar, clasificar riesgo y exigir aprobación (`requiresApproval`). |
| `GET /healthz`, `GET /readyz`                                                    | Liveness / readiness (Postgres, Redis).                                             |

La API de administración exige **rol `admin` en el tenant y** el scope correspondiente en el token:
un agente que actúa en nombre de un admin no hereda poderes de admin salvo delegación explícita.

```bash
# ejemplo: token de admin y consulta de denegaciones recientes
TOKEN=$(pnpm exec tsx -e "import('./scripts/lib/agent-client.ts').then(async m => console.log((await m.loginAsUser('http://localhost:7400/mcp',{tenant:'acme',email:'alice@acme.test',password:'Passw0rd!',scope:'audit:read admin:write'})).tokens.access_token))")
curl -s -H "Authorization: Bearer $TOKEN" 'localhost:7400/admin/v1/audit?outcome=denied&limit=5' | jq
```

## Desarrollo

```bash
pnpm check          # typecheck + lint (incluye fronteras de arquitectura) + prettier + tests
pnpm test:coverage  # umbrales: 80% líneas/funciones, 70% ramas
pnpm test:pg        # adaptadores Postgres contra una base real (por defecto mcp_gateway_test del compose)
pnpm db:migrate     # migraciones contra DATABASE_URL (también se aplican al arrancar)
```

Configuración: ver [`.env.example`](.env.example). Arquitectura y decisiones: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) y [`docs/adr/`](docs/adr).
