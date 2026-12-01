# MCP Gateway empresarial

Puerta de entrada única para que los agentes de IA (Claude, Cursor, bots internos…) usen las herramientas
internas de una empresa vía **Model Context Protocol (MCP)**. Los agentes hablan con **un solo endpoint**; el
gateway autentica (OAuth 2.1 / SSO), decide qué puede usar cada persona, pide aprobación humana para lo
delicado, limita el uso, audita todo en un registro a prueba de manipulación y enruta la llamada al sistema
interno correcto, con cada empresa (tenant) aislada de las demás.

```
 Agente MCP                                   ┌────────────────── MCP Gateway ──────────────────┐     Sistemas internos
 (Claude, Inspector, bot)                     │                                                 │     (servidores MCP)
   │  1. descubre y hace login (OAuth 2.1) ──▶│ Authorization Server ◀──SSO──▶ IdP corporativo  │
   │                                          │                                                 │
   │  2. POST /mcp  (Bearer token) ──────────▶│ identidad ▶ permisos ▶ aprobación ▶ cuotas ▶ ───┼──▶ hr/mcp
   │                                          │                 │                               │──▶ finance/mcp
   │  ◀── resultado / error explicativo ──────│            auditoría (cadena de hashes) ────────┼──▶ …
                                              └──────┬──────────────┬──────────────┬────────────┘
                                                  Postgres         Redis          Vault
                                              (estado+auditoría) (límites)   (credenciales)
```

**Stack:** Node.js 22 · TypeScript estricto · Express 5 · SDK oficial de MCP · PostgreSQL · Redis · HashiCorp
Vault · `jose` (JWT/JWS) · Vitest. Arquitectura limpia (hexagonal) con fronteras verificadas por ESLint.

---

## Índice

1. [Inicio rápido (5 minutos)](#1-inicio-rápido-5-minutos)
2. [Requisitos](#2-requisitos)
3. [Instalación paso a paso](#3-instalación-paso-a-paso)
4. [Cómo probarlo](#4-cómo-probarlo)
5. [Cómo funciona](#5-cómo-funciona)
6. [Configuración](#6-configuración)
7. [Administración (API)](#7-administración-api)
8. [Conectar tus propios sistemas internos](#8-conectar-tus-propios-sistemas-internos)
9. [Tests y calidad](#9-tests-y-calidad)
10. [Estructura del proyecto](#10-estructura-del-proyecto)
11. [Operación](#11-operación)
12. [Solución de problemas](#12-solución-de-problemas)
13. [Documentación de diseño](#13-documentación-de-diseño)

---

## 1. Inicio rápido (5 minutos)

```bash
git clone <url-del-repo> mcp-gateway && cd mcp-gateway
corepack enable            # activa la versión de pnpm fijada en package.json
pnpm install
pnpm bootstrap             # genera llaves locales en .data/ y crea .env (no pisa nada existente)
docker compose up -d --build
pnpm demo                  # recorrido guiado de todas las capacidades
```

Cuando `docker compose ps` muestre todo `healthy`, el gateway está en **http://localhost:7400** y el
endpoint MCP en **http://localhost:7400/mcp**. Usuarios de prueba: [sección 4.4](#44-usuarios-demo).

---

## 2. Requisitos

| Herramienta    | Versión       | Para qué                                                         |
| -------------- | ------------- | ---------------------------------------------------------------- |
| Node.js        | **≥ 22.12**   | Ejecutar el gateway, scripts y tests                             |
| pnpm           | 12 (corepack) | Gestor de paquetes (`corepack enable` instala la versión exacta) |
| Docker Compose | v2+           | Entorno completo: Postgres, Redis, Vault, IdP y upstream demo    |
| `curl`, `jq`   | opcional      | Probar la API de administración desde la terminal                |

Puertos que usa en tu máquina (todos configurables):

| Puerto | Servicio                          | Expuesto en Docker        |
| ------ | --------------------------------- | ------------------------- |
| 7400   | **Gateway** (OAuth + MCP + admin) | sí                        |
| 7401   | Servidor MCP interno de demo      | no (solo red interna)     |
| 7402   | IdP OIDC de demo (SSO)            | sí (lo abre el navegador) |
| 7432   | PostgreSQL                        | sí (127.0.0.1)            |
| 7820   | Vault (modo dev)                  | sí (127.0.0.1)            |

---

## 3. Instalación paso a paso

### 3.1 Preparar el entorno local

```bash
pnpm install
pnpm bootstrap
```

`pnpm bootstrap` es idempotente y crea solo lo que falta:

| Archivo                    | Qué es                                                                      |
| -------------------------- | --------------------------------------------------------------------------- |
| `.data/jwt.pem`            | Clave privada ES256: firma los access tokens y los checkpoints de auditoría |
| `.data/secrets-master.key` | Llave AES-256: cifra las credenciales guardadas en la base                  |
| `.env`                     | Copia de `.env.example` para el modo sin Docker                             |

> `.data/` y `.env` están en `.gitignore`: nunca los subas al repositorio. Para regenerarlos por separado:
> `pnpm keys:generate > .data/jwt.pem` y `pnpm --silent keys:master > .data/secrets-master.key`.

### 3.2 Opción A: Docker (recomendada, igual que producción)

```bash
docker compose up -d --build
docker compose ps          # espera a que todo diga "healthy" (vault-init termina en "Exited (0)": es normal)
curl localhost:7400/readyz # {"status":"ready","checks":[postgres, redis y vault: ok]}
```

Levanta el **gateway** (con `NODE_ENV=production`), **Postgres**, **Redis**, **Vault** (modo dev), un
**IdP OIDC** de demo y un **servidor MCP interno** de demo (RR. HH. y Finanzas). En el primer arranque el
gateway aplica las migraciones, siembra los datos demo, cifra las credenciales y descubre las herramientas.

### 3.3 Opción B: sin Docker (todo en memoria, recarga en caliente)

Ideal para desarrollar. Los datos se pierden al reiniciar.

```bash
pnpm dev:upstream   # terminal 1: sistemas internos demo en :7401
pnpm dev:idp        # terminal 2: IdP OIDC demo en :7402 (solo si quieres probar SSO)
pnpm dev            # terminal 3: gateway en :7400 con datos demo
pnpm demo           # terminal 4: recorrido guiado
```

> Arranca el upstream **antes** que el gateway: al iniciar, el gateway descubre sus herramientas. Si lo
> levantas después, reinicia `pnpm dev`.

---

## 4. Cómo probarlo

### 4.1 Recorrido guiado: `pnpm demo`

Un agente real (OAuth + MCP) recorre todas las capacidades contra la instancia levantada. Las ✔ son
operaciones permitidas; las ✘ son **bloqueos intencionales** (es lo que el gateway debe hacer).

| Paso | Qué demuestra                                                                                         |
| ---- | ----------------------------------------------------------------------------------------------------- |
| 1    | Descubrimiento OAuth automático (RFC 9728 → RFC 8414)                                                 |
| 2    | Registro dinámico + PKCE; cada usuario ve solo sus herramientas; excepción por usuario; riesgo alto   |
| 3    | Aprobación humana: Carol pide pagar, Olga aprueba, Carol ejecuta una sola vez; cuotas por herramienta |
| 4    | Multi-tenant: otra empresa, mismo sistema interno, datos distintos                                    |
| 5    | Agente de servicio sin usuario (`client_credentials`)                                                 |
| 6    | Rotación de refresh tokens y revocación de la sesión al detectar reutilización                        |
| 7    | Auditoría: integridad de la cadena y checkpoint firmado verificable                                   |
| 8    | SSO corporativo: alta automática, grupos → roles, rechazo por correo sin verificar o dominio ajeno    |
| 9    | Secretos: credencial leída desde Vault; intentos de leer secretos ajenos rechazados                   |

Contra otra URL: `GATEWAY_URL=https://gateway.midominio.com pnpm demo`.

### 4.2 Con un cliente MCP en el navegador: MCP Inspector

```bash
npx @modelcontextprotocol/inspector
```

1. En la página que se abre: **Transport Type** = `Streamable HTTP`, **URL** = `http://localhost:7400/mcp`.
2. **Connect**: se abre la pantalla de login del gateway.
3. Entra con contraseña (organización `acme`, `bob@acme.test`, `Passw0rd!`) **o** escribe `acme` y pulsa
   **«Autorizar con el SSO de mi organización»** (en el IdP: `nina@acme.test`, `Passw0rd!`).
4. **Tools → List Tools**: verás solo lo que ese usuario puede usar. Ejecuta una, por ejemplo
   `hr.search_employees` con `{"query": "Ana"}`.

Prueba con distintos usuarios para ver cómo cambia el catálogo (sección 4.4).

### 4.3 Con un agente real: Claude Code

```bash
claude mcp add --transport http mcp-gateway http://localhost:7400/mcp
```

Dentro de Claude Code ejecuta `/mcp`, elige `mcp-gateway`, autentícate en el navegador y pide, por ejemplo,
_«busca empleados de ingeniería»_, o como Carol _«aprueba el pago de la factura INV-2026-002»_ (verás la
solicitud de aprobación).

### 4.4 Usuarios demo

Contraseña para todos: **`Passw0rd!`**

| Tenant   | Usuario             | Rol / qué demuestra                                                                      |
| -------- | ------------------- | ---------------------------------------------------------------------------------------- |
| `acme`   | `alice@acme.test`   | **Admin**: API de administración y auditoría                                             |
| `acme`   | `bob@acme.test`     | Analista RR. HH. + Finanzas, con **bloqueo personal** de `hr.get_employee`               |
| `acme`   | `carol@acme.test`   | Pagos: única con `finance.approve_payment` (riesgo alto, 3/min, **requiere aprobación**) |
| `acme`   | `olga@acme.test`    | **Aprobadora**: decide las solicitudes de aprobación                                     |
| `acme`   | `dave@acme.test`    | Usuario deshabilitado: no puede entrar                                                   |
| `globex` | `eve@globex.test`   | Admin de otra empresa                                                                    |
| `globex` | `frank@globex.test` | Lector de otra empresa: mismo sistema interno, datos distintos                           |

**Agente de servicio:** `client_id=svc-reporting-bot`, `client_secret=demo-service-secret-change-me` (tenant `acme`).

**SSO (IdP demo en :7402, misma contraseña):**

| Usuario del IdP           | Resultado                                                            |
| ------------------------- | -------------------------------------------------------------------- |
| `nina@acme.test`          | Se crea en su primer login; grupo `hr-team` → rol `hr-analyst`       |
| `olga@acme.test`          | Se vincula a su cuenta existente; grupo `approvers` → rol `approver` |
| `alice@acme.test`         | Se vincula; conserva `admin` (el IdP nunca concede ni quita `admin`) |
| `pedro@acme.test`         | **Rechazado**: correo sin verificar en el IdP                        |
| `mallory@contractor.test` | **Rechazado**: dominio no permitido para `acme`                      |

### 4.5 Desde la terminal (curl)

`pnpm auth:token` hace el flujo OAuth completo e imprime un access token:

```bash
TOKEN=$(pnpm --silent auth:token acme alice@acme.test "audit:read admin:write")
curl -s -H "Authorization: Bearer $TOKEN" localhost:7400/admin/v1/me | jq
curl -s -H "Authorization: Bearer $TOKEN" 'localhost:7400/admin/v1/audit?outcome=denied&limit=5' | jq
```

Para entrar por SSO: `VIA=sso pnpm --silent auth:token acme nina@acme.test`. Más ejemplos en la
[sección 7](#7-administración-api).

---

## 5. Cómo funciona

### 5.1 Conexión y login de un agente (OAuth 2.1)

1. El agente llama a `POST /mcp` sin token y recibe **401** con `WWW-Authenticate: Bearer resource_metadata=…`.
2. Lee los metadatos del recurso (RFC 9728) y del servidor de autorización (RFC 8414).
3. Se **registra solo** (`POST /register`, RFC 7591) y abre `/authorize` en el navegador con **PKCE S256**.
4. La persona inicia sesión (contraseña o SSO) y autoriza los permisos (scopes) pedidos.
5. El agente canjea el código en `/token` y recibe un **access token JWT ES256** de 10 minutos, válido solo
   para este gateway (RFC 8707), y un refresh token que **rota en cada uso**: reutilizar uno viejo revoca toda
   la sesión.

Los agentes sin usuario (bots, procesos batch) usan `client_credentials` con un cliente creado por el admin.

### 5.2 Qué pasa en cada llamada a una herramienta

```
POST /mcp  tools/call "finance.approve_payment" {invoiceId: "INV-1"}
  1. Token válido (firma, emisor, audiencia, expiración)
  2. Estado ACTUAL del usuario y del tenant (si se le quitó un rol hace 1 s, ya no puede)
  3. ¿Existe la herramienta en el catálogo de su tenant?
  4. Política: scope tools:call → herramienta habilitada → algún "deny" aplicable gana → algún "allow" → si no, denegado
  5. ¿Requiere aprobación humana? Sin aprobación vigente para ESTOS argumentos → crea solicitud y responde approval_required
  6. Cuotas: herramienta → usuario → tenant
  7. Consume la aprobación (una sola vez) e invoca el sistema interno con la identidad en _meta
  8. Audita el resultado: success | denied | rate_limited | pending | error
```

Los errores vuelven al agente como resultado MCP con un código estable (`[forbidden]`, `[rate_limited]`,
`[approval_required]`…), así el modelo entiende qué pasó y puede explicárselo al usuario.

### 5.3 Permisos

- **Scopes OAuth** (grano grueso: lo que el usuario delega en el agente): `tools:read`, `tools:call`,
  `audit:read`, `admin:write`, `approvals:write`.
- **Roles** con reglas por patrón (`hr.*`, `finance.get_*`) o por nombre exacto; cada regla es `allow` o `deny`.
- **Excepciones por usuario** que se suman a sus roles (Bob tiene `deny hr.get_employee`).
- **Todo se niega por defecto**, **un `deny` siempre gana**, y **los comodines nunca conceden herramientas de
  riesgo alto**: esas se otorgan por nombre exacto.
- Las APIs de administración exigen **rol en el tenant y scope en el token**: un agente que actúa en nombre de
  un admin no obtiene poderes de admin salvo que el usuario se los delegue explícitamente.

### 5.4 Aprobación humana (four-eyes)

Las herramientas con `requiresApproval` no se ejecutan a la primera. El agente recibe `approval_required` con
el id de la solicitud; una persona con rol `approver` o `admin`, **distinta de quien la pidió**, la aprueba o
rechaza en `/admin/v1/approvals`; el agente reintenta **con los mismos argumentos** y se ejecuta una sola vez.
La aprobación queda ligada al hash de los argumentos (aprobar INV-1 no autoriza INV-2) y caduca
(`APPROVAL_TTL_SECONDS`). Esperar una aprobación no gasta cuota. Toda herramienta nueva de riesgo alto entra
deshabilitada y con aprobación obligatoria.

### 5.5 Límites de uso

Token bucket por **tenant**, por **usuario** y por **herramienta** (reglas por patrón, definidas en cada
tenant). Con Redis el límite es global entre réplicas. Además hay un freno anti fuerza bruta en el login (por
IP y por cuenta) y límites por IP en `/register`, `/token` y `/sso/callback`.

### 5.6 Auditoría

Se registra cada login, cada token emitido, rotado o revocado, cada listado y llamada a herramientas
(permitida, denegada, limitada, pendiente o fallida), cada aprobación y cada cambio administrativo. Los
argumentos sensibles se ocultan.

- **Cadena de hashes por tenant:** cada evento incluye el hash del anterior; alterar, borrar o reordenar
  cualquier evento se detecta (`GET /admin/v1/audit/verify`). En Postgres la tabla rechaza `UPDATE`/`DELETE`.
- **Anclaje externo:** el gateway firma periódicamente checkpoints `{tenant, secuencia, hash}` y los envía
  fuera de la base (archivo o webhook a un SIEM). Así se detecta incluso a alguien con control total de la
  base que reescriba toda la cadena de forma coherente. Cualquiera puede verificarlos con la clave pública
  (JWKS).

### 5.7 SSO corporativo (OIDC)

Cada tenant puede conectar su IdP (Entra ID, Okta, Keycloak, Google Workspace…). El gateway valida el ID token
(firma, emisor, audiencia, expiración y `nonce`), vincula por identificador del IdP o por correo **verificado**
de un dominio permitido, crea usuarios en su primer login y **traduce grupos del IdP a roles**. Con
`enforceSso` se desactiva la contraseña para todos salvo los admins (acceso de emergencia, auditado).

### 5.8 Credenciales y secretos

Las credenciales hacia los sistemas internos y el secreto del IdP **nunca se guardan en claro**:

| Formato guardado                                     | Significado                                                         |
| ---------------------------------------------------- | ------------------------------------------------------------------- |
| `vault:secret/mcp-gateway/<tenantId>/<ruta>#<campo>` | Se lee de HashiCorp Vault (KV v2) al usarla                         |
| `env:MCPGW_SECRET_<TENANT>_<NOMBRE>`                 | Se lee de una variable de entorno del gateway                       |
| `enc:v1:…`                                           | Cifrada con la llave maestra (AES-256-GCM), ligada a tenant y campo |

Si un admin envía un valor en claro, el gateway lo cifra. Cada tenant solo puede referenciar **sus** secretos:
ni los de otro tenant ni las variables del propio gateway. La API muestra de dónde viene cada secreto (`vault`,
`env`, `sealed`), nunca su valor.

### 5.9 Multi-tenant

Usuarios, roles, catálogo, cuotas, aprobaciones, IdP, secretos y cadena de auditoría son por tenant; toda
consulta a la base lleva el tenant en su firma. Un mismo sistema interno puede servir a varios tenants: el
gateway le envía la identidad del usuario en cada llamada y el sistema filtra sus datos.

---

## 6. Configuración

Toda la configuración son variables de entorno, validadas al arrancar: si algo es inválido, el gateway **no
arranca** y dice qué falta. Referencia comentada en [`.env.example`](.env.example).

### Servidor

| Variable                   | Por defecto             | Descripción                                                                            |
| -------------------------- | ----------------------- | -------------------------------------------------------------------------------------- |
| `NODE_ENV`                 | `development`           | `production` exige Postgres, Redis y clave de firma                                    |
| `PORT` / `HOST`            | `7400` / `0.0.0.0`      | Dónde escucha                                                                          |
| `PUBLIC_BASE_URL`          | `http://localhost:7400` | URL pública: emisor OAuth y base del recurso MCP. **Debe ser la que ven los clientes** |
| `TRUST_PROXY`              | `false`                 | `true` detrás de un balanceador (para leer la IP real)                                 |
| `CORS_ALLOWED_ORIGINS`     | `*`                     | Orígenes de navegador admitidos en las APIs (`*` es seguro: Bearer, sin cookies)       |
| `LOG_LEVEL` / `LOG_PRETTY` | `info` / `false`        | Logs en JSON (o legibles en desarrollo)                                                |

### Almacenamiento y límites

| Variable               | Por defecto | Descripción                                             |
| ---------------------- | ----------- | ------------------------------------------------------- |
| `STORAGE_DRIVER`       | `memory`    | `memory` o `postgres`                                   |
| `DATABASE_URL`         | —           | Requerida con `postgres`                                |
| `RATE_LIMIT_DRIVER`    | `memory`    | `memory` o `redis` (obligatorio con más de una réplica) |
| `REDIS_URL`            | —           | Requerida con `redis`                                   |
| `LOGIN_ATTEMPTS_BURST` | `20`        | Intentos de login en ráfaga por IP y por cuenta         |

### Tokens y OAuth

| Variable                                   | Por defecto      | Descripción                                                         |
| ------------------------------------------ | ---------------- | ------------------------------------------------------------------- |
| `JWT_PRIVATE_KEY_FILE` / `JWT_PRIVATE_KEY` | —                | Clave ES256 (PKCS#8). Sin ella se usa una efímera (solo desarrollo) |
| `ACCESS_TOKEN_TTL_SECONDS`                 | `600`            | Vida del access token                                               |
| `REFRESH_TOKEN_TTL_SECONDS`                | `2592000` (30 d) | Vida de la sesión                                                   |
| `AUTH_CODE_TTL_SECONDS`                    | `60`             | Vida del código de autorización                                     |
| `ALLOW_DYNAMIC_CLIENT_REGISTRATION`        | `true`           | Registro automático de clientes MCP                                 |

### Secretos

| Variable                                              | Por defecto               | Descripción                                            |
| ----------------------------------------------------- | ------------------------- | ------------------------------------------------------ |
| `SECRETS_MASTER_KEY_FILE` / `SECRETS_MASTER_KEY`      | —                         | Llave AES-256 en base64 (`pnpm --silent keys:master`)  |
| `SECRETS_PREVIOUS_MASTER_KEYS`                        | —                         | Llaves anteriores (separadas por coma): solo descifran |
| `SECRETS_ALLOW_PLAINTEXT`                             | `true` dev / `false` prod | Admitir credenciales heredadas en claro                |
| `SECRETS_CACHE_TTL_SECONDS`                           | `60`                      | Caché de los valores leídos de Vault                   |
| `VAULT_ADDR`, `VAULT_TOKEN(_FILE)`, `VAULT_NAMESPACE` | —                         | Conexión a Vault para las referencias `vault:`         |
| `VAULT_TENANT_ROOT`                                   | `secret/mcp-gateway`      | Cada tenant solo puede leer `<raíz>/<tenantId>/…`      |

### Aprobaciones y auditoría

| Variable                              | Por defecto                   | Descripción                             |
| ------------------------------------- | ----------------------------- | --------------------------------------- |
| `APPROVAL_TTL_SECONDS`                | `900`                         | Vigencia de una solicitud de aprobación |
| `AUDIT_ANCHOR_SINK`                   | `none`                        | `none`, `file` o `webhook`              |
| `AUDIT_ANCHOR_FILE`                   | `./.data/audit-anchors.jsonl` | Destino con `file`                      |
| `AUDIT_ANCHOR_WEBHOOK_URL` / `_TOKEN` | —                             | Colector (SIEM) con `webhook`           |
| `AUDIT_ANCHOR_INTERVAL_SECONDS`       | `300`                         | Cada cuánto se publican los checkpoints |

### Datos de demostración

| Variable                                 | Por defecto             | Descripción                                                                       |
| ---------------------------------------- | ----------------------- | --------------------------------------------------------------------------------- |
| `SEED_DEMO`                              | `false`                 | Crea tenants, usuarios, roles, upstreams e IdP de ejemplo (aditivo: no pisa nada) |
| `DEMO_UPSTREAM_URL`                      | `http://localhost:7401` | Servidor MCP interno de demo                                                      |
| `DEMO_IDP_URL` / `DEMO_IDP_INTERNAL_URL` | `http://localhost:7402` | IdP demo: URL pública y, opcionalmente, URL interna de back-channel               |

### Lista de verificación para producción

- [ ] `NODE_ENV=production`, `STORAGE_DRIVER=postgres`, `RATE_LIMIT_DRIVER=redis`.
- [ ] `PUBLIC_BASE_URL` con **https** y el dominio real; `TRUST_PROXY=true` detrás de un balanceador.
- [ ] Clave de firma y llave maestra montadas como secretos (no como variables de entorno en claro).
- [ ] Credenciales de upstreams como referencias `vault:`; token de Vault renovado por un agente o sidecar.
- [ ] `AUDIT_ANCHOR_SINK=webhook` hacia un sistema **independiente** de la base (SIEM, bucket con object lock).
- [ ] `SEED_DEMO=false`, sin IdP ni upstream de demo; configura el IdP de tu empresa (sección 7.4).
- [ ] `CORS_ALLOWED_ORIGINS` con la lista de clientes web, si quieres restringirlos.

---

## 7. Administración (API)

Base: `/admin/v1`. Todas las rutas exigen `Authorization: Bearer <token>` con el **rol** y el **scope**
indicados, y actúan solo sobre el tenant del token.

```bash
TOKEN=$(pnpm --silent auth:token acme alice@acme.test "audit:read admin:write")
H="Authorization: Bearer $TOKEN"
```

### 7.1 Referencia

| Método y ruta                                                           | Requiere                           | Para qué                                                |
| ----------------------------------------------------------------------- | ---------------------------------- | ------------------------------------------------------- |
| `GET /me`                                                               | token                              | Identidad efectiva del token                            |
| `GET /roles` · `PUT /roles/:name`                                       | admin + `admin:write`              | Roles y sus reglas                                      |
| `GET /users` · `PUT /users/:id/access`                                  | admin + `admin:write`              | Roles y excepciones por usuario                         |
| `GET /upstreams` · `POST /upstreams`                                    | admin + `admin:write`              | Sistemas internos (registrar descubre sus herramientas) |
| `PATCH /upstreams/:id` · `POST /upstreams/:id/sync`                     | admin + `admin:write`              | Rotar credenciales / redescubrir herramientas           |
| `GET /tools` · `PATCH /tools/:name`                                     | admin + `admin:write`              | Habilitar, clasificar riesgo, exigir aprobación         |
| `GET/PUT/DELETE /identity-provider`                                     | admin + `admin:write`              | IdP OIDC del tenant                                     |
| `GET /audit?action=&outcome=&actor=&resource=&from=&to=&before=&limit=` | admin + `audit:read`               | Buscar en la auditoría                                  |
| `GET /audit/verify`                                                     | admin + `audit:read`               | Verificar la integridad de toda la cadena               |
| `POST /audit/checkpoints` · `POST /audit/checkpoints/verify`            | admin + `audit:read`               | Emitir / verificar un checkpoint firmado                |
| `GET /approvals?status=` · `GET /approvals/:id`                         | approver/admin + `approvals:write` | Bandeja de aprobaciones                                 |
| `POST /approvals/:id/decision`                                          | approver/admin + `approvals:write` | Aprobar o rechazar (nunca la propia)                    |

Endpoints públicos: `POST /mcp`, `/.well-known/oauth-protected-resource`,
`/.well-known/oauth-authorization-server`, `/.well-known/jwks.json`, `/authorize`, `/token`, `/register`,
`/revoke`, `/sso/callback`, `/healthz` y `/readyz`.

### 7.2 Roles y permisos

```bash
# Crear o reemplazar un rol
curl -s -X PUT localhost:7400/admin/v1/roles/auditor-finanzas -H "$H" -H 'content-type: application/json' \
  -d '{"description":"Solo lectura de facturas","grants":[{"pattern":"finance.get_*","effect":"allow"}]}'

# Asignar roles y excepciones a un usuario (surte efecto de inmediato, aunque tenga un token vigente)
curl -s -X PUT localhost:7400/admin/v1/users/usr_bob/access -H "$H" -H 'content-type: application/json' \
  -d '{"roles":["hr-analyst","finance-analyst"],"grants":[{"pattern":"hr.get_employee","effect":"deny"}]}'
```

### 7.3 Herramientas

```bash
# Habilitar una herramienta de riesgo alto exigiendo aprobación humana
curl -s -X PATCH localhost:7400/admin/v1/tools/finance.approve_payment -H "$H" -H 'content-type: application/json' \
  -d '{"enabled":true,"requiresApproval":true}'
```

### 7.4 Conectar el IdP de tu empresa

```bash
curl -s -X PUT localhost:7400/admin/v1/identity-provider -H "$H" -H 'content-type: application/json' -d '{
  "displayName": "Okta Acme",
  "issuer": "https://acme.okta.com",
  "clientId": "0oa...",
  "clientSecret": "vault:secret/mcp-gateway/tnt_acme/okta#client_secret",
  "allowedEmailDomains": ["acme.com"],
  "roleMappings": { "GW-RRHH": ["hr-analyst"], "GW-Aprobadores": ["approver"] },
  "jitProvisioning": true,
  "syncRoles": true,
  "enforceSso": false
}'
```

En el IdP, registra como redirect URI **`<PUBLIC_BASE_URL>/sso/callback`** y habilita los scopes
`openid email profile` y el claim de grupos (`groupsClaim`, por defecto `groups`). Si solo indicas `issuer`, los
endpoints se obtienen por OpenID Connect Discovery.

### 7.5 Aprobaciones

```bash
OLGA=$(pnpm --silent auth:token acme olga@acme.test "approvals:write")
curl -s "localhost:7400/admin/v1/approvals?status=pending" -H "Authorization: Bearer $OLGA" | jq
curl -s -X POST localhost:7400/admin/v1/approvals/<id>/decision -H "Authorization: Bearer $OLGA" \
  -H 'content-type: application/json' -d '{"decision":"approve","note":"Factura verificada"}'
```

### 7.6 Auditoría

```bash
curl -s "localhost:7400/admin/v1/audit?outcome=denied&limit=10" -H "$H" | jq   # denegaciones recientes
curl -s localhost:7400/admin/v1/audit/verify -H "$H"                           # {"valid":true,...}

# Checkpoint firmado: guárdalo fuera (SIEM) y verifícalo cuando quieras
JWS=$(curl -s -X POST localhost:7400/admin/v1/audit/checkpoints -H "$H" | jq -r .jws)
curl -s -X POST localhost:7400/admin/v1/audit/checkpoints/verify -H "$H" -H 'content-type: application/json' \
  -d "{\"jws\":\"$JWS\"}"
```

---

## 8. Conectar tus propios sistemas internos

Cualquier **servidor MCP con transporte Streamable HTTP** puede ir detrás del gateway. Los agentes nunca lo ven
directamente: solo el gateway, con una credencial de servicio.

**1. Regístralo** (sus herramientas se descubren al instante):

```bash
curl -s -X POST localhost:7400/admin/v1/upstreams -H "$H" -H 'content-type: application/json' -d '{
  "namespace": "tesoreria",
  "displayName": "Tesorería",
  "url": "http://tesoreria.interno:8080/mcp",
  "headers": { "x-api-key": "vault:secret/mcp-gateway/tnt_acme/tesoreria#api_key" },
  "defaultRiskLevel": "medium",
  "riskOverrides": { "approve_payment": "high", "list_accounts": "low" }
}'
```

- Sus herramientas se publican con prefijo: `tesoreria.approve_payment`.
- Las de riesgo `high` entran **deshabilitadas y con aprobación obligatoria**: habilítalas tras revisarlas (7.3).
- Concede acceso con un rol. `tesoreria.*` no concede las de riesgo alto: esas van por nombre exacto.

**2. Lee la identidad del usuario** en tu servidor. Cada llamada trae en `params._meta`:

```json
{
  "io.mcp-gateway/identity": {
    "tenantId": "tnt_acme",
    "subject": "usr_carol",
    "subjectKind": "user",
    "displayName": "Carol",
    "clientId": "mcp_…",
    "requestId": "…"
  }
}
```

Úsala para filtrar datos por tenant o usuario y para tu propia auditoría. Valida siempre la credencial de
servicio (el header configurado) para aceptar solo llamadas del gateway. Ejemplo completo en
[`demo/upstream/app.ts`](demo/upstream/app.ts).

---

## 9. Tests y calidad

```bash
pnpm check           # TODO junto: typecheck + lint (incluye fronteras de arquitectura) + formato + tests
pnpm test            # unitarios + end-to-end (en memoria, unos segundos, sin Docker)
pnpm test:watch      # modo observación
pnpm test:coverage   # con cobertura (umbrales: 80 % líneas y funciones, 70 % ramas)
pnpm test:pg         # adaptadores contra PostgreSQL real (requiere `docker compose up`)
```

| Suite                                  | Qué cubre                                                                                           |
| -------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `test/unit/domain`                     | Reglas puras: permisos, PKCE, cuotas, cadena de hashes, aprobaciones, SSO, referencias de secretos  |
| `test/unit/application`                | Casos de uso con adaptadores en memoria: invocación, tokens, login, aprobaciones, anclaje, secretos |
| `test/unit/infrastructure`             | Adaptadores: JWT, cliente OIDC (nonce, audiencia, firma ajena, `alg: none`), CORS, Vault            |
| `test/integration/gateway.e2e.test.ts` | Todo el sistema por HTTP real: gateway + upstream + IdP demo, flujos OAuth y SSO de punta a punta   |
| `test/integration/postgres.test.ts`    | Migraciones y repositorios contra Postgres real (crea y recrea la base `mcp_gateway_test`)          |

> `pnpm check` corre en memoria: si tocas migraciones o repositorios `Pg*`, corre también `pnpm test:pg`.

Otros comandos útiles:

| Comando                         | Para qué                                                                         |
| ------------------------------- | -------------------------------------------------------------------------------- |
| `pnpm lint:fix` / `pnpm format` | Corregir el estilo automáticamente                                               |
| `pnpm build` / `pnpm start`     | Compilar a `dist/` y ejecutar la versión compilada                               |
| `pnpm db:migrate`               | Aplicar migraciones contra `DATABASE_URL` (también se aplican solas al arrancar) |
| `pnpm up` / `pnpm down`         | Atajos de `docker compose up -d --build` / `docker compose down`                 |

---

## 10. Estructura del proyecto

```
src/
├── domain/          Reglas de negocio puras, sin dependencias (permisos, aprobaciones, auditoría, SSO, secretos…)
├── application/     Casos de uso + puertos (interfaces) que implementa la infraestructura
├── infrastructure/  Adaptadores: Postgres/memoria, Redis, jose, cliente MCP, OIDC, Vault, AES-GCM, pino
├── presentation/    HTTP (Express): OAuth, MCP, admin, health y pantalla de login
└── main/            Configuración (fail-fast), composición de dependencias, arranque y datos demo
demo/
├── upstream/        Servidor MCP interno de ejemplo (RR. HH. y Finanzas, datos por tenant)
└── idp/             IdP OpenID Connect de ejemplo (directorio corporativo ficticio)
scripts/             demo-agent (recorrido), bootstrap, auth:token y cliente OAuth+MCP reutilizable
test/                unit/ · integration/ · support/ (fixtures y stack completo en puertos efímeros)
docs/                ARCHITECTURE.md y ADRs (decisiones de diseño)
```

Las dependencias apuntan siempre hacia dentro: `domain` ← `application` ← `infrastructure` / `presentation` ←
`main`. ESLint falla si una capa importa de otra que no debe.

---

## 11. Operación

```bash
docker compose ps                  # estado de los servicios
docker compose logs -f gateway     # logs del gateway (JSON)
curl localhost:7400/healthz        # vivo
curl localhost:7400/readyz         # listo: Postgres, Redis y Vault responden
docker compose down                # apagar (los datos se conservan)
docker compose up -d               # encender de nuevo
docker compose down -v             # apagar y BORRAR los datos (base, auditoría, checkpoints)
```

- **Migraciones:** versionadas en `src/infrastructure/persistence/postgres/migrations.ts`; se aplican solas al
  arrancar, en una transacción con bloqueo (seguro con varias réplicas).
- **Escalar:** el endpoint MCP no guarda sesión; puedes correr varias réplicas detrás de un balanceador con
  Postgres y Redis compartidos.
- **Rotar la llave maestra:** genera una nueva, ponla en `SECRETS_MASTER_KEY(_FILE)` y pasa la anterior a
  `SECRETS_PREVIOUS_MASTER_KEYS`. Lo nuevo se cifra con la nueva; lo viejo se sigue leyendo.
- **Rotar una credencial de upstream:** cámbiala en Vault (se aplica en un minuto o menos) o envía la nueva con
  `PATCH /admin/v1/upstreams/:id`.
- **Vault de la demo** corre en modo dev, en memoria: al reiniciarlo, `vault-init` vuelve a sembrar el
  secreto. Interfaz web en http://localhost:7820 (token `dev-root-token`).

---

## 12. Solución de problemas

| Síntoma                                               | Causa y solución                                                                                                                                            |
| ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Configuración inválida: …` al arrancar               | Falta o sobra una variable; el mensaje dice cuál. Revisa `.env` o `docker-compose.yml`                                                                      |
| Docker falla con `secret … .data/… not found`         | Falta `pnpm bootstrap` antes de `docker compose up`                                                                                                         |
| `port is already allocated`                           | Otro proceso usa ese puerto: cámbialo en `docker-compose.yml` (y `PUBLIC_BASE_URL` si es el 7400)                                                           |
| MCP Inspector se queda en 401                         | Usa **Streamable HTTP** con `http://localhost:7400/mcp` y recarga la página del Inspector. El error de `localhost:3001/sse` es su URL por defecto: ignóralo |
| `Demasiados intentos de inicio de sesión`             | Freno anti fuerza bruta: espera un minuto o, en desarrollo, sube `LOGIN_ATTEMPTS_BURST`                                                                     |
| Una herramienta no aparece                            | El rol no la concede, está deshabilitada, o es de riesgo alto y se concedió con comodín (debe ir por nombre exacto)                                         |
| `[approval_required]`                                 | Es lo esperado: un aprobador decide en `/admin/v1/approvals`; luego reintenta con los mismos argumentos                                                     |
| Sin herramientas o `[upstream_error]` en modo memoria | El sistema interno no estaba levantado al arrancar: `pnpm dev:upstream` y reinicia `pnpm dev` (o `POST /admin/v1/upstreams/:id/sync`)                       |
| SSO: «no tiene inicio de sesión SSO configurado»      | Ese tenant no tiene IdP (en la demo solo `acme`); en modo memoria levanta también `pnpm dev:idp`                                                            |
| SSO: vuelve con `access_denied`                       | Correo sin verificar, dominio no permitido o usuario deshabilitado; el motivo exacto queda en la auditoría (`action=auth.login&outcome=denied`)             |
| `/readyz` reporta `vault` caído                       | Vault no responde: las conexiones abiertas siguen funcionando, las nuevas fallarán hasta que vuelva                                                         |
| `pnpm test:pg` no conecta                             | Levanta primero Postgres (`docker compose up -d postgres`) o define `TEST_DATABASE_URL`                                                                     |
| `pnpm -s …` da `unexpected argument '-s'`             | pnpm 12 no tiene `-s`: usa `pnpm --silent …`                                                                                                                |

---

## 13. Documentación de diseño

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): capas, flujos y puntos de extensión.
- Decisiones de arquitectura (ADR):
  [001 Gateway como Authorization Server](docs/adr/001-gateway-como-authorization-server.md) ·
  [002 Modelo de autorización](docs/adr/002-modelo-de-autorizacion.md) ·
  [003 Auditoría con cadena de hashes](docs/adr/003-auditoria-con-cadena-de-hashes.md) ·
  [004 MCP stateless](docs/adr/004-mcp-stateless.md) ·
  [005 Aprobación humana](docs/adr/005-aprobacion-humana.md) ·
  [006 Anclaje externo de auditoría](docs/adr/006-anclaje-externo-de-auditoria.md) ·
  [007 SSO federado OIDC](docs/adr/007-sso-federado-oidc.md) ·
  [008 Secretos fuera de la base](docs/adr/008-secretos-fuera-de-la-base.md)
- [`CLAUDE.md`](CLAUDE.md): reglas para trabajar en el código con asistentes de IA.
