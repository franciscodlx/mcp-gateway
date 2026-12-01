# CLAUDE.md — MCP Gateway

Gateway MCP empresarial (Node 22 + TypeScript estricto, Express 5, SDK MCP 1.32). Docs: `README.md`, `docs/ARCHITECTURE.md`, `docs/adr/`.

## Comandos

- `pnpm check` — typecheck + lint + prettier + tests. Debe quedar verde antes de dar algo por terminado.
- `pnpm dev:upstream` + `pnpm dev:idp` + `pnpm dev` — modo memoria con datos demo (puertos 7400 gateway / 7401 upstream / 7402 IdP OIDC).
- `pnpm test:pg` — adaptadores Postgres contra `mcp_gateway_test` del compose (la recrea; crearla una vez con `docker compose exec postgres createdb -U gateway mcp_gateway_test`). Obligatorio al tocar migraciones o repos `Pg*`: `pnpm check` corre en memoria y no los cubre.
- `docker compose up -d --build` — modo producción local (Postgres :7432, Redis, upstream interno, gateway :7400). Requiere `.data/jwt.pem` (`pnpm keys:generate > .data/jwt.pem`) y `.data/secrets-master.key` (`pnpm keys:master > .data/secrets-master.key`). Incluye Vault dev en :7820 (token `dev-root-token`).
- `pnpm bootstrap` — prepara un clon nuevo (llaves en `.data/` y `.env`), idempotente.
- `pnpm --silent auth:token <tenant> <email> "<scopes>"` — access token real para probar la API con curl.
- `pnpm demo` — recorrido end-to-end contra una instancia levantada (`GATEWAY_URL` para otra URL).

## Reglas

- Clean Architecture: `domain` puro → `application` (casos de uso + puertos) → `infrastructure` / `presentation` → `main`. ESLint falla si se cruza una frontera.
- Todo puerto de datos recibe `tenantId` explícito. No añadir consultas sin tenant.
- Cada adaptador nuevo necesita versión en memoria (tests) y, si persiste, migración en `infrastructure/persistence/postgres/migrations.ts` (nunca editar una migración ya aplicada: crear `00N_…`).
- Toda acción relevante de seguridad debe auditarse vía `AuditLog`.
- Las transiciones de estado que deben ocurrir una sola vez (consumir código, rotar refresh token, decidir/consumir aprobación) se hacen con compare-and-set en el repositorio, nunca leer-y-luego-escribir.
- Ninguna credencial se guarda en claro: pasa por `SecretProtector` al guardar y por `SecretResolver` al usar, siempre con `SecretContext` (tenant + campo). Nuevos campos secretos necesitan su `purpose` propio.
- Ojo con palabras reservadas de Postgres en migraciones (`authorization`, `user`, `order`…).
- El seed demo es aditivo (crea lo que falta, no pisa): los datos demo nuevos llegan a bases ya sembradas sin borrar volúmenes.
- Prosa/comentarios en español; identificadores en inglés.
- El puerto 4000 de esta máquina lo usa otro proceso: no cambiar los defaults a 4000.
