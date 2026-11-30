# CLAUDE.md — MCP Gateway

Gateway MCP empresarial (Node 22 + TypeScript estricto, Express 5, SDK MCP 1.32). Docs: `README.md`, `docs/ARCHITECTURE.md`, `docs/adr/`.

## Comandos

- `pnpm check` — typecheck + lint + prettier + tests. Debe quedar verde antes de dar algo por terminado.
- `pnpm dev:upstream` + `pnpm dev` — modo memoria con datos demo (puertos 7400 gateway / 7401 upstream).
- `docker compose up -d --build` — modo producción local (Postgres :7432, Redis, upstream interno, gateway :7400). Requiere `.data/jwt.pem` (`pnpm keys:generate > .data/jwt.pem`).
- `pnpm demo` — recorrido end-to-end contra una instancia levantada (`GATEWAY_URL` para otra URL).

## Reglas

- Clean Architecture: `domain` puro → `application` (casos de uso + puertos) → `infrastructure` / `presentation` → `main`. ESLint falla si se cruza una frontera.
- Todo puerto de datos recibe `tenantId` explícito. No añadir consultas sin tenant.
- Cada adaptador nuevo necesita versión en memoria (tests) y, si persiste, migración en `infrastructure/persistence/postgres/migrations.ts` (nunca editar una migración ya aplicada: crear `00N_…`).
- Toda acción relevante de seguridad debe auditarse vía `AuditLog`.
- Prosa/comentarios en español; identificadores en inglés.
- El puerto 4000 de esta máquina lo usa otro proceso: no cambiar los defaults a 4000.
