# ADR-003 — Auditoría append-only con cadena de hashes por tenant

**Estado:** aceptada

## Decisión

Cada evento guarda `sequence` (monótona por tenant), `prevHash` y `hash = SHA-256(JSON canónico del evento + prevHash)`.
En Postgres, `audit_heads` serializa los `append` del mismo tenant (`SELECT … FOR UPDATE`), y triggers bloquean
UPDATE/DELETE/TRUNCATE sobre `audit_events`. La verificación recorre la cadena por páginas.

El evento `tool.call` se registra al terminar la llamada (con duración y resultado). Si el append falla tras una
invocación exitosa, el error se propaga y queda en logs: se prefiere una respuesta fallida a una acción sin rastro.

## Consecuencias

- Detecta alteración, borrado (huecos) y reordenamiento, incluso por alguien con acceso a la BD.
- Cadenas independientes por tenant: sin contención entre tenants.
  − No impide que un superusuario de BD reescriba toda la cadena desde un punto; para eso, anclar periódicamente
  el último hash en un sistema externo (WORM/SIEM) — ver puntos de extensión.
