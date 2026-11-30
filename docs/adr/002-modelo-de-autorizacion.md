# ADR-002 — Scopes gruesos + política fina por herramienta

**Estado:** aceptada

## Contexto

Un scope OAuth por herramienta explota en cardinalidad, obliga a re-consentir cada vez que se publica una
herramienta y no expresa excepciones por usuario.

## Decisión

- Scopes OAuth = **tipo** de operación delegada al agente (`tools:read`, `tools:call`, `audit:read`, `admin:write`).
- Política fina = roles con grants glob + grants por usuario, evaluados en cada petición sobre el estado actual.
- Reglas: default-deny, deny-overrides, y los comodines no conceden herramientas `high`.
- Las herramientas `high` nuevas se catalogan deshabilitadas hasta que un admin las revisa.
- Admin = rol `admin` **y** scope de admin en el token.

## Consecuencias

- Revocar permisos es inmediato (no depende de la expiración del token).
- El catálogo visible para cada agente coincide exactamente con lo que puede ejecutar.
  − Una consulta de roles por petición (barata; cacheable si hiciera falta).
