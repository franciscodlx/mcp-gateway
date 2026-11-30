# ADR-006 — Checkpoints firmados de la auditoría fuera de la base

**Estado:** aceptada

## Contexto

La cadena de hashes (ADR-003) detecta alteraciones parciales, pero quien controle la base puede recalcular y
reescribir la cadena entera de forma coherente. Sin un testigo externo, `verify` seguiría diciendo "válida".

## Decisión

- Un **checkpoint** es `{tenantId, sequence, hash, issuedAt}` firmado como JWS ES256 con la misma clave que los
  access tokens, pero con `typ: audit-checkpoint+jwt` (no se puede confundir con un token, que exige `at+jwt`).
  Cualquiera lo verifica con el JWKS público, sin depender del gateway.
- `AuditAnchoring.publishChanged()` publica cada `AUDIT_ANCHOR_INTERVAL_SECONDS` los checkpoints de las cadenas que
  avanzaron (y una última vez al apagar) a un `AnchorSink`: archivo JSONL en un volumen propio o webhook (SIEM).
  Publicar no genera eventos de auditoría (si no, la cadena avanzaría en cada publicación).
- `POST /admin/v1/audit/checkpoints/verify` compara un checkpoint guardado con la base: firma, tenant, existencia
  del evento, hash anclado y eslabón con el predecesor (recalculado).

## Consecuencias

- Una reescritura de la cadena anterior al último checkpoint queda en evidencia: el hash anclado no coincide.
- La garantía depende de que el destino sea realmente independiente (otra cuenta, object lock, SIEM ajeno al
  equipo que opera la base). El volumen local de `docker-compose` sirve para demostrarlo, no para producción.
- Una alteración posterior al último checkpoint solo se detecta con la verificación de cadena normal; el
  intervalo de anclaje acota esa ventana.
