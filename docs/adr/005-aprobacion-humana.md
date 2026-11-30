# ADR-005 — Aprobación humana ligada a argumentos y de uso único

**Estado:** aceptada

## Contexto

Algunas herramientas (aprobar pagos, cambiar salarios) no deberían ejecutarse solo porque un agente lo decide,
aunque el usuario tenga permiso. Hace falta un segundo par de ojos humano, sin exigir clientes MCP especiales:
Claude, Inspector o cualquier otro agente deben funcionar sin cambios.

## Decisión

- La herramienta lleva `requiresApproval` en el catálogo. Por defecto lo tienen las de riesgo alto al sincronizar
  (y la migración 002 lo activa para las existentes); un admin puede cambiarlo.
- `InvokeTool`, tras la política y **antes de las cuotas**, busca una aprobación vigente del mismo solicitante,
  herramienta y **hash SHA-256 del JSON canónico de los argumentos**. Si no la hay, crea (o reutiliza) una solicitud
  `pending` y responde `approval_required` con su id. Esperar no gasta cuota.
- Un aprobador (rol `approver` o `admin`, persona, mismo tenant, **distinto del solicitante**, token con
  `approvals:write`) decide por la API. El scope explícito evita que un agente que actúa en nombre de un aprobador
  pueda autoaprobarse acciones.
- El agente reintenta la _misma_ llamada. Pasadas las cuotas, la aprobación pasa `approved → consumed` con un
  compare-and-set: se ejecuta exactamente una vez aunque haya reintentos concurrentes.
- Las solicitudes caducan (`APPROVAL_TTL_SECONDS`); `expired` se deriva del reloj, no se almacena.
- Todo queda en la auditoría: `tool.approval_requested` (outcome `pending`), `tool.approval_decided`
  (incluidos los intentos denegados, p. ej. autoaprobación) y la `tool.call` final con `approvalId`.

## Alternativas descartadas

- **Ejecutar al aprobar** (el gateway llama al upstream en el momento de la decisión): obliga a guardar los
  argumentos completos (posibles secretos) y a reconstruir la identidad del solicitante fuera de su sesión.
- **`_meta` con el id de aprobación en el reintento:** la mayoría de los agentes no permiten fijar `_meta`.
- **Elicitation de MCP:** pide confirmación al _mismo_ usuario, no a un tercero; no sirve para four-eyes.

## Consecuencias

- Solo se guarda una vista redactada de los argumentos; el aprobador ve qué aprueba sin exponer secretos.
- Cambiar un solo argumento exige otra aprobación (es lo buscado).
- Las notificaciones a aprobadores (Slack, correo) quedan como punto de extensión sobre el evento de auditoría.
