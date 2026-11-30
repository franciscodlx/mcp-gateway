# ADR-004 — Endpoint MCP stateless y pool de conexiones a upstreams

**Estado:** aceptada

## Decisión

`POST /mcp` crea un `Server` MCP efímero por petición, ya ligado al Principal (Streamable HTTP sin sesión,
respuestas JSON). Hacia los upstreams se mantiene un pool de clientes MCP por upstream; la identidad del usuario
viaja en `_meta["io.mcp-gateway/identity"]` para poder reutilizar conexiones. `tools/call` nunca se reintenta
automáticamente (las herramientas pueden no ser idempotentes); `tools/list` sí.

## Consecuencias

- Escala horizontalmente sin sesiones pegajosas; cada petición se autoriza de forma independiente.
  − Sin notificaciones servidor→cliente (`listChanged`, progreso por SSE). Si se requieren, añadir un modo con sesiones.
