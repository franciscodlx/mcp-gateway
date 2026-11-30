const SENSITIVE_KEY = /pass(word)?|secret|token|authorization|api[-_]?key|credential|ssn|card|cvv|iban/i;
const MAX_STRING = 512;
const MAX_DEPTH = 6;
const MAX_ITEMS = 50;

export const REDACTED = '[REDACTED]';

/**
 * Prepara datos arbitrarios (argumentos de herramientas) para guardarlos en auditoría:
 * oculta llaves sensibles y acota tamaño/profundidad para que el log no sea un vector de fuga
 * ni de DoS.
 */
export function redactForAudit(value: unknown, depth = 0): unknown {
  if (depth > MAX_DEPTH) return '[TRUNCATED]';
  if (typeof value === 'string') {
    return value.length > MAX_STRING
      ? `${value.slice(0, MAX_STRING)}…[+${value.length - MAX_STRING}]`
      : value;
  }
  if (Array.isArray(value)) {
    const items = value.slice(0, MAX_ITEMS).map((item) => redactForAudit(item, depth + 1));
    return value.length > MAX_ITEMS ? [...items, `[+${value.length - MAX_ITEMS} items]`] : items;
  }
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, inner]) => [
        key,
        SENSITIVE_KEY.test(key) ? REDACTED : redactForAudit(inner, depth + 1),
      ]),
    );
  }
  return value;
}
