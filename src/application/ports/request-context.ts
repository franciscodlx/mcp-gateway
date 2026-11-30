/** Metadatos de la petición que viajan hacia los casos de uso (para auditoría/trazas). */
export interface RequestContext {
  readonly requestId: string;
  readonly ip?: string;
  readonly signal?: AbortSignal;
}
