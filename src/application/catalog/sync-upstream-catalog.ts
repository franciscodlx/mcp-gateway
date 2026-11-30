import { qualifyToolName, type ToolDefinition } from '../../domain/catalog/tool.js';
import { riskFor } from '../../domain/catalog/upstream.js';
import { type AuditActor } from '../../domain/audit/audit-event.js';
import { NotFoundError } from '../../domain/shared/errors.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type ToolCatalogRepository, type UpstreamRepository } from '../ports/repositories.js';
import { type ToolInvoker } from '../ports/tool-invoker.js';

export interface SyncResult {
  readonly upstream: string;
  readonly added: string[];
  readonly removed: string[];
  readonly total: number;
}

/**
 * Descubre las herramientas de un upstream (`tools/list`) y actualiza el catálogo del tenant.
 * Las herramientas nuevas de riesgo alto entran *deshabilitadas* y con aprobación humana
 * obligatoria: un admin debe revisarlas antes de exponerlas (secure by default).
 * Se respetan las decisiones previas del admin.
 */
export class SyncUpstreamCatalog {
  constructor(
    private readonly deps: {
      upstreams: UpstreamRepository;
      catalog: ToolCatalogRepository;
      invoker: ToolInvoker;
      audit: AuditLog;
    },
  ) {}

  async execute(tenantId: string, upstreamId: string, actor: AuditActor): Promise<SyncResult> {
    const upstream = await this.deps.upstreams.findById(tenantId, upstreamId);
    if (!upstream) throw new NotFoundError('Upstream inexistente.');

    const remote = await this.deps.invoker.listTools(upstream);
    const existing = new Map(
      (await this.deps.catalog.list(tenantId))
        .filter((tool) => tool.upstreamId === upstreamId)
        .map((tool) => [tool.remoteName, tool]),
    );

    const tools: ToolDefinition[] = remote.map((rt) => {
      const previous = existing.get(rt.name);
      const riskLevel = previous?.riskLevel ?? riskFor(upstream, rt.name);
      return {
        tenantId,
        upstreamId,
        name: qualifyToolName(upstream.namespace, rt.name),
        remoteName: rt.name,
        ...(rt.title ? { title: rt.title } : {}),
        description: rt.description ?? '',
        inputSchema: rt.inputSchema,
        riskLevel,
        enabled: previous?.enabled ?? riskLevel !== 'high',
        requiresApproval: previous?.requiresApproval ?? riskLevel === 'high',
      };
    });
    await this.deps.catalog.replaceForUpstream(tenantId, upstreamId, tools);

    const remoteNames = new Set(remote.map((rt) => rt.name));
    const result: SyncResult = {
      upstream: upstream.namespace,
      added: tools.filter((t) => !existing.has(t.remoteName)).map((t) => t.name),
      removed: [...existing.values()].filter((t) => !remoteNames.has(t.remoteName)).map((t) => t.name),
      total: tools.length,
    };
    await this.deps.audit.append({
      tenantId,
      action: 'admin.catalog_synced',
      outcome: 'success',
      actor,
      resource: `upstream:${upstream.namespace}`,
      metadata: { added: result.added, removed: result.removed, total: result.total },
    });
    return result;
  }
}
