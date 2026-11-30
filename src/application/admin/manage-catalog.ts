import { type Principal } from '../../domain/access/principal.js';
import { Scopes } from '../../domain/access/scopes.js';
import { RISK_LEVELS, type RiskLevel, type ToolDefinition } from '../../domain/catalog/tool.js';
import { assertValidUpstream, type Upstream } from '../../domain/catalog/upstream.js';
import { ConflictError, NotFoundError, ValidationError } from '../../domain/shared/errors.js';
import { actorOf } from '../shared/audit-actor.js';
import { type SyncResult, type SyncUpstreamCatalog } from '../catalog/sync-upstream-catalog.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type ToolCatalogRepository, type UpstreamRepository } from '../ports/repositories.js';
import { type IdGenerator } from '../ports/system.js';
import { requireAdmin } from './admin-guard.js';

/** Vista pública de un upstream: nunca expone las credenciales de servicio. */
export type UpstreamView = Omit<Upstream, 'headers'> & { readonly authHeaders: string[] };

export interface RegisterUpstreamInput {
  readonly namespace: string;
  readonly displayName: string;
  readonly url: string;
  readonly headers?: Record<string, string>;
  readonly defaultRiskLevel?: RiskLevel;
  readonly riskOverrides?: Record<string, RiskLevel>;
  readonly timeoutMs?: number;
}

export class ManageCatalog {
  constructor(
    private readonly deps: {
      upstreams: UpstreamRepository;
      catalog: ToolCatalogRepository;
      sync: SyncUpstreamCatalog;
      ids: IdGenerator;
      audit: AuditLog;
    },
  ) {}

  async listUpstreams(admin: Principal): Promise<UpstreamView[]> {
    requireAdmin(admin, Scopes.adminWrite);
    return (await this.deps.upstreams.list(admin.tenantId)).map(toView);
  }

  async registerUpstream(
    admin: Principal,
    input: RegisterUpstreamInput,
  ): Promise<{ upstream: UpstreamView; sync: SyncResult }> {
    requireAdmin(admin, Scopes.adminWrite);
    if (await this.deps.upstreams.findByNamespace(admin.tenantId, input.namespace)) {
      throw new ConflictError(`Ya existe un upstream con namespace "${input.namespace}".`);
    }
    const upstream: Upstream = {
      id: this.deps.ids.next(),
      tenantId: admin.tenantId,
      namespace: input.namespace,
      displayName: input.displayName,
      url: input.url,
      enabled: true,
      headers: input.headers ?? {},
      defaultRiskLevel: input.defaultRiskLevel ?? 'medium',
      riskOverrides: input.riskOverrides ?? {},
      timeoutMs: input.timeoutMs ?? 15_000,
    };
    assertValidUpstream(upstream);
    await this.deps.upstreams.save(upstream);
    await this.deps.audit.append({
      tenantId: admin.tenantId,
      action: 'admin.upstream_registered',
      outcome: 'success',
      actor: actorOf(admin),
      resource: `upstream:${upstream.namespace}`,
      metadata: { url: upstream.url },
    });
    const sync = await this.deps.sync.execute(admin.tenantId, upstream.id, actorOf(admin));
    return { upstream: toView(upstream), sync };
  }

  async syncUpstream(admin: Principal, upstreamId: string): Promise<SyncResult> {
    requireAdmin(admin, Scopes.adminWrite);
    return this.deps.sync.execute(admin.tenantId, upstreamId, actorOf(admin));
  }

  async listTools(admin: Principal): Promise<ToolDefinition[]> {
    requireAdmin(admin, Scopes.adminWrite);
    return this.deps.catalog.list(admin.tenantId);
  }

  async updateTool(
    admin: Principal,
    name: string,
    patch: { enabled?: boolean; riskLevel?: RiskLevel; requiresApproval?: boolean },
  ): Promise<ToolDefinition> {
    requireAdmin(admin, Scopes.adminWrite);
    if (patch.riskLevel !== undefined && !RISK_LEVELS.includes(patch.riskLevel)) {
      throw new ValidationError('riskLevel inválido.');
    }
    const tool = await this.deps.catalog.findByName(admin.tenantId, name);
    if (!tool) throw new NotFoundError(`Herramienta "${name}" inexistente.`);

    const updated: ToolDefinition = { ...tool, ...patch };
    await this.deps.catalog.save(updated);
    await this.deps.audit.append({
      tenantId: admin.tenantId,
      action: 'admin.tool_updated',
      outcome: 'success',
      actor: actorOf(admin),
      resource: name,
      metadata: {
        before: { enabled: tool.enabled, riskLevel: tool.riskLevel, requiresApproval: tool.requiresApproval },
        after: patch,
      },
    });
    return updated;
  }
}

function toView({ headers, ...upstream }: Upstream): UpstreamView {
  return { ...upstream, authHeaders: Object.keys(headers) };
}
