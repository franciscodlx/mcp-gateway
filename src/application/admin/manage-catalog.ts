import { type Principal } from '../../domain/access/principal.js';
import { Scopes } from '../../domain/access/scopes.js';
import { RISK_LEVELS, type RiskLevel, type ToolDefinition } from '../../domain/catalog/tool.js';
import { assertValidUpstream, type Upstream } from '../../domain/catalog/upstream.js';
import { secretSourceOf, upstreamHeaderPurpose, type SecretSource } from '../../domain/secrets/secret-ref.js';
import { ConflictError, NotFoundError, ValidationError } from '../../domain/shared/errors.js';
import { actorOf } from '../shared/audit-actor.js';
import { type SyncResult, type SyncUpstreamCatalog } from '../catalog/sync-upstream-catalog.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type ToolCatalogRepository, type UpstreamRepository } from '../ports/repositories.js';
import { type IdGenerator } from '../ports/system.js';
import { type SecretProtector } from '../secrets/secret-protector.js';
import { requireAdmin } from './admin-guard.js';

/** Vista pública de un upstream: nunca expone las credenciales, solo su nombre y de dónde salen. */
export type UpstreamView = Omit<Upstream, 'headers'> & {
  readonly authHeaders: string[];
  readonly secretSources: Record<string, SecretSource>;
};

export interface UpdateUpstreamInput {
  readonly displayName?: string;
  readonly url?: string;
  readonly enabled?: boolean;
  readonly timeoutMs?: number;
  /** Reemplaza el conjunto completo de headers (rotación de credenciales). */
  readonly headers?: Record<string, string>;
}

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
      secretProtector: SecretProtector;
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
    const id = this.deps.ids.next();
    const upstream: Upstream = {
      id,
      tenantId: admin.tenantId,
      namespace: input.namespace,
      displayName: input.displayName,
      url: input.url,
      enabled: true,
      headers: this.protectHeaders(admin.tenantId, id, input.headers ?? {}),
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

  async updateUpstream(
    admin: Principal,
    upstreamId: string,
    input: UpdateUpstreamInput,
  ): Promise<UpstreamView> {
    requireAdmin(admin, Scopes.adminWrite);
    const current = await this.deps.upstreams.findById(admin.tenantId, upstreamId);
    if (!current) throw new NotFoundError('Upstream inexistente.');
    const updated: Upstream = {
      ...current,
      ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
      ...(input.url !== undefined ? { url: input.url } : {}),
      ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
      ...(input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {}),
      ...(input.headers ? { headers: this.protectHeaders(admin.tenantId, upstreamId, input.headers) } : {}),
    };
    assertValidUpstream(updated);
    await this.deps.upstreams.save(updated);
    const view = toView(updated);
    await this.deps.audit.append({
      tenantId: admin.tenantId,
      action: 'admin.upstream_updated',
      outcome: 'success',
      actor: actorOf(admin),
      resource: `upstream:${current.namespace}`,
      metadata: {
        fields: Object.keys(input).filter((k) => k !== 'headers'),
        ...(input.headers ? { secretSources: view.secretSources } : {}),
      },
    });
    return view;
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

  private protectHeaders(tenantId: string, upstreamId: string, headers: Record<string, string>) {
    return Object.fromEntries(
      Object.entries(headers).map(([name, value]) => [
        name,
        this.deps.secretProtector.protect(value, {
          tenantId,
          purpose: upstreamHeaderPurpose(upstreamId, name),
        }),
      ]),
    );
  }
}

function toView({ headers, ...upstream }: Upstream): UpstreamView {
  return {
    ...upstream,
    authHeaders: Object.keys(headers),
    secretSources: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, secretSourceOf(v)])),
  };
}
