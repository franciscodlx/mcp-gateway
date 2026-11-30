import { evaluateToolAccess } from '../../domain/access/policy-evaluator.js';
import { type Principal } from '../../domain/access/principal.js';
import { Scopes } from '../../domain/access/scopes.js';
import { type ToolDefinition } from '../../domain/catalog/tool.js';
import { AuthorizationError } from '../../domain/shared/errors.js';
import { actorOf } from '../shared/audit-actor.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type RoleRepository, type ToolCatalogRepository } from '../ports/repositories.js';
import { type RequestContext } from '../ports/request-context.js';

/**
 * `tools/list` filtrado: cada agente solo *ve* las herramientas que puede usar. Ocultar lo
 * no autorizado reduce superficie de ataque y evita que el modelo intente llamadas inútiles.
 */
export class ListAuthorizedTools {
  constructor(
    private readonly deps: {
      catalog: ToolCatalogRepository;
      roles: RoleRepository;
      audit: AuditLog;
    },
  ) {}

  async execute(principal: Principal, ctx: RequestContext): Promise<ToolDefinition[]> {
    if (!principal.scopes.has(Scopes.toolsRead)) {
      throw new AuthorizationError(
        'El token no tiene el scope tools:read.',
        'missing_scope',
        Scopes.toolsRead,
      );
    }
    const [tools, roles] = await Promise.all([
      this.deps.catalog.list(principal.tenantId),
      this.deps.roles.findByNames(principal.tenantId, principal.roles),
    ]);
    const visible = tools.filter((tool) => evaluateToolAccess(principal, roles, tool, 'list').allowed);

    await this.deps.audit.append({
      tenantId: principal.tenantId,
      action: 'tool.list',
      outcome: 'success',
      actor: actorOf(principal),
      requestId: ctx.requestId,
      ...(ctx.ip ? { ip: ctx.ip } : {}),
      metadata: { visible: visible.length, total: tools.length },
    });
    return visible.sort((a, b) => a.name.localeCompare(b.name));
  }
}
