import { type Principal } from '../../domain/access/principal.js';
import { assertValidGrants, ROLE_NAME_PATTERN, type Role, type ToolGrant } from '../../domain/access/role.js';
import { Scopes } from '../../domain/access/scopes.js';
import { type User } from '../../domain/identity/user.js';
import { NotFoundError, ValidationError } from '../../domain/shared/errors.js';
import { actorOf } from '../shared/audit-actor.js';
import { type AuditLog } from '../ports/audit-log.js';
import { type RoleRepository, type UserRepository } from '../ports/repositories.js';
import { requireAdmin } from './admin-guard.js';

export type UserView = Omit<User, 'passwordHash'>;

/** Administración de roles y de permisos por usuario dentro del tenant del admin. */
export class ManageAccess {
  constructor(
    private readonly deps: {
      roles: RoleRepository;
      users: UserRepository;
      audit: AuditLog;
    },
  ) {}

  async listRoles(admin: Principal): Promise<Role[]> {
    requireAdmin(admin, Scopes.adminWrite);
    return this.deps.roles.list(admin.tenantId);
  }

  async upsertRole(
    admin: Principal,
    input: { name: string; description: string; grants: ToolGrant[] },
  ): Promise<Role> {
    requireAdmin(admin, Scopes.adminWrite);
    if (!ROLE_NAME_PATTERN.test(input.name))
      throw new ValidationError(`Nombre de rol inválido: "${input.name}".`);
    assertValidGrants(input.grants);

    const role: Role = { tenantId: admin.tenantId, ...input };
    await this.deps.roles.save(role);
    await this.deps.audit.append({
      tenantId: admin.tenantId,
      action: 'admin.role_upserted',
      outcome: 'success',
      actor: actorOf(admin),
      resource: `role:${role.name}`,
      metadata: { grants: role.grants },
    });
    return role;
  }

  async listUsers(admin: Principal): Promise<UserView[]> {
    requireAdmin(admin, Scopes.adminWrite);
    const users = await this.deps.users.list(admin.tenantId);
    return users.map(({ passwordHash: _omit, ...user }) => user);
  }

  async updateUserAccess(
    admin: Principal,
    userId: string,
    access: { roles: string[]; grants: ToolGrant[] },
  ): Promise<void> {
    requireAdmin(admin, Scopes.adminWrite);
    assertValidGrants(access.grants);
    const known = new Set((await this.deps.roles.list(admin.tenantId)).map((role) => role.name));
    const unknown = access.roles.filter((role) => !known.has(role));
    if (unknown.length > 0) throw new ValidationError(`Roles inexistentes: ${unknown.join(', ')}.`);

    const updated = await this.deps.users.updateAccess(admin.tenantId, userId, access);
    if (!updated) throw new NotFoundError('Usuario inexistente.');
    await this.deps.audit.append({
      tenantId: admin.tenantId,
      action: 'admin.user_access_updated',
      outcome: 'success',
      actor: actorOf(admin),
      resource: `user:${userId}`,
      metadata: access,
    });
  }
}
