import { type Principal } from '../../domain/access/principal.js';
import { type AuditActor } from '../../domain/audit/audit-event.js';

export function actorOf(principal: Principal): AuditActor {
  return { type: principal.kind, id: principal.subject, clientId: principal.clientId };
}
