import {
  type AuthorizationParams,
  type ValidatedAuthorizationRequest,
} from '../../../application/oauth/authorize.js';
import { type Scope, Scopes } from '../../../domain/access/scopes.js';

const SCOPE_LABELS: Record<Scope, string> = {
  [Scopes.toolsRead]: 'Ver qué herramientas internas tienes disponibles',
  [Scopes.toolsCall]: 'Ejecutar herramientas internas en tu nombre',
  [Scopes.auditRead]: 'Consultar el registro de auditoría (solo administradores)',
  [Scopes.adminWrite]: 'Administrar roles, herramientas y upstreams (solo administradores)',
  [Scopes.approvalsWrite]: 'Aprobar o rechazar acciones sensibles de otras personas (solo aprobadores)',
};

const escapeHtml = (value: string) =>
  value.replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c,
  );

const PARAM_FIELDS: [keyof AuthorizationParams, string][] = [
  ['responseType', 'response_type'],
  ['clientId', 'client_id'],
  ['redirectUri', 'redirect_uri'],
  ['codeChallenge', 'code_challenge'],
  ['codeChallengeMethod', 'code_challenge_method'],
  ['scope', 'scope'],
  ['state', 'state'],
  ['resource', 'resource'],
];

export const AUTHORIZE_FIELD_MAP = PARAM_FIELDS;

const STYLE = `
  :root { color-scheme: light dark; --bg:#f5f6f8; --card:#fff; --fg:#1b1f24; --muted:#5b6470; --line:#dde1e6; --accent:#2d5bd7; --danger:#b42318; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0f1217; --card:#171b22; --fg:#e8ebef; --muted:#9aa4b1; --line:#2a313b; --accent:#7aa2ff; --danger:#ff8a80; } }
  * { box-sizing: border-box; }
  body { margin:0; font:15px/1.5 system-ui, -apple-system, Segoe UI, sans-serif; background:var(--bg); color:var(--fg); display:grid; place-items:center; min-height:100vh; padding:16px; }
  main { width:100%; max-width:420px; background:var(--card); border:1px solid var(--line); border-radius:12px; padding:28px; }
  h1 { font-size:20px; margin:0 0 4px; } p.sub { color:var(--muted); margin:0 0 20px; }
  ul { padding-left:18px; margin:8px 0 20px; } li { margin:4px 0; }
  label { display:block; font-weight:600; font-size:13px; margin:12px 0 4px; }
  input { width:100%; padding:10px 12px; border:1px solid var(--line); border-radius:8px; background:transparent; color:inherit; font:inherit; }
  .row { display:flex; gap:8px; margin-top:20px; } button { flex:1; padding:10px; border-radius:8px; border:1px solid var(--line); font:inherit; font-weight:600; cursor:pointer; background:transparent; color:inherit; }
  button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
  .error { color:var(--danger); background:color-mix(in srgb, var(--danger) 10%, transparent); padding:10px 12px; border-radius:8px; margin-bottom:12px; }
  .or { text-align:center; color:var(--muted); font-size:13px; margin:14px 0 6px; }
  button.sso { width:100%; }
  .hint { color:var(--muted); font-size:13px; border-top:1px solid var(--line); margin-top:20px; padding-top:12px; }
  code { font-size:12px; }
`;

function layout(title: string, body: string): string {
  return `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title><style>${STYLE}</style></head><body><main>${body}</main></body></html>`;
}

export function renderAuthorizePage(
  request: ValidatedAuthorizationRequest,
  params: AuthorizationParams,
  options: { error?: string; demoHint?: string; values?: { tenant?: string; email?: string } } = {},
): string {
  const hidden = PARAM_FIELDS.map(([key, field]) => {
    const value = params[key];
    return value === undefined ? '' : `<input type="hidden" name="${field}" value="${escapeHtml(value)}">`;
  }).join('');
  const scopes = request.scopes.map((s) => `<li>${escapeHtml(SCOPE_LABELS[s])}</li>`).join('');
  const host = new URL(request.redirectUri).host || request.redirectUri;

  return layout(
    'Autorizar acceso',
    `<h1>Autorizar a «${escapeHtml(request.client.clientName)}»</h1>
<p class="sub">Este agente quiere acceder al MCP Gateway en tu nombre. Volverás a <code>${escapeHtml(host)}</code>.</p>
<strong>Permisos solicitados</strong><ul>${scopes}</ul>
${options.error ? `<div class="error" role="alert">${escapeHtml(options.error)}</div>` : ''}
<form method="post" action="/authorize" autocomplete="on">${hidden}
  <label for="tenant">Organización</label><input id="tenant" name="tenant" required value="${escapeHtml(options.values?.tenant ?? '')}" autocomplete="organization">
  <label for="email">Correo</label><input id="email" name="email" type="email" required value="${escapeHtml(options.values?.email ?? '')}" autocomplete="username">
  <label for="password">Contraseña</label><input id="password" name="password" type="password" required autocomplete="current-password">
  <div class="row"><button type="submit" name="action" value="deny" formnovalidate>Rechazar</button><button class="primary" type="submit" name="action" value="approve">Autorizar</button></div>
  <div class="or">o</div>
  <button class="sso" type="submit" name="action" value="sso" formnovalidate>Autorizar con el SSO de mi organización</button>
</form>
${options.demoHint ? `<div class="hint">${options.demoHint}</div>` : ''}`,
  );
}

export function renderErrorPage(message: string): string {
  return layout(
    'Solicitud inválida',
    `<h1>No se puede continuar</h1><div class="error">${escapeHtml(message)}</div>
<p class="sub">Vuelve a la aplicación que te trajo aquí e inténtalo de nuevo.</p>`,
  );
}
