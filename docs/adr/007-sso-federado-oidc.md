# ADR-007 — Login federado OIDC por tenant (el gateway como Relying Party)

**Estado:** aceptada

## Contexto

Las empresas no quieren otra base de contraseñas: la identidad vive en su IdP (Entra ID, Okta, Keycloak…),
con MFA, bajas y grupos. Los agentes MCP, en cambio, necesitan hablar OAuth 2.1 con _este_ gateway (ADR-001).

## Decisión

- El gateway sigue siendo el Authorization Server de los agentes, y además es **Relying Party OIDC** del IdP de
  cada tenant. La pantalla de consentimiento ofrece «Autorizar con el SSO de mi organización»; al volver del IdP
  se emite el código del gateway exactamente igual que con contraseña (`AuthorizationCodeIssuer` compartido).
- Solo authorization code + **PKCE** y secreto de cliente (Basic). `state` aleatorio, guardado **en servidor**
  (hash, 10 min, un solo uso, junto con la petición original del agente) y `nonce` en el ID token. Algoritmos
  asimétricos únicamente.
- **Resolución de cuenta**, en este orden: vínculo previo por `iss|sub`; correo con `email_verified=true` de un
  dominio permitido y no vinculado a otra identidad; alta JIT si está activa. Cualquier otro caso se rechaza
  y se audita con su motivo.
- **Grupos → roles** con un mapeo explícito. Con `syncRoles` el IdP es la fuente de verdad en cada login.
  El rol `admin` no se puede mapear (validación) ni quitar por sincronización: un grupo mal configurado en el IdP
  no debe crear administradores ni dejar al tenant sin acceso de emergencia.
- `enforceSso` bloquea el login con contraseña salvo para admins (_break-glass_), y ese uso queda marcado en
  la auditoría. El mensaje «tu organización exige SSO» solo se muestra con credenciales correctas.
- Los endpoints se configuran por API; si solo se da el `issuer`, se usa OpenID Connect Discovery y se exige que
  el issuer declarado coincida. Se permiten endpoints de back-channel distintos (red interna) del público.

## Consecuencias

- Las bajas en el IdP se aplican en el siguiente login; para cortar sesiones vigentes al instante falta SCIM
  (punto de extensión: basta cambiar `User.status`, que el `PrincipalLoader` ya revisa en cada petición).
- El secreto del cliente OIDC se guarda en la base, como las credenciales de upstreams: moverlos a Vault/KMS
  sigue pendiente.
- Se añadió `pnpm test:pg`: esta iteración introdujo una migración con una palabra reservada de Postgres que los
  tests en memoria no podían detectar.
