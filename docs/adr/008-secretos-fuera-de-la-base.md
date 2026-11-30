# ADR-008 — Credenciales como referencias a Vault/env o cifradas con llave maestra

**Estado:** aceptada

## Contexto

El gateway guarda credenciales de alto valor: la de cada upstream (acceso de servicio a sistemas internos) y el
secreto OIDC de cada IdP. En claro en Postgres, cualquier copia de seguridad, réplica o acceso de lectura a la base
las expone todas.

## Decisión

- Cada credencial guardada es una **referencia** o un **cifrado**, nunca el valor:
  `vault:<mount>/<ruta>#<campo>` (Vault KV v2), `env:<NOMBRE>`, o `enc:v1:<kid>:…` (AES-256-GCM con la llave
  maestra del gateway). El texto plano solo se admite en desarrollo (`SECRETS_ALLOW_PLAINTEXT`).
- Al guardar (`SecretProtector`): las referencias se validan; los valores en claro se cifran. Al usar
  (`SecretResolver`): se resuelven con caché corta (Vault) y las conexiones a upstreams se renuevan cada 5 min,
  así una rotación en Vault surte efecto sin reiniciar.
- **Aislamiento por tenant**, comprobado al guardar _y_ al resolver: Vault solo bajo
  `<VAULT_TENANT_ROOT>/<tenantId>/`, variables solo `MCPGW_SECRET_<TENANT>_*`. Sin esto, el admin de un tenant
  podría apuntar a `env:DATABASE_URL` o a la ruta de otro tenant y hacer que el gateway le envíe ese secreto a un
  upstream que él controla.
- El cifrado usa como AAD `tenantId|campo`: un `enc:v1:` copiado a otro tenant u otro campo no se descifra. Tampoco
  se aceptan `enc:v1:` desde la API (solo el gateway los produce).
- Rotación de la llave maestra: la nueva cifra, las anteriores (`SECRETS_PREVIOUS_MASTER_KEYS`) solo descifran.
- Datos heredados: al arrancar con llave maestra, `SealStoredSecrets` cifra lo que siga en claro (idempotente,
  auditado como `admin.secrets_sealed`).

## Consecuencias

- La base deja de ser suficiente para obtener credenciales: hace falta además la llave maestra o acceso a Vault.
- Vault se autentica con token; en producción lo renueva un agente/sidecar (AppRole o Kubernetes auth).
  La llave maestra local es el equivalente mínimo de un KMS; `SecretSealer` es el punto para usar AWS KMS /
  Azure Key Vault con cifrado envolvente.
- Si Vault cae, las conexiones ya abiertas siguen funcionando hasta renovarse; `/readyz` lo reporta.
