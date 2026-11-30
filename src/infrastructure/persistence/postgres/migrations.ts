/**
 * Migraciones versionadas e idempotentes. Viven en TS (no .sql sueltos) para que el build
 * las incluya sin pasos extra de copia.
 */
export interface Migration {
  readonly version: string;
  readonly sql: string;
}

export const MIGRATIONS: readonly Migration[] = [
  {
    version: '001_initial_schema',
    sql: /* sql */ `
      CREATE TABLE tenants (
        id          text PRIMARY KEY,
        slug        text NOT NULL UNIQUE,
        name        text NOT NULL,
        status      text NOT NULL CHECK (status IN ('active', 'suspended')),
        quotas      jsonb NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now()
      );

      CREATE TABLE users (
        tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        id             text NOT NULL,
        email          text NOT NULL,
        display_name   text NOT NULL,
        password_hash  text NOT NULL,
        status         text NOT NULL CHECK (status IN ('active', 'disabled')),
        roles          text[] NOT NULL DEFAULT '{}',
        grants         jsonb NOT NULL DEFAULT '[]',
        PRIMARY KEY (tenant_id, id),
        UNIQUE (tenant_id, email)
      );

      CREATE TABLE roles (
        tenant_id    text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        name         text NOT NULL,
        description  text NOT NULL DEFAULT '',
        grants       jsonb NOT NULL DEFAULT '[]',
        PRIMARY KEY (tenant_id, name)
      );

      CREATE TABLE oauth_clients (
        client_id       text PRIMARY KEY,
        client_name     text NOT NULL,
        redirect_uris   text[] NOT NULL DEFAULT '{}',
        grant_types     text[] NOT NULL,
        auth_method     text NOT NULL,
        secret_hash     text,
        allowed_scopes  text[] NOT NULL,
        tenant_id       text REFERENCES tenants(id) ON DELETE CASCADE,
        service_roles   text[] NOT NULL DEFAULT '{}',
        created_at      timestamptz NOT NULL DEFAULT now()
      );

      CREATE TABLE authorization_codes (
        code_hash       text PRIMARY KEY,
        client_id       text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
        tenant_id       text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        user_id         text NOT NULL,
        redirect_uri    text NOT NULL,
        code_challenge  text NOT NULL,
        scopes          text[] NOT NULL,
        resource        text NOT NULL,
        expires_at      timestamptz NOT NULL,
        consumed_at     timestamptz,
        family_id       text NOT NULL
      );
      CREATE INDEX authorization_codes_expires_idx ON authorization_codes (expires_at);

      CREATE TABLE refresh_tokens (
        token_hash    text PRIMARY KEY,
        family_id     text NOT NULL,
        client_id     text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
        tenant_id     text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        subject       text NOT NULL,
        subject_kind  text NOT NULL CHECK (subject_kind IN ('user', 'service')),
        scopes        text[] NOT NULL,
        resource      text NOT NULL,
        created_at    timestamptz NOT NULL,
        expires_at    timestamptz NOT NULL,
        rotated_at    timestamptz,
        revoked_at    timestamptz
      );
      CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (family_id);

      CREATE TABLE upstreams (
        id                  text PRIMARY KEY,
        tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        namespace           text NOT NULL,
        display_name        text NOT NULL,
        url                 text NOT NULL,
        enabled             boolean NOT NULL DEFAULT true,
        headers             jsonb NOT NULL DEFAULT '{}',
        default_risk_level  text NOT NULL,
        risk_overrides      jsonb NOT NULL DEFAULT '{}',
        timeout_ms          integer NOT NULL,
        UNIQUE (tenant_id, namespace)
      );

      CREATE TABLE tools (
        tenant_id     text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        name          text NOT NULL,
        upstream_id   text NOT NULL REFERENCES upstreams(id) ON DELETE CASCADE,
        remote_name   text NOT NULL,
        title         text,
        description   text NOT NULL DEFAULT '',
        input_schema  jsonb NOT NULL,
        risk_level    text NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
        enabled       boolean NOT NULL,
        PRIMARY KEY (tenant_id, name)
      );

      -- Auditoría: cabeza de cadena por tenant (serializa los append) + eventos inmutables.
      CREATE TABLE audit_heads (
        tenant_id      text PRIMARY KEY,
        last_sequence  bigint NOT NULL,
        last_hash      text NOT NULL
      );

      CREATE TABLE audit_events (
        tenant_id    text NOT NULL,
        sequence     bigint NOT NULL,
        id           uuid NOT NULL UNIQUE,
        occurred_at  timestamptz NOT NULL,
        action       text NOT NULL,
        outcome      text NOT NULL,
        actor        jsonb NOT NULL,
        resource     text,
        reason       text,
        request_id   text,
        ip           text,
        duration_ms  integer,
        metadata     jsonb,
        prev_hash    text NOT NULL,
        hash         text NOT NULL,
        PRIMARY KEY (tenant_id, sequence)
      );
      CREATE INDEX audit_events_action_idx ON audit_events (tenant_id, action, sequence DESC);
      CREATE INDEX audit_events_time_idx ON audit_events (tenant_id, occurred_at DESC);

      CREATE FUNCTION audit_events_append_only() RETURNS trigger AS $$
      BEGIN
        RAISE EXCEPTION 'audit_events es append-only (% bloqueado)', TG_OP;
      END;
      $$ LANGUAGE plpgsql;

      CREATE TRIGGER audit_events_no_update_delete
        BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();
      CREATE TRIGGER audit_events_no_truncate
        BEFORE TRUNCATE ON audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();
    `,
  },
  {
    version: '002_human_approvals',
    sql: /* sql */ `
      -- Las herramientas de riesgo alto ya existentes pasan a exigir aprobación (secure by default).
      ALTER TABLE tools ADD COLUMN requires_approval boolean NOT NULL DEFAULT false;
      UPDATE tools SET requires_approval = true WHERE risk_level = 'high';

      CREATE TABLE approval_requests (
        tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        id                 text NOT NULL,
        tool_name          text NOT NULL,
        arguments_hash     text NOT NULL,
        arguments_preview  jsonb NOT NULL,
        requester          jsonb NOT NULL,
        status             text NOT NULL
          CHECK (status IN ('pending', 'approved', 'rejected', 'consumed')),
        created_at         timestamptz NOT NULL,
        expires_at         timestamptz NOT NULL,
        decided_at         timestamptz,
        decided_by         text,
        decision_note      text,
        consumed_at        timestamptz,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE INDEX approval_requests_lookup_idx
        ON approval_requests (tenant_id, (requester->>'subject'), tool_name, arguments_hash)
        WHERE status IN ('pending', 'approved');
      CREATE INDEX approval_requests_inbox_idx ON approval_requests (tenant_id, status, created_at DESC);
    `,
  },
  {
    version: '003_sso_federation',
    sql: /* sql */ `
      -- Usuarios solo-SSO (sin contraseña) y vínculo estable con la identidad del IdP.
      ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
      ALTER TABLE users ADD COLUMN external_id text;
      CREATE UNIQUE INDEX users_external_id_idx ON users (tenant_id, external_id) WHERE external_id IS NOT NULL;

      CREATE TABLE identity_providers (
        tenant_id               text PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
        display_name            text NOT NULL,
        issuer                  text NOT NULL,
        authorization_endpoint  text NOT NULL,
        token_endpoint          text NOT NULL,
        jwks_uri                text NOT NULL,
        client_id               text NOT NULL,
        client_secret           text NOT NULL,
        scopes                  text[] NOT NULL,
        allowed_email_domains   text[] NOT NULL DEFAULT '{}',
        groups_claim            text NOT NULL,
        role_mappings           jsonb NOT NULL DEFAULT '{}',
        jit_provisioning        boolean NOT NULL,
        sync_roles              boolean NOT NULL,
        enforce_sso             boolean NOT NULL,
        enabled                 boolean NOT NULL
      );

      CREATE TABLE sso_states (
        state_hash     text PRIMARY KEY,
        tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        nonce          text NOT NULL,
        code_verifier  text NOT NULL,
        authorization_request  jsonb NOT NULL,
        expires_at     timestamptz NOT NULL
      );
      CREATE INDEX sso_states_expires_idx ON sso_states (expires_at);
    `,
  },
];
