-- +goose Up
-- +goose StatementBegin
CREATE TABLE IF NOT EXISTS portal_users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL REFERENCES tenants(id),
    username      TEXT NOT NULL,
    email         TEXT NOT NULL DEFAULT '',
    display_name  TEXT NOT NULL,
    auth_source   TEXT NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local', 'ldap')),
    password_hash TEXT NOT NULL DEFAULT '',
    ldap_dn       TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'power_user')),
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, username)
);

CREATE INDEX IF NOT EXISTS idx_portal_users_tenant_created ON portal_users (tenant_id, created_at DESC);

ALTER TABLE portal_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE portal_users FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS portal_users_tenant_isolation ON portal_users;
CREATE POLICY portal_users_tenant_isolation ON portal_users
    USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON portal_users TO gateway_app;

CREATE TABLE IF NOT EXISTS user_sessions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID NOT NULL REFERENCES tenants(id),
    user_id    UUID NOT NULL REFERENCES portal_users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions (tenant_id, user_id);

ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS user_sessions_tenant_isolation ON user_sessions;
CREATE POLICY user_sessions_tenant_isolation ON user_sessions
    USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON user_sessions TO gateway_app;

DROP FUNCTION IF EXISTS resolve_user_session_by_hash(TEXT);
CREATE FUNCTION resolve_user_session_by_hash(p_token_hash TEXT)
RETURNS TABLE (
    session_id    UUID,
    tenant_id     UUID,
    user_id       UUID,
    username      TEXT,
    email         TEXT,
    display_name  TEXT,
    auth_source   TEXT,
    role          TEXT,
    user_status   TEXT,
    tenant_status TEXT,
    expires_at    TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT
        us.id AS session_id,
        us.tenant_id,
        us.user_id,
        pu.username,
        pu.email,
        pu.display_name,
        pu.auth_source,
        pu.role,
        pu.status AS user_status,
        t.status AS tenant_status,
        us.expires_at,
        us.revoked_at
    FROM user_sessions us
    JOIN portal_users pu ON pu.tenant_id = us.tenant_id AND pu.id = us.user_id
    JOIN tenants t ON t.id = us.tenant_id
    WHERE us.token_hash = p_token_hash
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION resolve_user_session_by_hash(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION resolve_user_session_by_hash(TEXT) TO gateway_app;

CREATE TABLE IF NOT EXISTS chat_conversations (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id),
    user_id     UUID NOT NULL REFERENCES portal_users(id) ON DELETE CASCADE,
    title       TEXT NOT NULL DEFAULT 'New Conversation',
    model_alias TEXT NOT NULL DEFAULT 'internal-chat',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_chat_conversations_user_updated ON chat_conversations (tenant_id, user_id, updated_at DESC);

ALTER TABLE chat_conversations ENABLE ROW LEVEL SECURITY;
ALTER TABLE chat_conversations FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS chat_conversations_tenant_isolation ON chat_conversations;
CREATE POLICY chat_conversations_tenant_isolation ON chat_conversations
    USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON chat_conversations TO gateway_app;

CREATE TABLE IF NOT EXISTS chat_messages (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id              UUID NOT NULL REFERENCES tenants(id),
    conversation_id        UUID NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
    role                   TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'system')),
    content                TEXT NOT NULL DEFAULT '',
    attachments_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    guardrails_status      TEXT NOT NULL DEFAULT 'ALLOW',
    guardrails_detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_id             TEXT NOT NULL DEFAULT '',
    latency_ms             INTEGER NOT NULL DEFAULT 0,
    total_tokens           INTEGER NOT NULL DEFAULT 0,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_chat_messages_conv_created ON chat_messages (tenant_id, conversation_id, created_at ASC);

ALTER TABLE chat_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE chat_messages FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS chat_messages_tenant_isolation ON chat_messages;
CREATE POLICY chat_messages_tenant_isolation ON chat_messages
    USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON chat_messages TO gateway_app;

CREATE TABLE IF NOT EXISTS tenant_ldap_configs (
    tenant_id                UUID PRIMARY KEY REFERENCES tenants(id),
    enabled                  BOOLEAN NOT NULL DEFAULT FALSE,
    host                     TEXT NOT NULL DEFAULT 'ldap.example.local',
    port                     INTEGER NOT NULL DEFAULT 389 CHECK (port BETWEEN 1 AND 65535),
    use_tls                  BOOLEAN NOT NULL DEFAULT FALSE,
    start_tls                BOOLEAN NOT NULL DEFAULT FALSE,
    insecure_skip_verify     BOOLEAN NOT NULL DEFAULT TRUE,
    base_dn                  TEXT NOT NULL DEFAULT 'dc=example,dc=local',
    bind_dn                  TEXT NOT NULL DEFAULT '',
    bind_password_ciphertext TEXT NOT NULL DEFAULT '',
    bind_password_last4      TEXT NOT NULL DEFAULT '',
    user_filter              TEXT NOT NULL DEFAULT '(|(uid=%s)(sAMAccountName=%s)(userPrincipalName=%s)(mail=%s))',
    user_dn_template         TEXT NOT NULL DEFAULT '',
    default_domain           TEXT NOT NULL DEFAULT '',
    auto_provision           BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE tenant_ldap_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_ldap_configs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_ldap_configs_tenant_isolation ON tenant_ldap_configs;
CREATE POLICY tenant_ldap_configs_tenant_isolation ON tenant_ldap_configs
    USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_ldap_configs TO gateway_app;

INSERT INTO tenant_ldap_configs (tenant_id, enabled, host, port)
SELECT id, FALSE, 'ldap.example.local', 389 FROM tenants WHERE slug = 'default-dev' OR id = '00000000-0000-4000-8000-000000000001'
ON CONFLICT (tenant_id) DO NOTHING;

INSERT INTO portal_users (tenant_id, username, email, display_name, auth_source, password_hash, role, status)
SELECT id, 'demo', 'demo@enterprise.local', 'Demo User', 'local',
       'pbkdf2_sha256$100000$0123456789abcdef0123456789abcdef$bc4f7fbee1dfe271c8911716b136fae40ca62613a27f7b16b72222b25f45dd47',
       'user', 'active'
FROM tenants WHERE id = '00000000-0000-4000-8000-000000000001'
ON CONFLICT (tenant_id, username) DO NOTHING;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS tenant_ldap_configs;
DROP TABLE IF EXISTS chat_messages;
DROP TABLE IF EXISTS chat_conversations;
DROP FUNCTION IF EXISTS resolve_user_session_by_hash(TEXT);
DROP TABLE IF EXISTS user_sessions;
DROP TABLE IF EXISTS portal_users;
-- +goose StatementEnd
