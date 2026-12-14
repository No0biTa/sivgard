-- +goose Up
-- +goose StatementBegin
ALTER TABLE models
    ADD COLUMN IF NOT EXISTS input_cost_per_1m NUMERIC(12,6) NOT NULL DEFAULT 0 CHECK (input_cost_per_1m >= 0),
    ADD COLUMN IF NOT EXISTS output_cost_per_1m NUMERIC(12,6) NOT NULL DEFAULT 0 CHECK (output_cost_per_1m >= 0);

ALTER TABLE applications
    ADD COLUMN IF NOT EXISTS monthly_budget_usd NUMERIC(12,4) NOT NULL DEFAULT 0 CHECK (monthly_budget_usd >= 0),
    ADD COLUMN IF NOT EXISTS budget_action TEXT NOT NULL DEFAULT 'warn' CHECK (budget_action IN ('warn', 'block'));

DROP FUNCTION IF EXISTS resolve_api_key_by_hash(TEXT);
CREATE FUNCTION resolve_api_key_by_hash(p_key_hash TEXT)
RETURNS TABLE (
    key_id                 UUID,
    tenant_id              UUID,
    app_id                 UUID,
    roles                  TEXT[],
    expires_at             TIMESTAMPTZ,
    revoked_at             TIMESTAMPTZ,
    tenant_status          TEXT,
    app_status             TEXT,
    app_slug               TEXT,
    key_name               TEXT,
    rate_limit_rpm         INTEGER,
    rate_limit_tpm         INTEGER,
    daily_token_quota      BIGINT,
    allowed_cidrs          TEXT[],
    allowed_models         TEXT[],
    require_hmac_signature BOOLEAN,
    hmac_secret_ciphertext TEXT,
    monthly_budget_usd     DOUBLE PRECISION,
    budget_action          TEXT
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT
        k.id AS key_id,
        k.tenant_id,
        k.app_id,
        k.roles,
        k.expires_at,
        k.revoked_at,
        t.status AS tenant_status,
        a.status AS app_status,
        a.slug AS app_slug,
        k.name AS key_name,
        k.rate_limit_rpm,
        k.rate_limit_tpm,
        k.daily_token_quota,
        k.allowed_cidrs,
        k.allowed_models,
        k.require_hmac_signature,
        k.hmac_secret_ciphertext,
        a.monthly_budget_usd::float8 AS monthly_budget_usd,
        a.budget_action
    FROM api_keys k
    JOIN tenants t ON t.id = k.tenant_id
    JOIN applications a ON a.tenant_id = k.tenant_id AND a.id = k.app_id
    WHERE k.key_hash = p_key_hash
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION resolve_api_key_by_hash(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION resolve_api_key_by_hash(TEXT) TO gateway_app;

CREATE TABLE IF NOT EXISTS admin_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL REFERENCES tenants(id),
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    roles        TEXT[] NOT NULL DEFAULT ARRAY['tenant-admin','policy-approver','auditor','security-analyst'],
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_tokens_tenant_created ON admin_tokens (tenant_id, created_at DESC);

ALTER TABLE admin_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE admin_tokens FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS admin_tokens_tenant_isolation ON admin_tokens;
CREATE POLICY admin_tokens_tenant_isolation ON admin_tokens
    USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE ON admin_tokens TO gateway_app;

DROP FUNCTION IF EXISTS resolve_admin_token_by_hash(TEXT);
CREATE FUNCTION resolve_admin_token_by_hash(p_token_hash TEXT)
RETURNS TABLE (
    id            UUID,
    tenant_id     UUID,
    name          TEXT,
    roles         TEXT[],
    expires_at    TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    tenant_status TEXT
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT
        at.id,
        at.tenant_id,
        at.name,
        at.roles,
        at.expires_at,
        at.revoked_at,
        t.status AS tenant_status
    FROM admin_tokens at
    JOIN tenants t ON t.id = at.tenant_id
    WHERE at.token_hash = p_token_hash
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION resolve_admin_token_by_hash(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION resolve_admin_token_by_hash(TEXT) TO gateway_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP FUNCTION IF EXISTS resolve_admin_token_by_hash(TEXT);
DROP TABLE IF EXISTS admin_tokens;
ALTER TABLE applications
    DROP COLUMN IF EXISTS budget_action,
    DROP COLUMN IF EXISTS monthly_budget_usd;
ALTER TABLE models
    DROP COLUMN IF EXISTS output_cost_per_1m,
    DROP COLUMN IF EXISTS input_cost_per_1m;
-- +goose StatementEnd
