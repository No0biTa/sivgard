-- +goose Up
-- +goose StatementBegin
ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rate_limit_rpm INTEGER NOT NULL DEFAULT 0 CHECK (rate_limit_rpm >= 0),
    ADD COLUMN IF NOT EXISTS rate_limit_tpm INTEGER NOT NULL DEFAULT 0 CHECK (rate_limit_tpm >= 0),
    ADD COLUMN IF NOT EXISTS daily_token_quota BIGINT NOT NULL DEFAULT 0 CHECK (daily_token_quota >= 0),
    ADD COLUMN IF NOT EXISTS allowed_cidrs TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS allowed_models TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS require_hmac_signature BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS hmac_secret_ciphertext TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS hmac_secret_last4 TEXT NOT NULL DEFAULT '';

ALTER TABLE ai_requests
    ADD COLUMN IF NOT EXISTS api_key_id UUID;

CREATE INDEX IF NOT EXISTS idx_ai_requests_tenant_key_created
    ON ai_requests (tenant_id, api_key_id, created_at DESC)
    WHERE api_key_id IS NOT NULL;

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
    hmac_secret_ciphertext TEXT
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
        k.hmac_secret_ciphertext
    FROM api_keys k
    JOIN tenants t ON t.id = k.tenant_id
    JOIN applications a ON a.tenant_id = k.tenant_id AND a.id = k.app_id
    WHERE k.key_hash = p_key_hash
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION resolve_api_key_by_hash(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION resolve_api_key_by_hash(TEXT) TO gateway_app;
GRANT SELECT, INSERT, UPDATE ON api_keys TO gateway_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_ai_requests_tenant_key_created;
ALTER TABLE ai_requests DROP COLUMN IF EXISTS api_key_id;
ALTER TABLE api_keys
    DROP COLUMN IF EXISTS hmac_secret_last4,
    DROP COLUMN IF EXISTS hmac_secret_ciphertext,
    DROP COLUMN IF EXISTS require_hmac_signature,
    DROP COLUMN IF EXISTS allowed_models,
    DROP COLUMN IF EXISTS allowed_cidrs,
    DROP COLUMN IF EXISTS daily_token_quota,
    DROP COLUMN IF EXISTS rate_limit_tpm,
    DROP COLUMN IF EXISTS rate_limit_rpm,
    DROP COLUMN IF EXISTS name;
-- +goose StatementEnd
