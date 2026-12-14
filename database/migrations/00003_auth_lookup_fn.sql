-- +goose Up
-- +goose StatementBegin
-- Create login role gateway_user (non-superuser, non-BYPASSRLS, member of gateway_app)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_user') THEN
        CREATE ROLE gateway_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
            PASSWORD 'dev-gateway-db-password' IN ROLE gateway_app;
    END IF;
END
$$;

-- Controlled SECURITY DEFINER lookup so gateway_user can resolve tenant_id from a hashed API key
-- while keeping FORCE ROW LEVEL SECURITY enabled on all tenant-owned tables.
CREATE OR REPLACE FUNCTION resolve_api_key_by_hash(p_key_hash TEXT)
RETURNS TABLE (
    key_id        UUID,
    tenant_id     UUID,
    app_id        UUID,
    roles         TEXT[],
    expires_at    TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    tenant_status TEXT,
    app_status    TEXT,
    app_slug      TEXT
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
        a.slug AS app_slug
    FROM api_keys k
    JOIN tenants t ON t.id = k.tenant_id
    JOIN applications a ON a.tenant_id = k.tenant_id AND a.id = k.app_id
    WHERE k.key_hash = p_key_hash
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION resolve_api_key_by_hash(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION resolve_api_key_by_hash(TEXT) TO gateway_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
REVOKE EXECUTE ON FUNCTION resolve_api_key_by_hash(TEXT) FROM gateway_app;
DROP FUNCTION IF EXISTS resolve_api_key_by_hash(TEXT);
-- +goose StatementEnd
