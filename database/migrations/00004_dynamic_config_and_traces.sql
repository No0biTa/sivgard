-- +goose Up
-- +goose StatementBegin
ALTER TABLE scanners
    ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id                  UUID PRIMARY KEY REFERENCES tenants(id),
    capture_sanitized_payloads BOOLEAN NOT NULL DEFAULT TRUE,
    max_body_bytes             INTEGER NOT NULL DEFAULT 262144 CHECK (max_body_bytes >= 4096 AND max_body_bytes <= 10485760),
    request_timeout_ms         INTEGER NOT NULL DEFAULT 30000 CHECK (request_timeout_ms >= 1000 AND request_timeout_ms <= 120000),
    guardrails_timeout_ms      INTEGER NOT NULL DEFAULT 2500 CHECK (guardrails_timeout_ms >= 100 AND guardrails_timeout_ms <= 30000),
    opa_timeout_ms             INTEGER NOT NULL DEFAULT 2000 CHECK (opa_timeout_ms >= 100 AND opa_timeout_ms <= 15000),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS request_traces (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    ai_request_id           UUID NOT NULL UNIQUE,
    input_guardrails_ms     INTEGER NOT NULL DEFAULT 0,
    opa_input_ms            INTEGER NOT NULL DEFAULT 0,
    provider_ms             INTEGER NOT NULL DEFAULT 0,
    output_guardrails_ms    INTEGER NOT NULL DEFAULT 0,
    opa_output_ms           INTEGER NOT NULL DEFAULT 0,
    input_decision          TEXT NOT NULL DEFAULT '',
    output_decision         TEXT NOT NULL DEFAULT '',
    provider_slug           TEXT NOT NULL DEFAULT '',
    upstream_model          TEXT NOT NULL DEFAULT '',
    provider_http_status    INTEGER NOT NULL DEFAULT 0,
    provider_request_json   JSONB,
    provider_response_json  JSONB,
    error_code              TEXT NOT NULL DEFAULT '',
    error_message           TEXT NOT NULL DEFAULT '',
    timeline_json           JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, ai_request_id) REFERENCES ai_requests(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_request_traces_tenant_created
    ON request_traces (tenant_id, created_at DESC);

GRANT SELECT, INSERT, UPDATE ON tenant_settings TO gateway_app;
GRANT SELECT, INSERT ON request_traces TO gateway_app;

DO $$
DECLARE
    tbl TEXT;
    new_tables TEXT[] := ARRAY['tenant_settings', 'request_traces'];
BEGIN
    FOREACH tbl IN ARRAY new_tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)',
            tbl
        );
    END LOOP;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS request_traces;
DROP TABLE IF EXISTS tenant_settings;
ALTER TABLE scanners DROP COLUMN IF EXISTS enabled;
-- +goose StatementEnd
