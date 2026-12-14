-- +goose Up
-- +goose StatementBegin
CREATE TABLE IF NOT EXISTS custom_guardrail_rules (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL REFERENCES tenants(id),
    profile_name TEXT NOT NULL DEFAULT 'standard' CHECK (profile_name IN ('standard', 'restricted', 'monitor', 'all')),
    name         TEXT NOT NULL,
    direction    TEXT NOT NULL DEFAULT 'both' CHECK (direction IN ('input', 'output', 'both')),
    match_type   TEXT NOT NULL DEFAULT 'keyword' CHECK (match_type IN ('keyword', 'regex')),
    pattern      TEXT NOT NULL,
    category     TEXT NOT NULL DEFAULT 'CUSTOM_POLICY',
    action       TEXT NOT NULL DEFAULT 'BLOCK' CHECK (action IN ('BLOCK', 'MASK')),
    severity     TEXT NOT NULL DEFAULT 'high' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_custom_guardrail_rules_tenant_profile
    ON custom_guardrail_rules (tenant_id, profile_name, enabled);

GRANT SELECT, INSERT, UPDATE, DELETE ON custom_guardrail_rules TO gateway_app;

ALTER TABLE custom_guardrail_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_guardrail_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON custom_guardrail_rules;
CREATE POLICY tenant_isolation ON custom_guardrail_rules
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- Seed prompt_injection scanner row for every existing security profile
INSERT INTO scanners (tenant_id, profile_id, scanner_id, version, threshold, required, timeout_ms, enabled)
SELECT
    sp.tenant_id,
    sp.id,
    'prompt_injection',
    'v1',
    0.7500,
    TRUE,
    1000,
    CASE WHEN sp.name = 'monitor' THEN FALSE ELSE TRUE END
FROM security_profiles sp
ON CONFLICT (tenant_id, profile_id, scanner_id) DO NOTHING;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DELETE FROM scanners WHERE scanner_id = 'prompt_injection';
DROP TABLE IF EXISTS custom_guardrail_rules;
-- +goose StatementEnd
