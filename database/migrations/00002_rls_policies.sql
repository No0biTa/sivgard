-- +goose Up
-- +goose StatementBegin
-- Create non-superuser, non-BYPASSRLS application role for gateway/control-plane queries
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_app') THEN
        CREATE ROLE gateway_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO gateway_app;

-- Least-privilege table grants (append-only on audit_logs & security_events)
GRANT SELECT, INSERT, UPDATE ON
    tenants, applications, api_keys, role_bindings,
    providers, models, model_routes,
    security_profiles, scanners,
    policies, policy_versions, policy_bindings,
    ai_requests, request_attempts, policy_decisions,
    usage_records, budgets, price_versions, outbox
TO gateway_app;

GRANT SELECT, INSERT ON security_events, audit_logs TO gateway_app;

-- Enable and force Row-Level Security (defense in depth) on all tenant-owned tables
DO $$
DECLARE
    tbl TEXT;
    tenant_tables TEXT[] := ARRAY[
        'applications',
        'api_keys',
        'role_bindings',
        'providers',
        'models',
        'model_routes',
        'security_profiles',
        'scanners',
        'policies',
        'policy_versions',
        'policy_bindings',
        'ai_requests',
        'request_attempts',
        'security_events',
        'policy_decisions',
        'usage_records',
        'budgets',
        'price_versions',
        'audit_logs',
        'outbox'
    ];
BEGIN
    FOREACH tbl IN ARRAY tenant_tables LOOP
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
DO $$
DECLARE
    tbl TEXT;
    tenant_tables TEXT[] := ARRAY[
        'applications',
        'api_keys',
        'role_bindings',
        'providers',
        'models',
        'model_routes',
        'security_profiles',
        'scanners',
        'policies',
        'policy_versions',
        'policy_bindings',
        'ai_requests',
        'request_attempts',
        'security_events',
        'policy_decisions',
        'usage_records',
        'budgets',
        'price_versions',
        'audit_logs',
        'outbox'
    ];
BEGIN
    FOREACH tbl IN ARRAY tenant_tables LOOP
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
        EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', tbl);
    END LOOP;
END
$$;
-- +goose StatementEnd
