-- +goose Up
-- +goose StatementBegin
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Tenants & Applications
CREATE TABLE tenants (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE applications (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id),
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, slug)
);

-- 2. API Keys & Role Bindings
CREATE TABLE api_keys (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL,
    app_id      UUID NOT NULL,
    key_hash    TEXT NOT NULL UNIQUE,
    key_prefix  TEXT NOT NULL,
    roles       TEXT[] NOT NULL DEFAULT ARRAY['inference'],
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, app_id) REFERENCES applications(tenant_id, id)
);

CREATE INDEX idx_api_keys_tenant_app ON api_keys (tenant_id, app_id);

CREATE TABLE role_bindings (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id),
    subject     TEXT NOT NULL,
    role        TEXT NOT NULL CHECK (role IN (
        'platform-admin', 'tenant-admin', 'policy-author',
        'policy-approver', 'security-analyst', 'auditor',
        'app-owner', 'read-only'
    )),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, subject, role)
);

-- 3. Providers, Models & Model Routes
CREATE TABLE providers (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id),
    slug            TEXT NOT NULL,
    provider_type   TEXT NOT NULL,
    base_url        TEXT NOT NULL,
    secret_ref      TEXT NOT NULL,
    residency       TEXT NOT NULL DEFAULT 'global',
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, slug)
);

CREATE TABLE models (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL,
    provider_id     UUID NOT NULL,
    model_alias     TEXT NOT NULL,
    upstream_model  TEXT NOT NULL,
    residency       TEXT NOT NULL DEFAULT 'global',
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, model_alias),
    FOREIGN KEY (tenant_id, provider_id) REFERENCES providers(tenant_id, id)
);

CREATE TABLE model_routes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL,
    app_id          UUID NOT NULL,
    model_id        UUID NOT NULL,
    route_policy    TEXT NOT NULL DEFAULT 'primary',
    priority        INTEGER NOT NULL DEFAULT 100,
    residency       TEXT NOT NULL DEFAULT 'global',
    price_version   TEXT NOT NULL DEFAULT 'v1',
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, app_id, model_id),
    FOREIGN KEY (tenant_id, app_id) REFERENCES applications(tenant_id, id),
    FOREIGN KEY (tenant_id, model_id) REFERENCES models(tenant_id, id)
);

-- 4. Security Profiles & Scanners
CREATE TABLE security_profiles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id),
    name            TEXT NOT NULL CHECK (name IN ('standard', 'restricted', 'monitor')),
    strict_buffer   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE scanners (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL,
    profile_id  UUID NOT NULL,
    scanner_id  TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT 'v1',
    threshold   NUMERIC(5, 4) NOT NULL DEFAULT 0.7500,
    required    BOOLEAN NOT NULL DEFAULT TRUE,
    timeout_ms  INTEGER NOT NULL DEFAULT 1500 CHECK (timeout_ms > 0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, profile_id, scanner_id),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES security_profiles(tenant_id, id)
);

-- 5. Immutable Policies, Policy Versions & Bindings
CREATE TABLE policies (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id),
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, slug)
);

CREATE TABLE policy_versions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL,
    policy_id       UUID NOT NULL,
    version         TEXT NOT NULL,
    digest          TEXT NOT NULL,
    bundle_rego     TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('draft', 'active', 'rolled_back', 'revoked')),
    author_sub      TEXT NOT NULL,
    approver_sub    TEXT,
    effective_at    TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, policy_id, version),
    FOREIGN KEY (tenant_id, policy_id) REFERENCES policies(tenant_id, id)
);

CREATE TABLE policy_bindings (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL,
    app_id              UUID NOT NULL,
    policy_version_id   UUID NOT NULL,
    profile_id          UUID NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, app_id, policy_version_id),
    FOREIGN KEY (tenant_id, app_id) REFERENCES applications(tenant_id, id),
    FOREIGN KEY (tenant_id, policy_version_id) REFERENCES policy_versions(tenant_id, id),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES security_profiles(tenant_id, id)
);

-- 6. Inference Requests, Attempts, Security Events & Policy Decisions (NO raw content)
CREATE TABLE ai_requests (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL,
    app_id          UUID NOT NULL,
    request_id      TEXT NOT NULL,
    model_alias     TEXT NOT NULL,
    policy_version  TEXT NOT NULL,
    status          TEXT NOT NULL,
    http_status     INTEGER NOT NULL,
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, request_id),
    FOREIGN KEY (tenant_id, app_id) REFERENCES applications(tenant_id, id)
);

CREATE INDEX idx_ai_requests_tenant_created ON ai_requests (tenant_id, created_at DESC);

CREATE TABLE request_attempts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL,
    ai_request_id   UUID NOT NULL,
    provider_id     UUID NOT NULL,
    attempt_no      INTEGER NOT NULL DEFAULT 1,
    status          TEXT NOT NULL,
    latency_ms      INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, ai_request_id) REFERENCES ai_requests(tenant_id, id),
    FOREIGN KEY (tenant_id, provider_id) REFERENCES providers(tenant_id, id)
);

CREATE TABLE security_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL,
    ai_request_id   UUID NOT NULL,
    direction       TEXT NOT NULL CHECK (direction IN ('input', 'output')),
    category        TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    action          TEXT NOT NULL CHECK (action IN ('ALLOW', 'MASK', 'BLOCK')),
    scanner_id      TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    decision_id     TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, ai_request_id) REFERENCES ai_requests(tenant_id, id)
);

CREATE INDEX idx_security_events_tenant_created ON security_events (tenant_id, created_at DESC);

CREATE TABLE policy_decisions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL,
    ai_request_id   UUID NOT NULL,
    decision_id     TEXT NOT NULL,
    policy_version  TEXT NOT NULL,
    decision        TEXT NOT NULL CHECK (decision IN ('ALLOW', 'MASK', 'BLOCK')),
    mandatory_ok    BOOLEAN NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, ai_request_id) REFERENCES ai_requests(tenant_id, id)
);

-- 7. FinOps: Price Versions, Budgets & Usage Records (numeric/decimal only)
CREATE TABLE price_versions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    model_id                UUID NOT NULL,
    version                 TEXT NOT NULL,
    currency                TEXT NOT NULL DEFAULT 'USD',
    input_price_per_token   NUMERIC(18, 10) NOT NULL,
    output_price_per_token  NUMERIC(18, 10) NOT NULL,
    effective_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, model_id, version),
    FOREIGN KEY (tenant_id, model_id) REFERENCES models(tenant_id, id)
);

CREATE TABLE budgets (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL,
    app_id          UUID NOT NULL,
    currency        TEXT NOT NULL DEFAULT 'USD',
    quota_window    TEXT NOT NULL DEFAULT 'monthly' CHECK (quota_window IN ('daily', 'monthly')),
    hard_limit      NUMERIC(18, 8) NOT NULL,
    soft_limit      NUMERIC(18, 8) NOT NULL,
    reserved_amount NUMERIC(18, 8) NOT NULL DEFAULT 0,
    spent_amount    NUMERIC(18, 8) NOT NULL DEFAULT 0,
    window_start    TIMESTAMPTZ NOT NULL DEFAULT DATE_TRUNC('month', NOW()),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, app_id, quota_window),
    FOREIGN KEY (tenant_id, app_id) REFERENCES applications(tenant_id, id)
);

CREATE TABLE usage_records (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL,
    app_id              UUID NOT NULL,
    attempt_id          UUID NOT NULL,
    price_version_id    UUID,
    prompt_tokens       INTEGER NOT NULL DEFAULT 0,
    completion_tokens   INTEGER NOT NULL DEFAULT 0,
    total_tokens        INTEGER NOT NULL DEFAULT 0,
    currency            TEXT NOT NULL DEFAULT 'USD',
    estimated_cost      NUMERIC(18, 8) NOT NULL DEFAULT 0,
    actual_cost         NUMERIC(18, 8) NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (attempt_id),
    FOREIGN KEY (tenant_id, app_id) REFERENCES applications(tenant_id, id),
    FOREIGN KEY (tenant_id, attempt_id) REFERENCES request_attempts(tenant_id, id),
    FOREIGN KEY (tenant_id, price_version_id) REFERENCES price_versions(tenant_id, id)
);

CREATE INDEX idx_usage_records_tenant_created ON usage_records (tenant_id, created_at DESC);

-- 8. Audit Logs & Transactional Outbox
CREATE TABLE audit_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id),
    event_id        TEXT NOT NULL UNIQUE,
    actor_id        TEXT NOT NULL,
    action          TEXT NOT NULL,
    target          TEXT NOT NULL,
    delivery_status TEXT NOT NULL DEFAULT 'recorded',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_tenant_created ON audit_logs (tenant_id, created_at DESC);

CREATE TABLE outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id),
    topic           TEXT NOT NULL,
    payload_json    JSONB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'dispatched', 'failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    dispatched_at   TIMESTAMPTZ
);

CREATE INDEX idx_outbox_pending ON outbox (status, created_at ASC) WHERE status = 'pending';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS outbox;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS usage_records;
DROP TABLE IF EXISTS budgets;
DROP TABLE IF EXISTS price_versions;
DROP TABLE IF EXISTS policy_decisions;
DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS request_attempts;
DROP TABLE IF EXISTS ai_requests;
DROP TABLE IF EXISTS policy_bindings;
DROP TABLE IF EXISTS policy_versions;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS scanners;
DROP TABLE IF EXISTS security_profiles;
DROP TABLE IF EXISTS model_routes;
DROP TABLE IF EXISTS models;
DROP TABLE IF EXISTS providers;
DROP TABLE IF EXISTS role_bindings;
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS applications;
DROP TABLE IF EXISTS tenants;
-- +goose StatementEnd
