-- Idempotent local development seed data (NO real secrets)
-- Apply after running 00001_initial_schema.sql and 00002_rls_policies.sql.

INSERT INTO tenants (id, slug, name, status)
VALUES ('00000000-0000-4000-8000-000000000001', 'dev-tenant', 'Development Tenant', 'active')
ON CONFLICT (id) DO NOTHING;

INSERT INTO applications (id, tenant_id, slug, name, status)
VALUES (
    '00000000-0000-4000-8000-000000000011',
    '00000000-0000-4000-8000-000000000001',
    'internal-chatbot',
    'Internal Chatbot MVP',
    'active'
)
ON CONFLICT (id) DO NOTHING;

-- Providers: 1) local mock-provider, 2) OpenAI / OpenAI-compatible API
INSERT INTO providers (id, tenant_id, slug, provider_type, base_url, secret_ref, auth_type, residency, status)
VALUES
    (
        '00000000-0000-4000-8000-000000000021',
        '00000000-0000-4000-8000-000000000001',
        'mock-provider',
        'openai-compatible',
        'http://127.0.0.1:18409/v1',
        'env://MOCK_API_KEY',
        'none',
        'local',
        'active'
    ),
    (
        '00000000-0000-4000-8000-000000000022',
        '00000000-0000-4000-8000-000000000001',
        'openai-compat',
        'openai-compatible',
        'https://api.openai.com/v1',
        'env://OPENAI_API_KEY',
        'bearer',
        'global',
        'active'
    )
ON CONFLICT (id) DO NOTHING;

UPDATE providers
SET base_url = 'http://127.0.0.1:18409/v1'
WHERE id = '00000000-0000-4000-8000-000000000021'
  AND base_url = 'http://mock-provider:8090/v1';

-- Models: internal-chat (mock) and openai-chat (external OpenAI-compatible)
INSERT INTO models (id, tenant_id, provider_id, model_alias, upstream_model, residency, status)
VALUES
    (
        '00000000-0000-4000-8000-000000000031',
        '00000000-0000-4000-8000-000000000001',
        '00000000-0000-4000-8000-000000000021',
        'internal-chat',
        'openai/mock-chat',
        'local',
        'active'
    ),
    (
        '00000000-0000-4000-8000-000000000032',
        '00000000-0000-4000-8000-000000000001',
        '00000000-0000-4000-8000-000000000022',
        'openai-chat',
        'openai/gpt-4o-mini',
        'global',
        'active'
    )
ON CONFLICT (id) DO NOTHING;

-- Model routes for internal-chatbot
INSERT INTO model_routes (id, tenant_id, app_id, model_id, route_policy, priority, residency, price_version, status)
VALUES
    (
        '00000000-0000-4000-8000-000000000041',
        '00000000-0000-4000-8000-000000000001',
        '00000000-0000-4000-8000-000000000011',
        '00000000-0000-4000-8000-000000000031',
        'primary',
        10,
        'local',
        'v1',
        'active'
    ),
    (
        '00000000-0000-4000-8000-000000000042',
        '00000000-0000-4000-8000-000000000001',
        '00000000-0000-4000-8000-000000000011',
        '00000000-0000-4000-8000-000000000032',
        'secondary',
        20,
        'global',
        'v1',
        'active'
    )
ON CONFLICT (id) DO NOTHING;

-- Security profiles & mandatory scanners
INSERT INTO security_profiles (id, tenant_id, name, strict_buffer)
VALUES
    ('00000000-0000-4000-8000-000000000051', '00000000-0000-4000-8000-000000000001', 'standard', TRUE),
    ('00000000-0000-4000-8000-000000000052', '00000000-0000-4000-8000-000000000001', 'restricted', TRUE),
    ('00000000-0000-4000-8000-000000000053', '00000000-0000-4000-8000-000000000001', 'monitor', FALSE)
ON CONFLICT (id) DO NOTHING;

INSERT INTO scanners (id, tenant_id, profile_id, scanner_id, version, threshold, required, timeout_ms, enabled)
VALUES
    ('00000000-0000-4000-8000-000000000061', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000051', 'pii', 'v1', 0.7000, TRUE, 1500, TRUE),
    ('00000000-0000-4000-8000-000000000062', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000051', 'secret', 'v1', 0.8000, TRUE, 1000, TRUE),
    ('00000000-0000-4000-8000-000000000063', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000052', 'pii', 'v1', 0.6500, TRUE, 1500, TRUE),
    ('00000000-0000-4000-8000-000000000064', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000052', 'secret', 'v1', 0.7500, TRUE, 1000, TRUE),
    ('00000000-0000-4000-8000-000000000065', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000053', 'pii', 'v1', 0.7000, FALSE, 1500, TRUE),
    ('00000000-0000-4000-8000-000000000066', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000053', 'secret', 'v1', 0.8000, TRUE, 1000, TRUE),
    ('00000000-0000-4000-8000-000000000067', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000051', 'prompt_injection', 'v1', 0.7500, TRUE, 1000, TRUE),
    ('00000000-0000-4000-8000-000000000068', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000052', 'prompt_injection', 'v1', 0.7000, TRUE, 1000, TRUE),
    ('00000000-0000-4000-8000-000000000069', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000053', 'prompt_injection', 'v1', 0.8000, FALSE, 1000, FALSE)
ON CONFLICT DO NOTHING;

INSERT INTO tenant_settings (tenant_id, capture_sanitized_payloads, max_body_bytes, request_timeout_ms, guardrails_timeout_ms, opa_timeout_ms)
VALUES ('00000000-0000-4000-8000-000000000001', TRUE, 262144, 30000, 2500, 2000)
ON CONFLICT (tenant_id) DO NOTHING;

-- Baseline immutable policy v1 bound to internal-chatbot
INSERT INTO policies (id, tenant_id, slug, name)
VALUES ('00000000-0000-4000-8000-000000000071', '00000000-0000-4000-8000-000000000001', 'baseline-guardrails', 'Baseline Guardrails Policy')
ON CONFLICT (id) DO NOTHING;

INSERT INTO policy_versions (id, tenant_id, policy_id, version, digest, bundle_rego, status, author_sub, approver_sub, effective_at)
VALUES (
    '00000000-0000-4000-8000-000000000081',
    '00000000-0000-4000-8000-000000000001',
    '00000000-0000-4000-8000-000000000071',
    'v1',
    'sha256:dev-baseline-v1',
    'package ai.guardrails',
    'active',
    'seed-author',
    'seed-approver',
    NOW()
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO policy_bindings (id, tenant_id, app_id, policy_version_id, profile_id, status)
VALUES (
    '00000000-0000-4000-8000-000000000091',
    '00000000-0000-4000-8000-000000000001',
    '00000000-0000-4000-8000-000000000011',
    '00000000-0000-4000-8000-000000000081',
    '00000000-0000-4000-8000-000000000051',
    'active'
)
ON CONFLICT (id) DO NOTHING;

-- Note on Dev API keys:
-- In Tahap 2, Go Gateway computes HMAC-SHA256(key, GATEWAY_API_KEY_PEPPER).
-- Below is a placeholder deterministic HMAC-SHA256 for local smoke tests where:
--   plaintext dev key = "gw_dev_local_test_key_0001"
--   pepper            = "dev-pepper-change-me-32bytes-min" (from .env.example)
INSERT INTO api_keys (id, tenant_id, app_id, key_hash, key_prefix, roles)
VALUES (
    '00000000-0000-4000-8000-0000000000a1',
    '00000000-0000-4000-8000-000000000001',
    '00000000-0000-4000-8000-000000000011',
    encode(hmac('gw_dev_local_test_key_0001', 'dev-pepper-change-me-32bytes-min', 'sha256'), 'hex'),
    'gw_dev_l',
    ARRAY['inference']
)
ON CONFLICT (id) DO NOTHING;
