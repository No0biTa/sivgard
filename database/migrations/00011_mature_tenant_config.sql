-- +goose Up
ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS environment TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('development', 'staging', 'production')),
    ADD COLUMN IF NOT EXISTS default_profile TEXT NOT NULL DEFAULT 'standard' CHECK (default_profile IN ('standard', 'restricted', 'monitor')),
    ADD COLUMN IF NOT EXISTS allowed_residencies TEXT[] NOT NULL DEFAULT ARRAY['id-local', 'global', 'ap-southeast-1'],
    ADD COLUMN IF NOT EXISTS audit_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (audit_retention_days BETWEEN 7 AND 3650),
    ADD COLUMN IF NOT EXISTS default_key_expiry_days INTEGER NOT NULL DEFAULT 90 CHECK (default_key_expiry_days BETWEEN 0 AND 3650),
    ADD COLUMN IF NOT EXISTS require_key_expiry BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS enforce_hmac_all_keys BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS tenant_allowed_cidrs TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS tenant_rate_limit_rpm INTEGER NOT NULL DEFAULT 0 CHECK (tenant_rate_limit_rpm >= 0);

-- +goose Down
ALTER TABLE tenant_settings
    DROP COLUMN IF EXISTS tenant_rate_limit_rpm,
    DROP COLUMN IF EXISTS tenant_allowed_cidrs,
    DROP COLUMN IF EXISTS enforce_hmac_all_keys,
    DROP COLUMN IF EXISTS require_key_expiry,
    DROP COLUMN IF EXISTS default_key_expiry_days,
    DROP COLUMN IF EXISTS audit_retention_days,
    DROP COLUMN IF EXISTS allowed_residencies,
    DROP COLUMN IF EXISTS default_profile,
    DROP COLUMN IF EXISTS environment;
