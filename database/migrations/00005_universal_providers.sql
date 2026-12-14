-- +goose Up
-- +goose StatementBegin
ALTER TABLE providers
    ADD COLUMN IF NOT EXISTS auth_type TEXT NOT NULL DEFAULT 'bearer'
        CHECK (auth_type IN ('bearer', 'api_key_header', 'none', 'custom_header')),
    ADD COLUMN IF NOT EXISTS auth_header TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS api_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS extra_headers_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS secret_ciphertext TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS secret_last4 TEXT NOT NULL DEFAULT '';

-- Seeded local mock-provider uses auth_type = 'none' for direct HTTP routing without external credentials.
UPDATE providers
SET auth_type = 'none'
WHERE slug = 'mock-provider'
  AND base_url LIKE 'http://mock-provider%';

GRANT SELECT, INSERT, UPDATE, DELETE ON providers TO gateway_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE providers
    DROP COLUMN IF EXISTS secret_last4,
    DROP COLUMN IF EXISTS secret_ciphertext,
    DROP COLUMN IF EXISTS extra_headers_json,
    DROP COLUMN IF EXISTS api_version,
    DROP COLUMN IF EXISTS auth_header,
    DROP COLUMN IF EXISTS auth_type;
-- +goose StatementEnd
