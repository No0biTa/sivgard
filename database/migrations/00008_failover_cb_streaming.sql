-- +goose Up
ALTER TABLE models
    ADD COLUMN IF NOT EXISTS fallback_model_alias TEXT NOT NULL DEFAULT '';

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS allow_buffered_streaming BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS cb_failure_threshold INTEGER NOT NULL DEFAULT 3 CHECK (cb_failure_threshold >= 1 AND cb_failure_threshold <= 50),
    ADD COLUMN IF NOT EXISTS cb_cooldown_seconds INTEGER NOT NULL DEFAULT 30 CHECK (cb_cooldown_seconds >= 5 AND cb_cooldown_seconds <= 600);

-- +goose Down
ALTER TABLE tenant_settings
    DROP COLUMN IF EXISTS cb_cooldown_seconds,
    DROP COLUMN IF EXISTS cb_failure_threshold,
    DROP COLUMN IF EXISTS allow_buffered_streaming;

ALTER TABLE models
    DROP COLUMN IF EXISTS fallback_model_alias;
