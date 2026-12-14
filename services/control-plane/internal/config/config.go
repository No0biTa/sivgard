package config

import (
	"fmt"
	"os"

	"github.com/google/uuid"
)

type Config struct {
	Port              string
	DatabaseURL       string
	APIKeyPepper      string
	ProviderSecretKey string
	AdminToken        string
	DefaultTenantID   uuid.UUID
	GatewayURL        string
	GatewayChatAPIKey string
	GuardrailsURL     string
	InternalToken     string
	OPAURL            string
}

func Load() (Config, error) {
	tenantRaw := getEnv("DEFAULT_TENANT_ID", "00000000-0000-4000-8000-000000000001")
	tenantID, err := uuid.Parse(tenantRaw)
	if err != nil {
		return Config{}, fmt.Errorf("invalid DEFAULT_TENANT_ID: %w", err)
	}

	cfg := Config{
		Port:              getEnv("CONTROL_PLANE_PORT", "8080"),
		DatabaseURL:       os.Getenv("DATABASE_URL"),
		APIKeyPepper:      os.Getenv("GATEWAY_API_KEY_PEPPER"),
		ProviderSecretKey: os.Getenv("PROVIDER_SECRET_ENCRYPTION_KEY"),
		AdminToken:        os.Getenv("CONTROL_PLANE_ADMIN_TOKEN"),
		DefaultTenantID:   tenantID,
		GatewayURL:        getEnv("GATEWAY_URL", "http://127.0.0.1:8000"),
		GatewayChatAPIKey: getEnv("GATEWAY_CHAT_APP_KEY", "gw_dev_local_test_key_0001"),
		GuardrailsURL:     getEnv("GUARDRAILS_URL", "http://127.0.0.1:8001"),
		InternalToken:   os.Getenv("GATEWAY_INTERNAL_TOKEN"),
		OPAURL:          getEnv("OPA_URL", "http://127.0.0.1:8181"),
	}

	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}
	if cfg.APIKeyPepper == "" {
		return Config{}, fmt.Errorf("GATEWAY_API_KEY_PEPPER is required")
	}
	if cfg.AdminToken == "" {
		return Config{}, fmt.Errorf("CONTROL_PLANE_ADMIN_TOKEN is required")
	}
	if cfg.InternalToken == "" {
		return Config{}, fmt.Errorf("GATEWAY_INTERNAL_TOKEN is required")
	}
	if cfg.ProviderSecretKey == "" {
		cfg.ProviderSecretKey = cfg.APIKeyPepper
	}
	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
