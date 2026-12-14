package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// Config holds runtime configuration for the Go enforcement gateway.
type Config struct {
	Port              string
	DatabaseURL       string
	APIKeyPepper      string
	ProviderSecretKey string
	LiteLLMURL        string
	LiteLLMKey        string
	OPAURL            string
	GuardrailsURL     string
	InternalToken     string
	MaxBodyBytes      int64
	RequestTimeout    time.Duration
	OPATimeout        time.Duration
	GuardrailsTimeout time.Duration
}

// Load reads gateway configuration from environment variables with safe dev defaults.
func Load() (Config, error) {
	cfg := Config{
		Port:              getEnv("GATEWAY_PORT", "8000"),
		DatabaseURL:       os.Getenv("DATABASE_URL"),
		APIKeyPepper:      os.Getenv("GATEWAY_API_KEY_PEPPER"),
		ProviderSecretKey: os.Getenv("PROVIDER_SECRET_ENCRYPTION_KEY"),
		LiteLLMURL:        getEnv("LITELLM_URL", "http://127.0.0.1:4000"),
		LiteLLMKey:        os.Getenv("LITELLM_MASTER_KEY"),
		OPAURL:            getEnv("OPA_URL", "http://127.0.0.1:8181"),
		GuardrailsURL:     getEnv("GUARDRAILS_URL", "http://127.0.0.1:8001"),
		InternalToken:     os.Getenv("GATEWAY_INTERNAL_TOKEN"),
		MaxBodyBytes:      getEnvInt64("GATEWAY_MAX_BODY_BYTES", 262144),
		RequestTimeout:    time.Duration(getEnvInt64("GATEWAY_REQUEST_TIMEOUT_MS", 30000)) * time.Millisecond,
		OPATimeout:        time.Duration(getEnvInt64("GATEWAY_OPA_TIMEOUT_MS", 2000)) * time.Millisecond,
		GuardrailsTimeout: time.Duration(getEnvInt64("GATEWAY_GUARDRAILS_TIMEOUT_MS", 2500)) * time.Millisecond,
	}

	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}
	if cfg.APIKeyPepper == "" {
		return Config{}, fmt.Errorf("GATEWAY_API_KEY_PEPPER is required")
	}
	if cfg.LiteLLMKey == "" {
		return Config{}, fmt.Errorf("LITELLM_MASTER_KEY is required")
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

func getEnvInt64(key string, fallback int64) int64 {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
