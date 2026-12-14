package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ai-guardrails/platform/services/gateway/internal/circuitbreaker"
	"github.com/ai-guardrails/platform/services/gateway/internal/config"
	"github.com/ai-guardrails/platform/services/gateway/internal/guardrails"
	"github.com/ai-guardrails/platform/services/gateway/internal/litellm"
	"github.com/ai-guardrails/platform/services/gateway/internal/metrics"
	"github.com/ai-guardrails/platform/services/gateway/internal/opa"
	"github.com/ai-guardrails/platform/services/gateway/internal/providers"
	"github.com/ai-guardrails/platform/services/gateway/internal/ratelimit"
	"github.com/ai-guardrails/platform/services/gateway/internal/server"
	"github.com/ai-guardrails/platform/services/gateway/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("failed to initialize database pool", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	pingCtx, pingCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := pool.Ping(pingCtx); err != nil {
		logger.Warn("initial database ping failed; /readyz will report unavailable until healthy", "error", err)
	}
	pingCancel()

	handler := server.NewRouter(server.Dependencies{
		Store:          store.NewPostgresStore(pool),
		OPA:            opa.NewClient(cfg.OPAURL, cfg.OPATimeout),
		Guardrails:     guardrails.NewClient(cfg.GuardrailsURL, cfg.InternalToken, cfg.GuardrailsTimeout),
		LiteLLM:        litellm.NewClient(cfg.LiteLLMURL, cfg.LiteLLMKey, cfg.RequestTimeout),
		Providers:         providers.NewRouter(cfg.ProviderSecretKey, cfg.RequestTimeout),
		Limiter:           ratelimit.New(),
		Breaker:           circuitbreaker.New(),
		Metrics:           metrics.NewRegistry(),
		Logger:            logger,
		APIKeyPepper:      cfg.APIKeyPepper,
		ProviderSecretKey: cfg.ProviderSecretKey,
		InternalToken:     cfg.InternalToken,
		MaxBodyBytes:      cfg.MaxBodyBytes,
		RequestTimeout:    cfg.RequestTimeout,
	})

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		logger.Info("go enforcement gateway listening", "port", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server failed", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
}
