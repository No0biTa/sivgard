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

	"github.com/ai-guardrails/platform/services/control-plane/internal/config"
	"github.com/ai-guardrails/platform/services/control-plane/internal/server"
	"github.com/ai-guardrails/platform/services/control-plane/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load control-plane config", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("failed to initialize db pool", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	pgStore := store.NewPostgresStore(pool)
	server.StartOutboxDispatcher(ctx, pgStore, cfg.ProviderSecretKey, logger)

	handler := server.NewRouter(server.Dependencies{
		Store:             pgStore,
		Logger:            logger,
		AdminToken:        cfg.AdminToken,
		APIKeyPepper:      cfg.APIKeyPepper,
		ProviderSecretKey: cfg.ProviderSecretKey,
		DefaultTenant:     cfg.DefaultTenantID,
		GatewayURL:        cfg.GatewayURL,
		GatewayChatAPIKey: cfg.GatewayChatAPIKey,
		GuardrailsURL:     cfg.GuardrailsURL,
		InternalToken:     cfg.InternalToken,
		OPAURL:            cfg.OPAURL,
	})

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		logger.Info("go control-plane listening", "port", cfg.Port)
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
