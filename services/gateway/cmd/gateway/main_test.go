package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ai-guardrails/platform/services/gateway/internal/server"
	"github.com/ai-guardrails/platform/services/gateway/internal/store"
)

func TestHealthzRouter(t *testing.T) {
	h := server.NewRouter(server.Dependencies{
		Store: store.NewMockStore(),
	})
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}
