package server

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ai-guardrails/platform/services/gateway/internal/auth"
	"github.com/ai-guardrails/platform/services/gateway/internal/metrics"
	"github.com/ai-guardrails/platform/services/gateway/internal/store"
	"github.com/google/uuid"
)

type reqIDContextKey struct{}

var safeRequestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(reqIDContextKey{}).(string); ok && v != "" {
		return v
	}
	return "req_" + strings.ReplaceAll(uuid.NewString(), "-", "")
}

func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if !safeRequestIDPattern.MatchString(reqID) {
			reqID = "req_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		}
		w.Header().Set("X-Request-ID", reqID)
		ctx := context.WithValue(r.Context(), reqIDContextKey{}, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func AuthMiddleware(st store.Store, pepper string, reg *metrics.Registry) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := auth.Authenticate(r.Context(), st, pepper, r.Header.Get("Authorization"), time.Now().UTC())
			if err != nil {
				reqID := RequestIDFromContext(r.Context())
				reg.IncRequest(r.URL.Path, http.StatusUnauthorized)
				writeError(w, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "Invalid or inactive API key", reqID)
				return
			}
			if !auth.VerifyClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), id.AllowedCIDRs) {
				reqID := RequestIDFromContext(r.Context())
				reg.IncRequest(r.URL.Path, http.StatusForbidden)
				writeError(w, http.StatusForbidden, "permission_error", "ip_not_allowed", "Client IP address is not in the API key allowlist", reqID)
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), id)))
		})
	}
}
