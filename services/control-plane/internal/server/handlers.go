package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ai-guardrails/platform/services/control-plane/internal/auth"
	"github.com/ai-guardrails/platform/services/control-plane/internal/secretbox"
	"github.com/ai-guardrails/platform/services/control-plane/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

var (
	safeSlugPattern = regexp.MustCompile(`^[a-z0-9-]+$`)
	safeReqPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

type reqIDKey struct{}

type Dependencies struct {
	Store             store.Store
	Logger            *slog.Logger
	AdminToken        string
	APIKeyPepper      string
	ProviderSecretKey string
	DefaultTenant     uuid.UUID
	GatewayURL        string
	GatewayChatAPIKey string
	GuardrailsURL     string
	InternalToken     string
	OPAURL            string
}

type ControlPlane struct {
	store             store.Store
	logger            *slog.Logger
	adminToken        string
	pepper            string
	providerSecretKey string
	defaultTenant     uuid.UUID
	gatewayURL        string
	gatewayChatAPIKey string
	guardrailsURL     string
	internalToken     string
	opaURL            string
	httpClient        *http.Client
}

func NewRouter(deps Dependencies) http.Handler {
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	secretKey := deps.ProviderSecretKey
	if secretKey == "" {
		secretKey = deps.APIKeyPepper
	}
	gatewayChatKey := deps.GatewayChatAPIKey
	if gatewayChatKey == "" {
		gatewayChatKey = "gw_dev_local_test_key_0001"
	}
	cp := &ControlPlane{
		store:             deps.Store,
		logger:            deps.Logger,
		adminToken:        deps.AdminToken,
		pepper:            deps.APIKeyPepper,
		providerSecretKey: secretKey,
		defaultTenant:     deps.DefaultTenant,
		gatewayURL:        strings.TrimRight(deps.GatewayURL, "/"),
		gatewayChatAPIKey: gatewayChatKey,
		guardrailsURL:     strings.TrimRight(deps.GuardrailsURL, "/"),
		internalToken:     deps.InternalToken,
		opaURL:            strings.TrimRight(deps.OPAURL, "/"),
		httpClient:        &http.Client{Timeout: 30 * time.Second},
	}

	r := chi.NewRouter()
	r.Use(securityHeadersMiddleware)
	r.Use(corsMiddleware)
	r.Use(requestIDMiddleware)

	r.Get("/healthz", cp.handleHealthz)
	r.Get("/readyz", cp.handleReadyz)

	r.Route("/admin/v1", func(ar chi.Router) {
		ar.Use(cp.adminAuthMiddleware)
		ar.Get("/overview", cp.handleOverview)
		ar.Get("/applications", cp.handleListApplications)
		ar.Post("/applications", cp.handleCreateApplication)
		ar.Put("/applications/{id}", cp.handleUpdateApplication)
		ar.Get("/api-keys", cp.handleListAPIKeys)
		ar.Post("/api-keys", cp.handleCreateAPIKey)
		ar.Put("/api-keys/{id}", cp.handleUpdateAPIKey)
		ar.Post("/api-keys/{id}/rotate", cp.handleRotateAPIKey)
		ar.Post("/api-keys/{id}/revoke", cp.handleRevokeAPIKey)
		ar.Get("/admin-tokens", cp.handleListAdminTokens)
		ar.Post("/admin-tokens", cp.handleCreateAdminToken)
		ar.Post("/admin-tokens/{id}/revoke", cp.handleRevokeAdminToken)
		ar.Get("/analytics", cp.handleGetAnalytics)
		ar.Get("/providers", cp.handleListProviders)
		ar.Post("/providers", cp.handleCreateProvider)
		ar.Post("/providers/discover-models", cp.handleDiscoverProviderModels)
		ar.Put("/providers/{id}", cp.handleUpdateProvider)
		ar.Post("/providers/{id}/test", cp.handleTestProvider)
		ar.Post("/providers/{id}/import-models", cp.handleImportProviderModels)
		ar.Get("/models", cp.handleListModels)
		ar.Post("/models", cp.handleCreateModel)
		ar.Put("/models/{id}", cp.handleUpdateModel)
		ar.Get("/routes", cp.handleListRoutes)
		ar.Post("/routes", cp.handleUpsertRoute)
		ar.Put("/routes/{id}", cp.handleUpdateRoute)
		ar.Get("/guardrails", cp.handleListGuardrails)
		ar.Post("/guardrails/dry-run", cp.handleGuardrailsDryRun)
		ar.Get("/guardrails/rules", cp.handleListCustomRules)
		ar.Post("/guardrails/rules", cp.handleCreateCustomRule)
		ar.Put("/guardrails/rules/{id}", cp.handleUpdateCustomRule)
		ar.Delete("/guardrails/rules/{id}", cp.handleDeleteCustomRule)
		ar.Put("/profiles/{id}", cp.handleUpdateProfile)
		ar.Put("/scanners/{id}", cp.handleUpdateScanner)
		ar.Get("/policies", cp.handleListPolicies)
		ar.Post("/policies/{id}/publish", cp.handlePublishPolicy)
		ar.Post("/policy-versions/{id}/activate", cp.handleActivatePolicyVersion)
		ar.Get("/requests", cp.handleListRequests)
		ar.Get("/requests/{request_id}", cp.handleGetRequestTrace)
		ar.Get("/settings", cp.handleGetSettings)
		ar.Put("/settings", cp.handleUpdateSettings)
		ar.Get("/circuit-breakers", cp.handleListCircuitBreakers)
		ar.Post("/circuit-breakers/{slug}/reset", cp.handleResetCircuitBreaker)
		ar.Get("/webhooks", cp.handleListWebhooks)
		ar.Post("/webhooks", cp.handleCreateWebhook)
		ar.Put("/webhooks/{id}", cp.handleUpdateWebhook)
		ar.Delete("/webhooks/{id}", cp.handleDeleteWebhook)
		ar.Post("/webhooks/{id}/test", cp.handleTestWebhook)
		ar.Get("/events", cp.handleListEvents)
		ar.Get("/audit-logs", cp.handleListAuditLogs)
		ar.Post("/playground/chat", cp.handlePlaygroundChat)
		ar.Get("/users", cp.handleAdminListUsers)
		ar.Post("/users", cp.handleAdminCreateUser)
		ar.Put("/users/{id}", cp.handleAdminUpdateUser)
		ar.Delete("/users/{id}", cp.handleAdminDeleteUser)
		ar.Get("/ldap", cp.handleAdminGetLDAP)
		ar.Put("/ldap", cp.handleAdminUpdateLDAP)
		ar.Post("/ldap/test", cp.handleAdminTestLDAP)
	})

	r.Route("/user/v1", func(ur chi.Router) {
		ur.Get("/auth/methods", cp.handleUserAuthMethods)
		ur.Post("/auth/login", cp.handleUserLogin)
		ur.Group(func(pr chi.Router) {
			pr.Use(cp.userAuthMiddleware)
			pr.Post("/auth/logout", cp.handleUserLogout)
			pr.Get("/auth/me", cp.handleUserMe)
			pr.Get("/models", cp.handleUserListModels)
			pr.Get("/conversations", cp.handleUserListConversations)
			pr.Post("/conversations", cp.handleUserCreateConversation)
			pr.Get("/conversations/{id}/messages", cp.handleUserListMessages)
			pr.Delete("/conversations/{id}", cp.handleUserDeleteConversation)
			pr.Post("/files/inspect", cp.handleUserInspectFile)
			pr.Post("/conversations/{id}/messages", cp.handleUserSendMessage)
			pr.Post("/conversations/{id}/messages/stream", cp.handleUserSendMessageStream)
		})
	})

	return r
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(origin))
	var hostPort string
	switch {
	case strings.HasPrefix(lower, "http://"):
		hostPort = strings.TrimPrefix(lower, "http://")
	case strings.HasPrefix(lower, "https://"):
		hostPort = strings.TrimPrefix(lower, "https://")
	default:
		return false
	}
	if strings.Contains(hostPort, "/") {
		return false
	}
	host := hostPort
	if idx := strings.LastIndex(hostPort, ":"); idx >= 0 {
		// Handle bracketed IPv6 if present, e.g. [::1]:18430
		if !strings.Contains(hostPort[idx:], "]") {
			host = hostPort[:idx]
		}
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if host == "ai-guardrails.local" || strings.HasSuffix(host, ".ai-guardrails.local") ||
		host == "ai-gateway.local" || strings.HasSuffix(host, ".ai-gateway.local") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsPrivate() {
		return true
	}
	return false
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if isAllowedOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID, X-Timestamp, X-Signature")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if !safeReqPattern.MatchString(reqID) {
			reqID = "adm_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		}
		w.Header().Set("X-Request-ID", reqID)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), reqIDKey{}, reqID)))
	})
}

func reqIDFromCtx(ctx context.Context) string {
	if v, ok := ctx.Value(reqIDKey{}).(string); ok && v != "" {
		return v
	}
	return "adm_" + strings.ReplaceAll(uuid.NewString(), "-", "")
}

func (cp *ControlPlane) adminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if p, err := auth.AuthenticateAdmin(authHdr, cp.adminToken, cp.defaultTenant); err == nil {
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
			return
		}
		if rawTok, ok := auth.ExtractBearerToken(authHdr); ok && !strings.HasPrefix(rawTok, "gw_") {
			tokHash := auth.HashAPIKey(rawTok, cp.pepper)
			if rec, err := cp.store.ResolveAdminToken(r.Context(), tokHash); err == nil && rec != nil {
				now := time.Now().UTC()
				if rec.TenantStatus == "active" && rec.RevokedAt == nil && (rec.ExpiresAt == nil || rec.ExpiresAt.After(now)) {
					p := auth.AdminPrincipal{
						TenantID: rec.TenantID,
						ActorID:  "admin-token:" + rec.Name,
						Roles:    rec.Roles,
					}
					next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
					return
				}
			}
		}
		writeAdminError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid admin bearer token", reqIDFromCtx(r.Context()))
	})
}

func (cp *ControlPlane) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (cp *ControlPlane) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := cp.store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (cp *ControlPlane) probeHealth(ctx context.Context, url string) string {
	if url == "" {
		return "unconfigured"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "unavailable"
	}
	resp, err := cp.httpClient.Do(req)
	if err != nil {
		return "unavailable"
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
	if resp.StatusCode == http.StatusOK {
		return "ok"
	}
	return "unavailable"
}

func (cp *ControlPlane) handleOverview(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())

	stats, err := cp.store.GetOverview(r.Context(), p.TenantID)
	if err != nil {
		cp.logger.Error("overview query failed", "request_id", reqID, "error", err)
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load overview", reqID)
		return
	}

	probeCtx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()

	dbStatus := "ok"
	if err := cp.store.Ping(probeCtx); err != nil {
		dbStatus = "unavailable"
	}

	services := map[string]string{
		"database":   dbStatus,
		"gateway":    cp.probeHealth(probeCtx, cp.gatewayURL+"/readyz"),
		"guardrails": cp.probeHealth(probeCtx, cp.guardrailsURL+"/readyz"),
		"opa":        cp.probeHealth(probeCtx, cp.opaURL+"/health"),
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"stats":    stats,
		"services": services,
	})
}

func (cp *ControlPlane) handleListApplications(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	apps, err := cp.store.ListApplications(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list applications", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": apps})
}

func (cp *ControlPlane) handleCreateApplication(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())

	var body struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if !safeSlugPattern.MatchString(body.Slug) || len(body.Slug) < 2 || len(body.Slug) > 64 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "slug must match ^[a-z0-9-]+$ (2..64 chars)", reqID)
		return
	}
	if len(strings.TrimSpace(body.Name)) < 2 || len(body.Name) > 128 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "name must be 2..128 chars", reqID)
		return
	}

	app, err := cp.store.CreateApplication(r.Context(), p.TenantID, body.Slug, strings.TrimSpace(body.Name), p.ActorID)
	if err != nil {
		writeAdminError(w, http.StatusConflict, "conflict", "Unable to create application (slug may already exist)", reqID)
		return
	}
	writeJSON(w, http.StatusCreated, app)
}

func (cp *ControlPlane) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	keys, err := cp.store.ListAPIKeys(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list API keys", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": keys})
}

func normalizeAndValidateCIDRs(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if _, err := netip.ParsePrefix(s); err == nil {
			out = append(out, s)
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			if addr.Is4() {
				out = append(out, addr.String()+"/32")
			} else {
				out = append(out, addr.String()+"/128")
			}
			continue
		}
		return nil, errors.New("invalid IP or CIDR entry: " + s)
	}
	return out, nil
}

func cleanStringList(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (cp *ControlPlane) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())

	var body struct {
		AppID                string   `json:"app_id"`
		Name                 string   `json:"name"`
		Roles                []string `json:"roles"`
		ExpiresInDays        int      `json:"expires_in_days"`
		RateLimitRPM         int      `json:"rate_limit_rpm"`
		RateLimitTPM         int      `json:"rate_limit_tpm"`
		DailyTokenQuota      int64    `json:"daily_token_quota"`
		AllowedCIDRs         []string `json:"allowed_cidrs"`
		AllowedModels        []string `json:"allowed_models"`
		RequireHMACSignature bool     `json:"require_hmac_signature"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	appID, err := uuid.Parse(body.AppID)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid app_id UUID", reqID)
		return
	}
	if body.RateLimitRPM < 0 || body.RateLimitTPM < 0 || body.DailyTokenQuota < 0 || body.ExpiresInDays < 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "rate limits, quota, and expires_in_days must be non-negative", reqID)
		return
	}
	cidrs, cidrErr := normalizeAndValidateCIDRs(body.AllowedCIDRs)
	if cidrErr != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", cidrErr.Error(), reqID)
		return
	}
	roles := body.Roles
	if len(roles) == 0 {
		roles = []string{"inference"}
	}

	tenantSettings, _ := cp.store.GetTenantSettings(r.Context(), p.TenantID)
	if tenantSettings != nil {
		if body.ExpiresInDays == 0 && tenantSettings.RequireKeyExpiry {
			if tenantSettings.DefaultKeyExpiryDays > 0 {
				body.ExpiresInDays = tenantSettings.DefaultKeyExpiryDays
			} else {
				writeAdminError(w, http.StatusBadRequest, "invalid_request", "Tenant security policy requires an expiration period for all API keys", reqID)
				return
			}
		}
		if tenantSettings.EnforceHMACAllKeys {
			body.RequireHMACSignature = true
		}
	}

	var expiresAt *time.Time
	if body.ExpiresInDays > 0 {
		t := time.Now().UTC().Add(time.Duration(body.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}

	plain, prefix, hash, err := auth.GenerateAPIKey(cp.pepper)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed generating key", reqID)
		return
	}

	var plainHMAC, hmacCipher, hmacLast4 string
	if body.RequireHMACSignature {
		plainHMAC, err = auth.GenerateHMACSecret()
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed generating HMAC secret", reqID)
			return
		}
		hmacCipher, err = secretbox.Encrypt(plainHMAC, cp.providerSecretKey)
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed encrypting HMAC secret", reqID)
			return
		}
		hmacLast4 = secretbox.Last4(plainHMAC)
	}

	item, err := cp.store.CreateAPIKey(r.Context(), p.TenantID, store.APIKeyCreateInput{
		AppID:                appID,
		Name:                 strings.TrimSpace(body.Name),
		KeyHash:              hash,
		KeyPrefix:            prefix,
		Roles:                roles,
		ExpiresAt:            expiresAt,
		RateLimitRPM:         body.RateLimitRPM,
		RateLimitTPM:         body.RateLimitTPM,
		DailyTokenQuota:      body.DailyTokenQuota,
		AllowedCIDRs:         cidrs,
		AllowedModels:        cleanStringList(body.AllowedModels),
		RequireHMACSignature: body.RequireHMACSignature,
		HMACSecretCiphertext: hmacCipher,
		HMACSecretLast4:      hmacLast4,
	}, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Application not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to create API key", reqID)
		return
	}

	resp := map[string]any{
		"key":           item,
		"plaintext_key": plain,
		"algorithm":     "CSPRNG-SHA256",
	}
	if plainHMAC != "" {
		resp["plaintext_hmac_secret"] = plainHMAC
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (cp *ControlPlane) handleUpdateAPIKey(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	keyID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid key UUID", reqID)
		return
	}

	var body struct {
		Name                 string   `json:"name"`
		ExpiresInDays        int      `json:"expires_in_days"`
		ClearExpiry          bool     `json:"clear_expiry"`
		RateLimitRPM         int      `json:"rate_limit_rpm"`
		RateLimitTPM         int      `json:"rate_limit_tpm"`
		DailyTokenQuota      int64    `json:"daily_token_quota"`
		AllowedCIDRs         []string `json:"allowed_cidrs"`
		AllowedModels        []string `json:"allowed_models"`
		RequireHMACSignature bool     `json:"require_hmac_signature"`
		RotateHMACSecret     bool     `json:"rotate_hmac_secret"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if body.RateLimitRPM < 0 || body.RateLimitTPM < 0 || body.DailyTokenQuota < 0 || body.ExpiresInDays < 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "rate limits, quota, and expires_in_days must be non-negative", reqID)
		return
	}
	cidrs, cidrErr := normalizeAndValidateCIDRs(body.AllowedCIDRs)
	if cidrErr != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", cidrErr.Error(), reqID)
		return
	}

	tenantSettings, _ := cp.store.GetTenantSettings(r.Context(), p.TenantID)
	if tenantSettings != nil {
		if body.ClearExpiry && tenantSettings.RequireKeyExpiry {
			writeAdminError(w, http.StatusBadRequest, "invalid_request", "Tenant security policy prohibits clearing expiration on API keys", reqID)
			return
		}
		if tenantSettings.EnforceHMACAllKeys {
			body.RequireHMACSignature = true
		}
	}

	var expiresAt *time.Time
	if body.ExpiresInDays > 0 {
		t := time.Now().UTC().Add(time.Duration(body.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}

	var plainHMAC, hmacCipher, hmacLast4 string
	if body.RotateHMACSecret {
		plainHMAC, err = auth.GenerateHMACSecret()
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed generating HMAC secret", reqID)
			return
		}
		hmacCipher, err = secretbox.Encrypt(plainHMAC, cp.providerSecretKey)
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed encrypting HMAC secret", reqID)
			return
		}
		hmacLast4 = secretbox.Last4(plainHMAC)
	}

	item, needsInitialSecret, err := cp.store.UpdateAPIKey(r.Context(), p.TenantID, keyID, store.APIKeyUpdateInput{
		Name:                 strings.TrimSpace(body.Name),
		ExpiresAt:            expiresAt,
		ClearExpiry:          body.ClearExpiry,
		RateLimitRPM:         body.RateLimitRPM,
		RateLimitTPM:         body.RateLimitTPM,
		DailyTokenQuota:      body.DailyTokenQuota,
		AllowedCIDRs:         cidrs,
		AllowedModels:        cleanStringList(body.AllowedModels),
		RequireHMACSignature: body.RequireHMACSignature,
		HMACSecretCiphertext: hmacCipher,
		HMACSecretLast4:      hmacLast4,
	}, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "API key not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update API key", reqID)
		return
	}

	// Auto-generate an initial HMAC secret when enabling RequireHMACSignature for the first time
	if body.RequireHMACSignature && !body.RotateHMACSecret && needsInitialSecret {
		plainHMAC, err = auth.GenerateHMACSecret()
		if err == nil {
			hmacCipher, err = secretbox.Encrypt(plainHMAC, cp.providerSecretKey)
			if err == nil {
				hmacLast4 = secretbox.Last4(plainHMAC)
				item, _, _ = cp.store.UpdateAPIKey(r.Context(), p.TenantID, keyID, store.APIKeyUpdateInput{
					Name:                 item.Name,
					ExpiresAt:            item.ExpiresAt,
					RateLimitRPM:         item.RateLimitRPM,
					RateLimitTPM:         item.RateLimitTPM,
					DailyTokenQuota:      item.DailyTokenQuota,
					AllowedCIDRs:         item.AllowedCIDRs,
					AllowedModels:        item.AllowedModels,
					RequireHMACSignature: true,
					HMACSecretCiphertext: hmacCipher,
					HMACSecretLast4:      hmacLast4,
				}, p.ActorID)
			}
		}
	}

	resp := map[string]any{"key": item}
	if plainHMAC != "" {
		resp["plaintext_hmac_secret"] = plainHMAC
	}
	writeJSON(w, http.StatusOK, resp)
}

func (cp *ControlPlane) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	keyID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid key UUID", reqID)
		return
	}
	if err := cp.store.RevokeAPIKey(r.Context(), p.TenantID, keyID, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "API key not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to revoke key", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (cp *ControlPlane) handleListModels(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	items, err := cp.store.ListModelsAndRoutes(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list models", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handleListGuardrails(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	cat, err := cp.store.ListGuardrails(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list guardrails", reqID)
		return
	}
	writeJSON(w, http.StatusOK, cat)
}

func (cp *ControlPlane) handleGuardrailsDryRun(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())

	var body struct {
		Text    string `json:"text"`
		Profile string `json:"profile"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if strings.TrimSpace(body.Text) == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "text is required", reqID)
		return
	}
	profile := body.Profile
	if profile == "" {
		profile = "standard"
	}

	customRules := make([]map[string]string, 0)
	if allRules, rErr := cp.store.ListCustomRules(r.Context(), p.TenantID); rErr == nil {
		for _, cr := range allRules {
			if !cr.Enabled {
				continue
			}
			if cr.ProfileName != "all" && cr.ProfileName != profile {
				continue
			}
			customRules = append(customRules, map[string]string{
				"id":         cr.ID.String(),
				"name":       cr.Name,
				"direction":  cr.Direction,
				"match_type": cr.MatchType,
				"pattern":    cr.Pattern,
				"category":   cr.Category,
				"action":     cr.Action,
				"severity":   cr.Severity,
			})
		}
	}

	inspectPayload, _ := json.Marshal(map[string]any{
		"request_id":     reqID,
		"tenant_id":      p.TenantID.String(),
		"application_id": "portal-dry-run",
		"policy_version": "v1",
		"model_alias":    "internal-chat",
		"profile":        profile,
		"segments": []map[string]string{
			{"id": "m0", "role": "user", "text": body.Text},
		},
		"custom_rules": customRules,
	})

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, cp.guardrailsURL+"/internal/v1/inspect/input", bytes.NewReader(inspectPayload))
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Failed building guardrails dry-run request", reqID)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cp.internalToken)
	req.Header.Set("X-Request-ID", reqID)

	resp, err := cp.httpClient.Do(req)
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Guardrails service unreachable", reqID)
		return
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Failed reading guardrails response", reqID)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(raw)
}

func (cp *ControlPlane) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	items, err := cp.store.ListPolicies(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list policies", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handlePublishPolicy(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())

	policyID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid policy UUID", reqID)
		return
	}

	var body struct {
		Version    string `json:"version"`
		BundleRego string `json:"bundle_rego"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if len(strings.TrimSpace(body.Version)) == 0 || len(body.Version) > 64 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "version is required (1..64 chars)", reqID)
		return
	}

	pv, err := cp.store.PublishPolicyVersion(r.Context(), p.TenantID, policyID, strings.TrimSpace(body.Version), body.BundleRego, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Policy not found", reqID)
			return
		}
		writeAdminError(w, http.StatusConflict, "conflict", "Unable to publish policy version (version may already exist)", reqID)
		return
	}
	writeJSON(w, http.StatusOK, pv)
}

func (cp *ControlPlane) handleListEvents(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))

	items, err := cp.store.ListSecurityEvents(r.Context(), p.TenantID, store.SecurityEventFilter{
		Direction: q.Get("direction"),
		Action:    q.Get("action"),
		Category:  q.Get("category"),
		Limit:     limit,
	})
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list security events", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))

	items, err := cp.store.ListAuditLogs(r.Context(), p.TenantID, limit)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list audit logs", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handlePlaygroundChat(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())

	var body struct {
		APIKey   string           `json:"api_key"`
		Model    string           `json:"model"`
		Messages []map[string]any `json:"messages"`
		Stream   bool             `json:"stream"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if body.Model == "" || len(body.Messages) == 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "model and messages are required", reqID)
		return
	}

	gwPayload, _ := json.Marshal(map[string]any{
		"model":    body.Model,
		"messages": body.Messages,
		"stream":   body.Stream,
	})

	started := time.Now()
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, cp.gatewayURL+"/v1/chat/completions", bytes.NewReader(gwPayload))
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Failed building gateway request", reqID)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if body.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+body.APIKey)
	}

	resp, err := cp.httpClient.Do(req)
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Go Gateway unreachable", reqID)
		return
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Failed reading gateway response", reqID)
		return
	}

	ct := resp.Header.Get("Content-Type")
	if strings.HasPrefix(strings.ToLower(ct), "text/event-stream") {
		rawText := string(raw)
		var chunks []any
		var assembled strings.Builder
		for _, line := range strings.Split(rawText, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload == "" || payload == "[DONE]" {
				continue
			}
			var chunkObj map[string]any
			if json.Unmarshal([]byte(payload), &chunkObj) == nil {
				chunks = append(chunks, chunkObj)
				if choices, ok := chunkObj["choices"].([]any); ok && len(choices) > 0 {
					if ch0, ok := choices[0].(map[string]any); ok {
						if delta, ok := ch0["delta"].(map[string]any); ok {
							if txt, ok := delta["content"].(string); ok {
								assembled.WriteString(txt)
							}
						}
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"http_status":  resp.StatusCode,
			"latency_ms":   time.Since(started).Milliseconds(),
			"content_type": ct,
			"body": map[string]any{
				"stream":            true,
				"chunk_count":       len(chunks),
				"assembled_content": assembled.String(),
				"chunks":            chunks,
				"raw_sse":           rawText,
			},
		})
		return
	}

	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		parsed = string(raw)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"http_status": resp.StatusCode,
		"latency_ms":  time.Since(started).Milliseconds(),
		"body":        parsed,
	})
}

func decodeStrictJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 262144)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAdminError(w http.ResponseWriter, status int, code, message, requestID string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
		"request_id": requestID,
	})
}
