package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

func (cp *ControlPlane) handleListRequests(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	q := r.URL.Query()
	httpStatus, _ := strconv.Atoi(q.Get("http_status"))
	limit, _ := strconv.Atoi(q.Get("limit"))

	items, err := cp.store.ListRequests(r.Context(), p.TenantID, store.RequestFilter{
		Status:     q.Get("status"),
		ModelAlias: q.Get("model_alias"),
		HTTPStatus: httpStatus,
		Limit:      limit,
	})
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list requests", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handleGetRequestTrace(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	targetReqID := chi.URLParam(r, "request_id")
	if targetReqID == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "request_id is required", reqID)
		return
	}

	detail, err := cp.store.GetRequestTraceDetail(r.Context(), p.TenantID, targetReqID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Request trace not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load request trace", reqID)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (cp *ControlPlane) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	settings, err := cp.store.GetTenantSettings(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load tenant settings", reqID)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (cp *ControlPlane) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		TenantName               string   `json:"tenant_name"`
		Environment              string   `json:"environment"`
		DefaultProfile           string   `json:"default_profile"`
		AllowedResidencies       []string `json:"allowed_residencies"`
		AuditRetentionDays       int      `json:"audit_retention_days"`
		DefaultKeyExpiryDays     *int     `json:"default_key_expiry_days"`
		RequireKeyExpiry         bool     `json:"require_key_expiry"`
		EnforceHMACAllKeys       bool     `json:"enforce_hmac_all_keys"`
		TenantAllowedCIDRs       []string `json:"tenant_allowed_cidrs"`
		TenantRateLimitRPM       int      `json:"tenant_rate_limit_rpm"`
		CaptureSanitizedPayloads bool     `json:"capture_sanitized_payloads"`
		MaxBodyBytes             int      `json:"max_body_bytes"`
		RequestTimeoutMS         int      `json:"request_timeout_ms"`
		GuardrailsTimeoutMS      int      `json:"guardrails_timeout_ms"`
		OPATimeoutMS             int      `json:"opa_timeout_ms"`
		AllowBufferedStreaming   bool     `json:"allow_buffered_streaming"`
		CBFailureThreshold       int      `json:"cb_failure_threshold"`
		CBCooldownSeconds        int      `json:"cb_cooldown_seconds"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	existing, _ := cp.store.GetTenantSettings(r.Context(), p.TenantID)

	tenantName := strings.TrimSpace(body.TenantName)
	if len(tenantName) > 128 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "tenant_name must be <= 128 characters", reqID)
		return
	}
	env := strings.ToLower(strings.TrimSpace(body.Environment))
	if env == "" {
		if existing != nil && existing.Environment != "" {
			env = existing.Environment
		} else {
			env = "production"
		}
	}
	if env != "development" && env != "staging" && env != "production" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "environment must be development, staging, or production", reqID)
		return
	}
	defProfile := strings.ToLower(strings.TrimSpace(body.DefaultProfile))
	if defProfile == "" {
		if existing != nil && existing.DefaultProfile != "" {
			defProfile = existing.DefaultProfile
		} else {
			defProfile = "standard"
		}
	}
	if defProfile != "standard" && defProfile != "restricted" && defProfile != "monitor" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "default_profile must be standard, restricted, or monitor", reqID)
		return
	}

	residencies := cleanStringList(body.AllowedResidencies)
	if body.AllowedResidencies == nil {
		if existing != nil && len(existing.AllowedResidencies) > 0 {
			residencies = existing.AllowedResidencies
		} else {
			residencies = []string{"id-local", "global", "ap-southeast-1"}
		}
	}
	if len(residencies) == 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "allowed_residencies must contain at least one residency region", reqID)
		return
	}

	auditDays := body.AuditRetentionDays
	if auditDays == 0 {
		if existing != nil && existing.AuditRetentionDays > 0 {
			auditDays = existing.AuditRetentionDays
		} else {
			auditDays = 90
		}
	}
	if auditDays < 7 || auditDays > 3650 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "audit_retention_days must be between 7 and 3650", reqID)
		return
	}

	defaultExpiryDays := 90
	if existing != nil {
		defaultExpiryDays = existing.DefaultKeyExpiryDays
	}
	if body.DefaultKeyExpiryDays != nil {
		defaultExpiryDays = *body.DefaultKeyExpiryDays
	}
	if defaultExpiryDays < 0 || defaultExpiryDays > 3650 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "default_key_expiry_days must be between 0 and 3650", reqID)
		return
	}

	if body.TenantRateLimitRPM < 0 || body.TenantRateLimitRPM > 1000000 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "tenant_rate_limit_rpm must be between 0 and 1000000", reqID)
		return
	}
	cidrs, cidrErr := normalizeAndValidateCIDRs(body.TenantAllowedCIDRs)
	if cidrErr != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", cidrErr.Error(), reqID)
		return
	}

	if body.CBFailureThreshold == 0 {
		body.CBFailureThreshold = 3
	}
	if body.CBCooldownSeconds == 0 {
		body.CBCooldownSeconds = 30
	}
	if body.MaxBodyBytes < 4096 || body.MaxBodyBytes > 10485760 ||
		body.RequestTimeoutMS < 1000 || body.RequestTimeoutMS > 120000 ||
		body.GuardrailsTimeoutMS < 100 || body.GuardrailsTimeoutMS > 30000 ||
		body.OPATimeoutMS < 100 || body.OPATimeoutMS > 15000 ||
		body.CBFailureThreshold < 1 || body.CBFailureThreshold > 50 ||
		body.CBCooldownSeconds < 5 || body.CBCooldownSeconds > 600 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "Settings values out of allowed bounds", reqID)
		return
	}

	updated, err := cp.store.UpdateTenantSettings(r.Context(), p.TenantID, store.TenantSettingsItem{
		TenantName:               tenantName,
		Environment:              env,
		DefaultProfile:           defProfile,
		AllowedResidencies:       residencies,
		AuditRetentionDays:       auditDays,
		DefaultKeyExpiryDays:     defaultExpiryDays,
		RequireKeyExpiry:         body.RequireKeyExpiry,
		EnforceHMACAllKeys:       body.EnforceHMACAllKeys,
		TenantAllowedCIDRs:       cidrs,
		TenantRateLimitRPM:       body.TenantRateLimitRPM,
		CaptureSanitizedPayloads: body.CaptureSanitizedPayloads,
		MaxBodyBytes:             body.MaxBodyBytes,
		RequestTimeoutMS:         body.RequestTimeoutMS,
		GuardrailsTimeoutMS:      body.GuardrailsTimeoutMS,
		OPATimeoutMS:             body.OPATimeoutMS,
		AllowBufferedStreaming:   body.AllowBufferedStreaming,
		CBFailureThreshold:       body.CBFailureThreshold,
		CBCooldownSeconds:        body.CBCooldownSeconds,
	}, p.ActorID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update tenant settings", reqID)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (cp *ControlPlane) handleUpdateApplication(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	appID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid application UUID", reqID)
		return
	}
	var body struct {
		Name             string  `json:"name"`
		Status           string  `json:"status"`
		ProfileName      string  `json:"profile_name"`
		MonthlyBudgetUSD float64 `json:"monthly_budget_usd"`
		BudgetAction     string  `json:"budget_action"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if body.Status != "active" && body.Status != "suspended" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "status must be active or suspended", reqID)
		return
	}
	if body.MonthlyBudgetUSD < 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "monthly_budget_usd must be non-negative", reqID)
		return
	}
	budgetAction := strings.ToLower(strings.TrimSpace(body.BudgetAction))
	if budgetAction == "" {
		budgetAction = "warn"
	}
	if budgetAction != "warn" && budgetAction != "block" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "budget_action must be warn or block", reqID)
		return
	}
	app, err := cp.store.UpdateApplication(r.Context(), p.TenantID, appID, strings.TrimSpace(body.Name), body.Status, body.ProfileName, body.MonthlyBudgetUSD, budgetAction, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Application or profile not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update application", reqID)
		return
	}
	writeJSON(w, http.StatusOK, app)
}

func (cp *ControlPlane) handleListProviders(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	items, err := cp.store.ListProviders(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list providers", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func normalizeControlPlaneProviderType(pt string) string {
	switch strings.ToLower(strings.TrimSpace(pt)) {
	case "", "openai", "openai-compatible", "openai_compatible":
		return "openai_compatible"
	case "anthropic":
		return "anthropic"
	case "gemini", "google_gemini":
		return "gemini"
	case "azure", "azure_openai", "azure-openai":
		return "azure_openai"
	case "ollama":
		return "ollama"
	case "litellm", "litellm_proxy":
		return "litellm_proxy"
	default:
		return ""
	}
}

func validAuthType(a string) bool {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "bearer", "api_key_header", "none", "custom_header":
		return true
	default:
		return false
	}
}

func (cp *ControlPlane) handleCreateProvider(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		Slug                string            `json:"slug"`
		ProviderType        string            `json:"provider_type"`
		BaseURL             string            `json:"base_url"`
		SecretRef           string            `json:"secret_ref"`
		APIKey              string            `json:"api_key"`
		AuthType            string            `json:"auth_type"`
		AuthHeader          string            `json:"auth_header"`
		APIVersion          string            `json:"api_version"`
		ExtraHeaders        map[string]string `json:"extra_headers"`
		Residency           string            `json:"residency"`
		InitialModelAlias   string            `json:"initial_model_alias"`
		InitialUpstream     string            `json:"initial_upstream_model"`
		BindDefaultApp      bool              `json:"bind_default_app"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	normType := normalizeControlPlaneProviderType(body.ProviderType)
	if !safeSlugPattern.MatchString(body.Slug) || strings.TrimSpace(body.BaseURL) == "" || normType == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "valid slug, base_url, and supported provider_type are required", reqID)
		return
	}
	authType := strings.ToLower(strings.TrimSpace(body.AuthType))
	if authType == "" {
		switch normType {
		case "ollama":
			authType = "none"
		case "anthropic", "gemini", "azure_openai":
			authType = "api_key_header"
		default:
			authType = "bearer"
		}
	}
	if !validAuthType(authType) {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid auth_type", reqID)
		return
	}
	if authType != "none" && strings.TrimSpace(body.APIKey) == "" && strings.TrimSpace(body.SecretRef) == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "either api_key or secret_ref is required unless auth_type=none", reqID)
		return
	}
	if body.SecretRef == "" {
		if body.APIKey != "" {
			body.SecretRef = "encrypted://portal"
		} else {
			body.SecretRef = "none://"
		}
	}
	if body.Residency == "" {
		body.Residency = "global"
	}

	var ciphertext, last4 string
	if strings.TrimSpace(body.APIKey) != "" {
		var err error
		ciphertext, err = secretbox.Encrypt(strings.TrimSpace(body.APIKey), cp.providerSecretKey)
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to encrypt provider API key", reqID)
			return
		}
		last4 = secretbox.Last4(body.APIKey)
	}

	item, err := cp.store.CreateProvider(r.Context(), p.TenantID, store.ProviderUpsertInput{
		Slug:             body.Slug,
		ProviderType:     normType,
		BaseURL:          strings.TrimSpace(body.BaseURL),
		SecretRef:        strings.TrimSpace(body.SecretRef),
		SecretCiphertext: ciphertext,
		SecretLast4:      last4,
		AuthType:         authType,
		AuthHeader:       strings.TrimSpace(body.AuthHeader),
		APIVersion:       strings.TrimSpace(body.APIVersion),
		ExtraHeaders:     body.ExtraHeaders,
		Residency:        body.Residency,
		Status:           "active",
	}, p.ActorID)
	if err != nil {
		writeAdminError(w, http.StatusConflict, "conflict", "Unable to create provider", reqID)
		return
	}

	if strings.TrimSpace(body.InitialModelAlias) != "" && strings.TrimSpace(body.InitialUpstream) != "" {
		mdl, mErr := cp.store.CreateModel(
			r.Context(), p.TenantID, item.ID,
			strings.TrimSpace(body.InitialModelAlias),
			strings.TrimSpace(body.InitialUpstream),
			body.Residency, "", 0, 0, p.ActorID,
		)
		if mErr == nil && body.BindDefaultApp {
			if apps, aErr := cp.store.ListApplications(r.Context(), p.TenantID); aErr == nil && len(apps) > 0 {
				_, _ = cp.store.UpsertModelRoute(r.Context(), p.TenantID, apps[0].ID, mdl.ModelID, "primary", 10, "active", p.ActorID)
			}
		}
	}

	writeJSON(w, http.StatusCreated, item)
}

func (cp *ControlPlane) handleUpdateProvider(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	providerID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid provider UUID", reqID)
		return
	}
	var body struct {
		ProviderType string            `json:"provider_type"`
		BaseURL      string            `json:"base_url"`
		SecretRef    string            `json:"secret_ref"`
		APIKey       string            `json:"api_key"`
		ClearSecret  bool              `json:"clear_secret"`
		AuthType     string            `json:"auth_type"`
		AuthHeader   string            `json:"auth_header"`
		APIVersion   string            `json:"api_version"`
		ExtraHeaders map[string]string `json:"extra_headers"`
		Residency    string            `json:"residency"`
		Status       string            `json:"status"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if body.Status != "active" && body.Status != "disabled" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "status must be active or disabled", reqID)
		return
	}
	normType := ""
	if strings.TrimSpace(body.ProviderType) != "" {
		normType = normalizeControlPlaneProviderType(body.ProviderType)
		if normType == "" {
			writeAdminError(w, http.StatusBadRequest, "invalid_request", "unsupported provider_type", reqID)
			return
		}
	}
	authType := strings.ToLower(strings.TrimSpace(body.AuthType))
	if authType != "" && !validAuthType(authType) {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid auth_type", reqID)
		return
	}

	var ciphertext, last4 string
	if strings.TrimSpace(body.APIKey) != "" {
		ciphertext, err = secretbox.Encrypt(strings.TrimSpace(body.APIKey), cp.providerSecretKey)
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to encrypt provider API key", reqID)
			return
		}
		last4 = secretbox.Last4(body.APIKey)
	}

	if err := cp.store.UpdateProvider(r.Context(), p.TenantID, providerID, store.ProviderUpsertInput{
		ProviderType:     normType,
		BaseURL:          strings.TrimSpace(body.BaseURL),
		SecretRef:        strings.TrimSpace(body.SecretRef),
		SecretCiphertext: ciphertext,
		SecretLast4:      last4,
		ClearSecret:      body.ClearSecret,
		AuthType:         authType,
		AuthHeader:       strings.TrimSpace(body.AuthHeader),
		APIVersion:       strings.TrimSpace(body.APIVersion),
		ExtraHeaders:     body.ExtraHeaders,
		Residency:        body.Residency,
		Status:           body.Status,
	}, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Provider not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update provider", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (cp *ControlPlane) handleTestProvider(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	providerID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid provider UUID", reqID)
		return
	}
	var body struct {
		Model string `json:"model"`
	}
	if r.ContentLength > 0 {
		if err := decodeStrictJSON(r, &body); err != nil {
			writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
			return
		}
	}

	rec, err := cp.store.GetProviderForTest(r.Context(), p.TenantID, providerID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Provider not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load provider", reqID)
		return
	}

	secret, secErr := secretbox.ResolveSecret(rec.Provider.AuthType, rec.SecretCiphertext, rec.Provider.SecretRef, cp.providerSecretKey)
	if secErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            false,
			"provider_type": rec.Provider.ProviderType,
			"target_url":    rec.Provider.BaseURL,
			"http_status":   0,
			"latency_ms":    0,
			"message":       secErr.Error(),
			"sample_models": []string{},
		})
		return
	}

	ptype := normalizeControlPlaneProviderType(rec.Provider.ProviderType)
	if ptype == "" {
		ptype = "openai_compatible"
	}
	targetURL, method, probePayload, probeHeaders := buildProviderProbe(ptype, rec.Provider, secret, strings.TrimSpace(body.Model))

	probeCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	statusCode, respBytes, latency, attempts, err := executeProviderHTTPProbe(
		probeCtx,
		10*time.Second,
		method,
		targetURL,
		probePayload,
		rec.Provider.ExtraHeaders,
		probeHeaders,
		512*1024,
	)
	if errors.Is(err, errInvalidProviderProbeURL) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            false,
			"provider_type": ptype,
			"target_url":    targetURL,
			"http_status":   0,
			"latency_ms":    0,
			"message":       "Invalid provider URL",
			"sample_models": []string{},
		})
		return
	}

	models := extractProbeModels(respBytes)
	ok := err == nil && statusCode >= 200 && statusCode < 300
	msg := "Connection verified"
	if ok && attempts > 1 {
		msg = "Connection verified (recovered after transient upstream reset)"
	}

	// Fallback: if GET /models failed with transient gateway error (502/503/504) or unsupported
	// route (404/405), probe an active configured model for this provider via chat completion.
	if !ok && strings.TrimSpace(body.Model) == "" &&
		(err != nil || statusCode == http.StatusNotFound || statusCode == http.StatusMethodNotAllowed ||
			statusCode == http.StatusBadGateway || statusCode == http.StatusServiceUnavailable || statusCode == http.StatusGatewayTimeout) {
		if allModels, mErr := cp.store.ListModelsAndRoutes(r.Context(), p.TenantID); mErr == nil {
			var candidate string
			var configuredModels []string
			for _, m := range allModels {
				if !strings.EqualFold(m.ProviderSlug, rec.Provider.Slug) || m.ModelStatus != "active" {
					continue
				}
				um := strings.TrimSpace(m.UpstreamModel)
				if um == "" {
					continue
				}
				if len(configuredModels) < 6 {
					configuredModels = append(configuredModels, um)
				}
				if candidate == "" || (strings.EqualFold(candidate, "auto") && !strings.EqualFold(um, "auto")) {
					candidate = um
				}
			}
			if candidate != "" {
				fbURL, fbMethod, fbPayload, fbHeaders := buildProviderProbe(ptype, rec.Provider, secret, candidate)
				fbStatus, fbBytes, fbLatency, _, fbErr := executeProviderHTTPProbe(
					probeCtx,
					12*time.Second,
					fbMethod,
					fbURL,
					fbPayload,
					rec.Provider.ExtraHeaders,
					fbHeaders,
					512*1024,
				)
				if fbErr == nil && fbStatus >= 200 && fbStatus < 300 {
					targetURL = fbURL
					statusCode = fbStatus
					latency = fbLatency
					respBytes = fbBytes
					ok = true
					msg = fmt.Sprintf("Connection verified via model %s", candidate)
					if len(models) == 0 {
						models = configuredModels
					}
				}
			}
		}
	}

	if err != nil && !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            false,
			"provider_type": ptype,
			"target_url":    targetURL,
			"http_status":   0,
			"latency_ms":    latency,
			"message":       "Connection failed: " + err.Error(),
			"sample_models": []string{},
		})
		return
	}

	if !ok {
		snippet := strings.Join(strings.Fields(string(respBytes)), " ")
		if len(snippet) > 200 {
			snippet = snippet[:200] + "..."
		}
		if snippet == "" {
			msg = fmt.Sprintf("Upstream returned HTTP %d", statusCode)
		} else {
			msg = fmt.Sprintf("HTTP %d: %s", statusCode, snippet)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            ok,
		"provider_type": ptype,
		"target_url":    targetURL,
		"http_status":   statusCode,
		"latency_ms":    latency,
		"message":       msg,
		"sample_models": models,
	})
}

var errInvalidProviderProbeURL = errors.New("invalid provider URL")

func newProviderProbeTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
}

func shouldRetryProviderProbe(statusCode int, err error) bool {
	if err != nil {
		return true
	}
	return statusCode == http.StatusBadGateway || statusCode == http.StatusServiceUnavailable || statusCode == http.StatusGatewayTimeout
}

func executeProviderHTTPProbe(
	parentCtx context.Context,
	timeout time.Duration,
	method, targetURL string,
	payload []byte,
	extraHeaders, probeHeaders map[string]string,
	maxReadBytes int64,
) (int, []byte, int, int, error) {
	if _, reqErr := http.NewRequestWithContext(parentCtx, method, targetURL, nil); reqErr != nil {
		return 0, nil, 0, 0, fmt.Errorf("%w: %v", errInvalidProviderProbeURL, reqErr)
	}

	var lastStatus int
	var lastBytes []byte
	var lastLatency int
	var lastErr error
	attempts := 0

	for attempt := 1; attempt <= 2; attempt++ {
		attempts = attempt
		transport := newProviderProbeTransport()
		client := &http.Client{
			Timeout:   timeout,
			Transport: transport,
		}

		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, reqErr := http.NewRequestWithContext(parentCtx, method, targetURL, reader)
		if reqErr != nil {
			transport.CloseIdleConnections()
			return 0, nil, 0, attempt, fmt.Errorf("%w: %v", errInvalidProviderProbeURL, reqErr)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "AI-Guardrails-ControlPlane/1.0")
		req.Header.Set("Connection", "close")
		for k, v := range extraHeaders {
			if strings.TrimSpace(k) != "" {
				req.Header.Set(k, v)
			}
		}
		for k, v := range probeHeaders {
			req.Header.Set(k, v)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		started := time.Now()
		resp, doErr := client.Do(req)
		lastLatency = int(time.Since(started).Milliseconds())
		if doErr != nil {
			transport.CloseIdleConnections()
			lastStatus = 0
			lastBytes = nil
			lastErr = doErr
		} else {
			lastBytes, _ = io.ReadAll(io.LimitReader(resp.Body, maxReadBytes))
			_ = resp.Body.Close()
			transport.CloseIdleConnections()
			lastStatus = resp.StatusCode
			lastErr = nil
		}

		if !shouldRetryProviderProbe(lastStatus, lastErr) || attempt == 2 || parentCtx.Err() != nil {
			break
		}

		timer := time.NewTimer(350 * time.Millisecond)
		select {
		case <-parentCtx.Done():
			timer.Stop()
			return lastStatus, lastBytes, lastLatency, attempt, lastErr
		case <-timer.C:
		}
	}

	return lastStatus, lastBytes, lastLatency, attempts, lastErr
}

func buildProviderProbe(ptype string, prv store.ProviderItem, secret, model string) (string, string, []byte, map[string]string) {
	base := strings.TrimRight(strings.TrimSpace(prv.BaseURL), "/")
	headers := map[string]string{}
	applyProbeAuth := func(defaultHeader string) {
		if strings.EqualFold(prv.AuthType, "none") || secret == "" {
			return
		}
		h := strings.TrimSpace(prv.AuthHeader)
		switch strings.ToLower(strings.TrimSpace(prv.AuthType)) {
		case "api_key_header", "custom_header":
			if h == "" {
				h = defaultHeader
			}
			headers[h] = secret
		default:
			if defaultHeader == "x-api-key" || defaultHeader == "x-goog-api-key" || defaultHeader == "api-key" {
				if h == "" {
					h = defaultHeader
				}
				headers[h] = secret
				return
			}
			if h == "" || strings.EqualFold(h, "Authorization") {
				headers["Authorization"] = "Bearer " + secret
			} else {
				headers[h] = secret
			}
		}
	}

	switch ptype {
	case "ollama":
		applyProbeAuth("Authorization")
		if model != "" {
			payload, _ := json.Marshal(map[string]any{
				"model":    strings.TrimPrefix(model, "ollama/"),
				"messages": []map[string]string{{"role": "user", "content": "ping"}},
				"stream":   false,
			})
			return base + "/api/chat", http.MethodPost, payload, headers
		}
		return base + "/api/tags", http.MethodGet, nil, headers
	case "gemini":
		applyProbeAuth("x-goog-api-key")
		apiBase := base
		if !strings.Contains(apiBase, "/v1beta") && !strings.Contains(apiBase, "/v1") {
			apiBase += "/v1beta"
		}
		if model != "" {
			m := strings.TrimPrefix(strings.TrimPrefix(model, "gemini/"), "models/")
			payload, _ := json.Marshal(map[string]any{
				"contents": []map[string]any{{"role": "user", "parts": []map[string]string{{"text": "ping"}}}},
			})
			return apiBase + "/models/" + m + ":generateContent", http.MethodPost, payload, headers
		}
		return apiBase + "/models", http.MethodGet, nil, headers
	case "anthropic":
		applyProbeAuth("x-api-key")
		ver := prv.APIVersion
		if ver == "" {
			ver = "2023-06-01"
		}
		headers["anthropic-version"] = ver
		apiBase := base
		if !strings.Contains(apiBase, "/v1") {
			apiBase += "/v1"
		}
		if model != "" {
			payload, _ := json.Marshal(map[string]any{
				"model":      strings.TrimPrefix(model, "anthropic/"),
				"max_tokens": 8,
				"messages":   []map[string]string{{"role": "user", "content": "ping"}},
			})
			return apiBase + "/messages", http.MethodPost, payload, headers
		}
		return apiBase + "/models", http.MethodGet, nil, headers
	case "azure_openai":
		if strings.EqualFold(prv.AuthType, "bearer") {
			applyProbeAuth("Authorization")
		} else {
			applyProbeAuth("api-key")
		}
		ver := prv.APIVersion
		if ver == "" {
			ver = "2024-06-01"
		}
		if model != "" {
			payload, _ := json.Marshal(map[string]any{
				"messages":   []map[string]string{{"role": "user", "content": "ping"}},
				"max_tokens": 8,
			})
			return fmt.Sprintf("%s/openai/deployments/%s/chat/completions?api-version=%s", base, model, ver), http.MethodPost, payload, headers
		}
		return fmt.Sprintf("%s/openai/models?api-version=%s", base, ver), http.MethodGet, nil, headers
	case "litellm_proxy":
		applyProbeAuth("Authorization")
		return base + "/health/liveliness", http.MethodGet, nil, headers
	default: // openai_compatible
		applyProbeAuth("Authorization")
		apiBase := base
		if !strings.HasSuffix(apiBase, "/v1") && !strings.Contains(apiBase, "/v1/") {
			apiBase += "/v1"
		}
		if model != "" {
			payload, _ := json.Marshal(map[string]any{
				"model":      strings.TrimPrefix(model, "openai/"),
				"messages":   []map[string]string{{"role": "user", "content": "ping"}},
				"max_tokens": 8,
			})
			return apiBase + "/chat/completions", http.MethodPost, payload, headers
		}
		return apiBase + "/models", http.MethodGet, nil, headers
	}
}

func extractProbeModels(body []byte) []string {
	var parsed struct {
		Data   []struct{ ID string `json:"id"` } `json:"data"`
		Models []struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return []string{}
	}
	out := make([]string, 0, 12)
	for _, d := range parsed.Data {
		if d.ID != "" {
			out = append(out, d.ID)
			if len(out) >= 12 {
				return out
			}
		}
	}
	for _, m := range parsed.Models {
		val := m.ID
		if val == "" {
			val = m.Name
		}
		if val != "" {
			out = append(out, val)
			if len(out) >= 12 {
				return out
			}
		}
	}
	return out
}

func (cp *ControlPlane) handleDiscoverProviderModels(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		ProviderID   string            `json:"provider_id"`
		ProviderType string            `json:"provider_type"`
		BaseURL      string            `json:"base_url"`
		AuthType     string            `json:"auth_type"`
		AuthHeader   string            `json:"auth_header"`
		APIVersion   string            `json:"api_version"`
		APIKey       string            `json:"api_key"`
		SecretRef    string            `json:"secret_ref"`
		ExtraHeaders map[string]string `json:"extra_headers"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}

	var prv store.ProviderItem
	var secretCiphertext string
	if strings.TrimSpace(body.ProviderID) != "" {
		providerID, err := uuid.Parse(strings.TrimSpace(body.ProviderID))
		if err != nil {
			writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid provider_id UUID", reqID)
			return
		}
		rec, err := cp.store.GetProviderForTest(r.Context(), p.TenantID, providerID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeAdminError(w, http.StatusNotFound, "not_found", "Provider not found", reqID)
				return
			}
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load provider", reqID)
			return
		}
		prv = rec.Provider
		secretCiphertext = rec.SecretCiphertext
		if strings.TrimSpace(body.BaseURL) != "" {
			prv.BaseURL = strings.TrimSpace(body.BaseURL)
		}
		if strings.TrimSpace(body.ProviderType) != "" {
			prv.ProviderType = body.ProviderType
		}
		if strings.TrimSpace(body.AuthType) != "" {
			prv.AuthType = body.AuthType
		}
	} else {
		if strings.TrimSpace(body.BaseURL) == "" {
			writeAdminError(w, http.StatusBadRequest, "invalid_request", "provider_id or base_url is required", reqID)
			return
		}
		prv = store.ProviderItem{
			ProviderType: body.ProviderType,
			BaseURL:      strings.TrimSpace(body.BaseURL),
			AuthType:     strings.TrimSpace(body.AuthType),
			AuthHeader:   strings.TrimSpace(body.AuthHeader),
			APIVersion:   strings.TrimSpace(body.APIVersion),
			SecretRef:    strings.TrimSpace(body.SecretRef),
			ExtraHeaders: body.ExtraHeaders,
		}
		if prv.AuthType == "" {
			prv.AuthType = "bearer"
		}
	}

	var secret string
	var secErr error
	if strings.TrimSpace(body.APIKey) != "" {
		secret = strings.TrimSpace(body.APIKey)
	} else {
		secret, secErr = secretbox.ResolveSecret(prv.AuthType, secretCiphertext, prv.SecretRef, cp.providerSecretKey)
		if secErr != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":          false,
				"target_url":  prv.BaseURL,
				"http_status": 0,
				"latency_ms":  0,
				"message":     secErr.Error(),
				"models":      []any{},
			})
			return
		}
	}

	ptype := normalizeControlPlaneProviderType(prv.ProviderType)
	if ptype == "" {
		ptype = "openai_compatible"
	}
	targetURL, method, payload, hdrs := buildProviderProbe(ptype, prv, secret, "")
	if ptype == "litellm_proxy" {
		base := strings.TrimRight(strings.TrimSpace(prv.BaseURL), "/")
		if !strings.HasSuffix(base, "/v1") {
			base += "/v1"
		}
		targetURL = base + "/models"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 16*time.Second)
	defer cancel()

	statusCode, respBytes, latency, _, err := executeProviderHTTPProbe(
		ctx,
		12*time.Second,
		method,
		targetURL,
		payload,
		prv.ExtraHeaders,
		hdrs,
		2*1024*1024,
	)
	if errors.Is(err, errInvalidProviderProbeURL) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          false,
			"target_url":  targetURL,
			"http_status": 0,
			"latency_ms":  0,
			"message":     "Invalid provider URL",
			"models":      []any{},
		})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          false,
			"target_url":  targetURL,
			"http_status": 0,
			"latency_ms":  latency,
			"message":     "Connection failed: " + err.Error(),
			"models":      []any{},
		})
		return
	}

	ok := statusCode >= 200 && statusCode < 300
	discovered := extractDiscoveredModels(respBytes, 200)
	msg := fmt.Sprintf("Discovered %d model(s)", len(discovered))
	if !ok {
		snippet := strings.Join(strings.Fields(string(respBytes)), " ")
		if len(snippet) > 220 {
			snippet = snippet[:220] + "..."
		}
		msg = fmt.Sprintf("HTTP %d: %s", statusCode, snippet)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          ok,
		"target_url":  targetURL,
		"http_status": statusCode,
		"latency_ms":  latency,
		"message":     msg,
		"models":      discovered,
	})
}

type discoveredModelItem struct {
	ID      string `json:"id"`
	OwnedBy string `json:"owned_by,omitempty"`
}

func extractDiscoveredModels(body []byte, limit int) []discoveredModelItem {
	var parsed struct {
		Data []struct {
			ID      string `json:"id"`
			OwnedBy string `json:"owned_by"`
		} `json:"data"`
		Models []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return []discoveredModelItem{}
	}
	out := make([]discoveredModelItem, 0, len(parsed.Data)+len(parsed.Models))
	seen := make(map[string]struct{})
	for _, d := range parsed.Data {
		id := strings.TrimSpace(d.ID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, discoveredModelItem{ID: id, OwnedBy: d.OwnedBy})
		if len(out) >= limit {
			return out
		}
	}
	for _, m := range parsed.Models {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			id = strings.TrimPrefix(strings.TrimSpace(m.Name), "models/")
		}
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, discoveredModelItem{ID: id})
		if len(out) >= limit {
			return out
		}
	}
	return out
}

func (cp *ControlPlane) handleImportProviderModels(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	providerID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid provider UUID", reqID)
		return
	}
	var body struct {
		Models []struct {
			ModelAlias    string `json:"model_alias"`
			UpstreamModel string `json:"upstream_model"`
			Residency     string `json:"residency"`
		} `json:"models"`
		BindDefaultApp bool `json:"bind_default_app"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if len(body.Models) == 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "models list is required", reqID)
		return
	}

	var defaultAppID uuid.UUID
	if body.BindDefaultApp {
		if apps, aErr := cp.store.ListApplications(r.Context(), p.TenantID); aErr == nil && len(apps) > 0 {
			defaultAppID = apps[0].ID
		}
	}

	imported := 0
	skipped := 0
	createdItems := make([]store.ModelRouteItem, 0, len(body.Models))
	for _, m := range body.Models {
		alias := strings.TrimSpace(m.ModelAlias)
		upstream := strings.TrimSpace(m.UpstreamModel)
		if alias == "" || upstream == "" {
			skipped++
			continue
		}
		residency := strings.TrimSpace(m.Residency)
		if residency == "" {
			residency = "global"
		}
		item, cErr := cp.store.CreateModel(r.Context(), p.TenantID, providerID, alias, upstream, residency, "", 0, 0, p.ActorID)
		if cErr != nil {
			if errors.Is(cErr, store.ErrNotFound) {
				writeAdminError(w, http.StatusNotFound, "not_found", "Provider not found", reqID)
				return
			}
			skipped++
			continue
		}
		imported++
		createdItems = append(createdItems, *item)
		if body.BindDefaultApp && defaultAppID != uuid.Nil {
			_, _ = cp.store.UpsertModelRoute(r.Context(), p.TenantID, defaultAppID, item.ModelID, "primary", 10, "active", p.ActorID)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"imported": imported,
		"skipped":  skipped,
		"items":    createdItems,
	})
}

func (cp *ControlPlane) handleListCustomRules(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	items, err := cp.store.ListCustomRules(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list custom guardrail rules", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func validateCustomRuleInput(profile, name, direction, matchType, pattern, category, action, severity string) (store.CustomGuardrailRuleItem, error) {
	if profile == "" {
		profile = "standard"
	}
	switch profile {
	case "standard", "restricted", "monitor", "all":
	default:
		return store.CustomGuardrailRuleItem{}, errors.New("profile_name must be standard, restricted, monitor, or all")
	}
	if strings.TrimSpace(name) == "" || strings.TrimSpace(pattern) == "" {
		return store.CustomGuardrailRuleItem{}, errors.New("name and pattern are required")
	}
	if direction == "" {
		direction = "both"
	}
	if direction != "input" && direction != "output" && direction != "both" {
		return store.CustomGuardrailRuleItem{}, errors.New("direction must be input, output, or both")
	}
	if matchType == "" {
		matchType = "keyword"
	}
	if matchType != "keyword" && matchType != "regex" {
		return store.CustomGuardrailRuleItem{}, errors.New("match_type must be keyword or regex")
	}
	if matchType == "regex" {
		if _, err := regexp.Compile(pattern); err != nil {
			return store.CustomGuardrailRuleItem{}, errors.New("invalid regular expression: " + err.Error())
		}
	}
	if strings.TrimSpace(category) == "" {
		category = "CUSTOM_POLICY"
	}
	action = strings.ToUpper(strings.TrimSpace(action))
	if action == "" {
		action = "BLOCK"
	}
	if action != "BLOCK" && action != "MASK" {
		return store.CustomGuardrailRuleItem{}, errors.New("action must be BLOCK or MASK")
	}
	if severity == "" {
		severity = "high"
	}
	switch severity {
	case "low", "medium", "high", "critical":
	default:
		return store.CustomGuardrailRuleItem{}, errors.New("severity must be low, medium, high, or critical")
	}
	return store.CustomGuardrailRuleItem{
		ProfileName: profile,
		Name:        strings.TrimSpace(name),
		Direction:   direction,
		MatchType:   matchType,
		Pattern:     pattern,
		Category:    strings.ToUpper(strings.TrimSpace(category)),
		Action:      action,
		Severity:    severity,
	}, nil
}

func (cp *ControlPlane) handleCreateCustomRule(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		ProfileName string `json:"profile_name"`
		Name        string `json:"name"`
		Direction   string `json:"direction"`
		MatchType   string `json:"match_type"`
		Pattern     string `json:"pattern"`
		Category    string `json:"category"`
		Action      string `json:"action"`
		Severity    string `json:"severity"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	rule, err := validateCustomRuleInput(body.ProfileName, body.Name, body.Direction, body.MatchType, body.Pattern, body.Category, body.Action, body.Severity)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	rule.Enabled = true
	if body.Enabled != nil {
		rule.Enabled = *body.Enabled
	}
	created, err := cp.store.CreateCustomRule(r.Context(), p.TenantID, rule, p.ActorID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to create custom guardrail rule", reqID)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (cp *ControlPlane) handleUpdateCustomRule(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	ruleID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid rule UUID", reqID)
		return
	}
	var body struct {
		ProfileName string `json:"profile_name"`
		Name        string `json:"name"`
		Direction   string `json:"direction"`
		MatchType   string `json:"match_type"`
		Pattern     string `json:"pattern"`
		Category    string `json:"category"`
		Action      string `json:"action"`
		Severity    string `json:"severity"`
		Enabled     bool   `json:"enabled"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	rule, err := validateCustomRuleInput(body.ProfileName, body.Name, body.Direction, body.MatchType, body.Pattern, body.Category, body.Action, body.Severity)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	rule.Enabled = body.Enabled
	updated, err := cp.store.UpdateCustomRule(r.Context(), p.TenantID, ruleID, rule, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Custom guardrail rule not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update custom guardrail rule", reqID)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (cp *ControlPlane) handleDeleteCustomRule(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	ruleID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid rule UUID", reqID)
		return
	}
	if err := cp.store.DeleteCustomRule(r.Context(), p.TenantID, ruleID, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Custom guardrail rule not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to delete custom guardrail rule", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (cp *ControlPlane) handleCreateModel(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		ProviderID         string  `json:"provider_id"`
		ModelAlias         string  `json:"model_alias"`
		UpstreamModel      string  `json:"upstream_model"`
		Residency          string  `json:"residency"`
		FallbackModelAlias string  `json:"fallback_model_alias"`
		InputCostPer1M     float64 `json:"input_cost_per_1m"`
		OutputCostPer1M    float64 `json:"output_cost_per_1m"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	providerID, err := uuid.Parse(body.ProviderID)
	alias := strings.TrimSpace(body.ModelAlias)
	upstream := strings.TrimSpace(body.UpstreamModel)
	fallbackAlias := strings.TrimSpace(body.FallbackModelAlias)
	if err != nil || alias == "" || upstream == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "valid provider_id, model_alias, and upstream_model are required", reqID)
		return
	}
	if body.InputCostPer1M < 0 || body.OutputCostPer1M < 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "model token costs must be non-negative", reqID)
		return
	}
	if fallbackAlias != "" && fallbackAlias == alias {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "fallback_model_alias cannot match model_alias", reqID)
		return
	}
	if body.Residency == "" {
		body.Residency = "global"
	}
	item, err := cp.store.CreateModel(r.Context(), p.TenantID, providerID, alias, upstream, body.Residency, fallbackAlias, body.InputCostPer1M, body.OutputCostPer1M, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Provider not found", reqID)
			return
		}
		writeAdminError(w, http.StatusConflict, "conflict", "Unable to create model (alias may already exist)", reqID)
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

func (cp *ControlPlane) handleUpdateModel(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	modelID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid model UUID", reqID)
		return
	}
	var body struct {
		UpstreamModel      string  `json:"upstream_model"`
		Residency          string  `json:"residency"`
		Status             string  `json:"status"`
		FallbackModelAlias string  `json:"fallback_model_alias"`
		InputCostPer1M     float64 `json:"input_cost_per_1m"`
		OutputCostPer1M    float64 `json:"output_cost_per_1m"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if body.Status != "active" && body.Status != "disabled" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "status must be active or disabled", reqID)
		return
	}
	if body.InputCostPer1M < 0 || body.OutputCostPer1M < 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "model token costs must be non-negative", reqID)
		return
	}
	if err := cp.store.UpdateModel(r.Context(), p.TenantID, modelID, body.UpstreamModel, body.Residency, body.Status, strings.TrimSpace(body.FallbackModelAlias), body.InputCostPer1M, body.OutputCostPer1M, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Model not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update model", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (cp *ControlPlane) handleListRoutes(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	items, err := cp.store.ListModelRoutes(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list routes", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handleUpsertRoute(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		AppID       string `json:"app_id"`
		ModelID     string `json:"model_id"`
		RoutePolicy string `json:"route_policy"`
		Priority    int    `json:"priority"`
		Status      string `json:"status"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	appID, err1 := uuid.Parse(body.AppID)
	modelID, err2 := uuid.Parse(body.ModelID)
	if err1 != nil || err2 != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "valid app_id and model_id UUIDs required", reqID)
		return
	}
	if body.RoutePolicy == "" {
		body.RoutePolicy = "primary"
	}
	if body.Priority <= 0 {
		body.Priority = 10
	}
	if body.Status == "" {
		body.Status = "active"
	}
	item, err := cp.store.UpsertModelRoute(r.Context(), p.TenantID, appID, modelID, body.RoutePolicy, body.Priority, body.Status, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Application or model not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to upsert route", reqID)
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

func (cp *ControlPlane) handleUpdateRoute(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	routeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid route UUID", reqID)
		return
	}
	var body struct {
		RoutePolicy string `json:"route_policy"`
		Priority    int    `json:"priority"`
		Status      string `json:"status"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if body.Status != "active" && body.Status != "disabled" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "status must be active or disabled", reqID)
		return
	}
	if err := cp.store.UpdateModelRoute(r.Context(), p.TenantID, routeID, body.RoutePolicy, body.Priority, body.Status, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Route not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update route", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (cp *ControlPlane) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	profileID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid profile UUID", reqID)
		return
	}
	var body struct {
		StrictBuffer bool `json:"strict_buffer"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if err := cp.store.UpdateSecurityProfile(r.Context(), p.TenantID, profileID, body.StrictBuffer, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Profile not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update profile", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (cp *ControlPlane) handleUpdateScanner(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	scannerID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid scanner UUID", reqID)
		return
	}
	var body struct {
		Threshold float64 `json:"threshold"`
		Required  bool    `json:"required"`
		TimeoutMS int     `json:"timeout_ms"`
		Enabled   bool    `json:"enabled"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	if body.Threshold < 0 || body.Threshold > 1 || body.TimeoutMS < 50 || body.TimeoutMS > 30000 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "threshold (0..1) or timeout_ms (50..30000) invalid", reqID)
		return
	}
	if err := cp.store.UpdateScanner(r.Context(), p.TenantID, scannerID, body.Threshold, body.Required, body.TimeoutMS, body.Enabled, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Scanner not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update scanner", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (cp *ControlPlane) handleActivatePolicyVersion(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	versionID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid policy version UUID", reqID)
		return
	}
	pv, err := cp.store.ActivatePolicyVersion(r.Context(), p.TenantID, versionID, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Policy version not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to activate policy version", reqID)
		return
	}
	writeJSON(w, http.StatusOK, pv)
}

func (cp *ControlPlane) handleListCircuitBreakers(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	cooldownSec := 30
	if settings, err := cp.store.GetTenantSettings(r.Context(), p.TenantID); err == nil && settings != nil && settings.CBCooldownSeconds >= 5 {
		cooldownSec = settings.CBCooldownSeconds
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, fmt.Sprintf("%s/internal/v1/circuit-breakers?cooldown_seconds=%d", cp.gatewayURL, cooldownSec), nil)
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Failed building gateway CB request", reqID)
		return
	}
	req.Header.Set("X-Internal-Token", cp.internalToken)
	resp, err := cp.httpClient.Do(req)
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Go Gateway unreachable", reqID)
		return
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if resp.StatusCode != http.StatusOK {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Gateway returned circuit-breaker error", reqID)
		return
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Invalid gateway circuit-breaker response", reqID)
		return
	}
	writeJSON(w, http.StatusOK, parsed)
}

func (cp *ControlPlane) handleResetCircuitBreaker(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	slug := strings.TrimSpace(chi.URLParam(r, "slug"))
	if !safeSlugPattern.MatchString(slug) {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid provider slug", reqID)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, fmt.Sprintf("%s/internal/v1/circuit-breakers/%s/reset", cp.gatewayURL, slug), nil)
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Failed building gateway CB reset request", reqID)
		return
	}
	req.Header.Set("X-Internal-Token", cp.internalToken)
	resp, err := cp.httpClient.Do(req)
	if err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Go Gateway unreachable", reqID)
		return
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Gateway reset circuit breaker failed", reqID)
		return
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		writeAdminError(w, http.StatusBadGateway, "upstream_error", "Invalid gateway reset response", reqID)
		return
	}
	writeJSON(w, http.StatusOK, parsed)
}

func (cp *ControlPlane) handleRotateAPIKey(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	keyID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid key UUID", reqID)
		return
	}
	plain, prefix, hash, err := auth.GenerateAPIKey(cp.pepper)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed generating SHA-256 key", reqID)
		return
	}
	item, err := cp.store.RotateAPIKey(r.Context(), p.TenantID, keyID, hash, prefix, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Active API key not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to rotate API key", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key":           item,
		"plaintext_key": plain,
		"algorithm":     "CSPRNG-SHA256",
	})
}

func (cp *ControlPlane) handleListAdminTokens(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	items, err := cp.store.ListAdminTokens(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list admin tokens", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handleCreateAdminToken(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		Name          string   `json:"name"`
		Roles         []string `json:"roles"`
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "Portal Admin Token"
	}
	if body.ExpiresInDays < 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "expires_in_days must be non-negative", reqID)
		return
	}
	var expiresAt *time.Time
	if body.ExpiresInDays > 0 {
		t := time.Now().UTC().Add(time.Duration(body.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}
	plain, prefix, hash, err := auth.GenerateAdminToken(cp.pepper)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed generating SHA-256 admin token", reqID)
		return
	}
	item, err := cp.store.CreateAdminToken(r.Context(), p.TenantID, name, hash, prefix, cleanStringList(body.Roles), expiresAt, p.ActorID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to create admin token", reqID)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":           item,
		"plaintext_token": plain,
		"algorithm":       "CSPRNG-SHA256",
	})
}

func (cp *ControlPlane) handleRevokeAdminToken(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	tokID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid admin token UUID", reqID)
		return
	}
	if err := cp.store.RevokeAdminToken(r.Context(), p.TenantID, tokID, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Active admin token not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to revoke admin token", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (cp *ControlPlane) handleGetAnalytics(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	data, err := cp.store.GetAnalytics(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load FinOps analytics", reqID)
		return
	}
	writeJSON(w, http.StatusOK, data)
}
