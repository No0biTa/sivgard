package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ai-guardrails/platform/services/gateway/internal/auth"
	"github.com/ai-guardrails/platform/services/gateway/internal/circuitbreaker"
	"github.com/ai-guardrails/platform/services/gateway/internal/guardrails"
	"github.com/ai-guardrails/platform/services/gateway/internal/litellm"
	"github.com/ai-guardrails/platform/services/gateway/internal/metrics"
	"github.com/ai-guardrails/platform/services/gateway/internal/opa"
	"github.com/ai-guardrails/platform/services/gateway/internal/providers"
	"github.com/ai-guardrails/platform/services/gateway/internal/ratelimit"
	"github.com/ai-guardrails/platform/services/gateway/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type Gateway struct {
	store             store.Store
	opa               *opa.Client
	guardrails        *guardrails.Client
	litellm           *litellm.Client
	providers         *providers.Router
	limiter           *ratelimit.Limiter
	breaker           *circuitbreaker.Manager
	metrics           *metrics.Registry
	logger            *slog.Logger
	pepper            string
	providerSecretKey string
	internalToken     string
	maxBodyBytes      int64
	requestTimeout    time.Duration
}

type Dependencies struct {
	Store             store.Store
	OPA               *opa.Client
	Guardrails        *guardrails.Client
	LiteLLM           *litellm.Client
	Providers         *providers.Router
	Limiter           *ratelimit.Limiter
	Breaker           *circuitbreaker.Manager
	Metrics           *metrics.Registry
	Logger            *slog.Logger
	APIKeyPepper      string
	ProviderSecretKey string
	InternalToken     string
	MaxBodyBytes      int64
	RequestTimeout    time.Duration
}

func NewRouter(deps Dependencies) http.Handler {
	if deps.Metrics == nil {
		deps.Metrics = metrics.NewRegistry()
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if deps.Limiter == nil {
		deps.Limiter = ratelimit.New()
	}
	if deps.Breaker == nil {
		deps.Breaker = circuitbreaker.New()
	}
	secretKey := deps.ProviderSecretKey
	if secretKey == "" {
		secretKey = deps.APIKeyPepper
	}
	if deps.MaxBodyBytes <= 0 {
		deps.MaxBodyBytes = 262144
	}
	if deps.RequestTimeout <= 0 {
		deps.RequestTimeout = 30 * time.Second
	}

	g := &Gateway{
		store:             deps.Store,
		opa:               deps.OPA,
		guardrails:        deps.Guardrails,
		litellm:           deps.LiteLLM,
		providers:         deps.Providers,
		limiter:           deps.Limiter,
		breaker:           deps.Breaker,
		metrics:           deps.Metrics,
		logger:            deps.Logger,
		pepper:            deps.APIKeyPepper,
		providerSecretKey: secretKey,
		internalToken:     deps.InternalToken,
		maxBodyBytes:      deps.MaxBodyBytes,
		requestTimeout:    deps.RequestTimeout,
	}

	r := chi.NewRouter()
	r.Use(SecurityHeadersMiddleware)
	r.Use(RequestIDMiddleware)

	r.Get("/healthz", g.handleHealthz)
	r.Get("/readyz", g.handleReadyz)
	r.Get("/metrics", g.metrics.Handler)

	r.Get("/internal/v1/circuit-breakers", g.handleInternalListCircuitBreakers)
	r.Post("/internal/v1/circuit-breakers/{slug}/reset", g.handleInternalResetCircuitBreaker)

	r.Group(func(pr chi.Router) {
		pr.Use(AuthMiddleware(g.store, g.pepper, g.metrics))
		pr.Get("/v1/models", g.handleListModels)
		pr.Post("/v1/chat/completions", g.handleChatCompletions)
	})

	return r
}

func (g *Gateway) handleHealthz(w http.ResponseWriter, r *http.Request) {
	g.metrics.IncRequest("/healthz", http.StatusOK)
	writeJSON(w, http.StatusOK, HealthStatus{Status: "ok"})
}

func (g *Gateway) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	checks := map[string]string{
		"database":   "ok",
		"opa":        "ok",
		"guardrails": "ok",
	}
	ready := true

	if err := g.store.Ping(ctx); err != nil {
		checks["database"] = "unavailable"
		ready = false
	}
	if err := g.opa.Health(ctx); err != nil {
		checks["opa"] = "unavailable"
		ready = false
	}
	if g.guardrails == nil {
		checks["guardrails"] = "unavailable"
		ready = false
	} else if err := g.guardrails.Health(ctx); err != nil {
		checks["guardrails"] = "unavailable"
		ready = false
	}

	if !ready {
		g.metrics.IncRequest("/readyz", http.StatusServiceUnavailable)
		writeJSON(w, http.StatusServiceUnavailable, HealthStatus{
			Status: "unavailable",
			Checks: checks,
		})
		return
	}

	g.metrics.IncRequest("/readyz", http.StatusOK)
	writeJSON(w, http.StatusOK, HealthStatus{
		Status: "ok",
		Checks: checks,
	})
}

func (g *Gateway) handleListModels(w http.ResponseWriter, r *http.Request) {
	reqID := RequestIDFromContext(r.Context())
	id, ok := auth.FromContext(r.Context())
	if !ok {
		g.metrics.IncRequest("/v1/models", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "Invalid or inactive API key", reqID)
		return
	}
	settings, _ := g.store.GetTenantSettings(r.Context(), id.TenantID)
	if settings != nil && len(settings.TenantAllowedCIDRs) > 0 && !auth.VerifyClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), settings.TenantAllowedCIDRs) {
		g.metrics.IncRequest("/v1/models", http.StatusForbidden)
		writeError(w, http.StatusForbidden, "permission_error", "ip_not_allowed", "Client IP address is not in the tenant allowlist", reqID)
		return
	}
	if err := g.verifyKeyHMAC(r, id, nil, settings != nil && settings.EnforceHMACAllKeys); err != nil {
		g.metrics.IncRequest("/v1/models", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "authentication_error", "invalid_signature", err.Error(), reqID)
		return
	}

	models, err := g.store.ListAuthorizedModels(r.Context(), id.TenantID, id.AppID)
	if err != nil {
		g.logger.Error("list authorized models failed", "request_id", reqID, "tenant_id", id.TenantID, "error", err)
		g.metrics.IncRequest("/v1/models", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Unable to resolve authorized models", reqID)
		return
	}

	data := make([]ModelInfo, 0, len(models))
	for _, m := range models {
		if len(id.AllowedModels) > 0 && !slices.Contains(id.AllowedModels, m.ModelAlias) {
			continue
		}
		data = append(data, ModelInfo{
			ID:      m.ModelAlias,
			Object:  "model",
			Created: 1700000000,
			OwnedBy: m.ProviderSlug,
		})
	}

	g.metrics.IncRequest("/v1/models", http.StatusOK)
	writeJSON(w, http.StatusOK, ModelListResponse{
		Object: "list",
		Data:   data,
	})
}

func (g *Gateway) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	reqID := RequestIDFromContext(r.Context())
	id, ok := auth.FromContext(r.Context())
	if !ok {
		g.metrics.IncRequest("/v1/chat/completions", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "Invalid or inactive API key", reqID)
		return
	}

	// Load dynamic tenant settings (capture flag, body limit, timeouts)
	settings, err := g.store.GetTenantSettings(r.Context(), id.TenantID)
	if err != nil || settings == nil {
		settings = &store.TenantSettings{
			CaptureSanitizedPayloads: true,
			MaxBodyBytes:             g.maxBodyBytes,
			RequestTimeoutMS:         int(g.requestTimeout.Milliseconds()),
			GuardrailsTimeoutMS:      2500,
			OPATimeoutMS:             2000,
		}
	}

	maxBodyBytes := g.maxBodyBytes
	if settings.MaxBodyBytes > 0 {
		maxBodyBytes = settings.MaxBodyBytes
	}
	reqTimeout := g.requestTimeout
	if settings.RequestTimeoutMS > 0 {
		reqTimeout = time.Duration(settings.RequestTimeoutMS) * time.Millisecond
	}

	ctx, cancel := context.WithTimeout(r.Context(), reqTimeout)
	defer cancel()

	trace := &store.RequestTraceRecord{
		Timeline: []store.TraceStep{
			{Step: "01_auth", Status: "ok", DurationMS: 0, Detail: "Authenticated app " + id.AppSlug},
		},
	}

	if len(settings.TenantAllowedCIDRs) > 0 && !auth.VerifyClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), settings.TenantAllowedCIDRs) {
		g.metrics.IncRequest("/v1/chat/completions", http.StatusForbidden)
		writeError(w, http.StatusForbidden, "permission_error", "ip_not_allowed", "Client IP address is not in the tenant allowlist", reqID)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			g.metrics.IncRequest("/v1/chat/completions", http.StatusRequestEntityTooLarge)
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "payload_too_large", "Request payload exceeds maximum allowed size", reqID)
			return
		}
		g.metrics.IncRequest("/v1/chat/completions", http.StatusBadRequest)
		writeError(w, http.StatusBadRequest, "invalid_request_error", "invalid_request", "Unable to read request body", reqID)
		return
	}

	if err := g.verifyKeyHMAC(r, id, rawBody, settings.EnforceHMACAllKeys); err != nil {
		g.metrics.IncRequest("/v1/chat/completions", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "authentication_error", "invalid_signature", err.Error(), reqID)
		return
	}

	if g.limiter != nil && settings.TenantRateLimitRPM > 0 {
		tLim := g.limiter.AllowRequest("tenant:"+id.TenantID.String(), settings.TenantRateLimitRPM, 0, time.Now().UTC())
		if !tLim.Allowed {
			w.Header().Set("Retry-After", strconv.Itoa(tLim.RetryAfterSec))
			g.metrics.IncRequest("/v1/chat/completions", http.StatusTooManyRequests)
			writeError(w, http.StatusTooManyRequests, "rate_limit_error", "rate_limit_exceeded", "Tenant global rate limit exceeded", reqID)
			return
		}
	}

	if g.limiter != nil && (id.RateLimitRPM > 0 || id.RateLimitTPM > 0) {
		limDec := g.limiter.AllowRequest(id.KeyID.String(), id.RateLimitRPM, id.RateLimitTPM, time.Now().UTC())
		if id.RateLimitRPM > 0 {
			w.Header().Set("X-RateLimit-Limit-Requests", strconv.Itoa(id.RateLimitRPM))
			w.Header().Set("X-RateLimit-Remaining-Requests", strconv.Itoa(limDec.RemainingRPM))
		}
		if !limDec.Allowed {
			w.Header().Set("Retry-After", strconv.Itoa(limDec.RetryAfterSec))
			g.metrics.IncRequest("/v1/chat/completions", http.StatusTooManyRequests)
			writeError(w, http.StatusTooManyRequests, "rate_limit_error", limDec.Reason, "API key rate limit exceeded", reqID)
			return
		}
	}

	if id.DailyTokenQuota > 0 {
		usedTokens, qErr := g.store.GetKeyDailyTokens(ctx, id.TenantID, id.KeyID)
		if qErr != nil {
			g.logger.Error("daily token quota lookup failed", "request_id", reqID, "tenant_id", id.TenantID, "error", qErr)
			g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
			writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Unable to verify daily token quota", reqID)
			return
		}
		if usedTokens >= id.DailyTokenQuota {
			w.Header().Set("Retry-After", "3600")
			g.metrics.IncRequest("/v1/chat/completions", http.StatusTooManyRequests)
			writeError(w, http.StatusTooManyRequests, "rate_limit_error", "daily_quota_exceeded", "Daily token quota exceeded for API key", reqID)
			return
		}
	}

	if id.MonthlyBudgetUSD > 0 && id.BudgetAction == "block" {
		spentUSD, bErr := g.store.GetAppMonthlySpendUSD(ctx, id.TenantID, id.AppID)
		if bErr != nil {
			g.logger.Error("monthly budget lookup failed", "request_id", reqID, "tenant_id", id.TenantID, "error", bErr)
			g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
			writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Unable to verify application monthly budget", reqID)
			return
		}
		if spentUSD >= id.MonthlyBudgetUSD {
			_ = g.store.EnqueueOutboxEvent(ctx, id.TenantID, "budget.exceeded", map[string]any{
				"event":       "budget.exceeded",
				"request_id":  reqID,
				"app_slug":    id.AppSlug,
				"spent_usd":   spentUSD,
				"budget_usd":  id.MonthlyBudgetUSD,
				"http_status": http.StatusTooManyRequests,
				"timestamp":   time.Now().UTC().Format(time.RFC3339),
			})
			w.Header().Set("Retry-After", "3600")
			g.metrics.IncRequest("/v1/chat/completions", http.StatusTooManyRequests)
			writeError(w, http.StatusTooManyRequests, "rate_limit_error", "budget_exceeded", "Application monthly budget exceeded", reqID)
			return
		}
	}

	req, err := decodeAndValidateChatRequest(rawBody)
	if err != nil {
		g.metrics.IncRequest("/v1/chat/completions", http.StatusBadRequest)
		writeError(w, http.StatusBadRequest, "invalid_request_error", "invalid_request", err.Error(), reqID)
		return
	}
	if req.Stream && !settings.AllowBufferedStreaming {
		g.metrics.IncRequest("/v1/chat/completions", http.StatusBadRequest)
		writeError(w, http.StatusBadRequest, "invalid_request_error", "invalid_request", "streaming (stream=true) is disabled for this tenant; enable allow_buffered_streaming in Settings", reqID)
		return
	}
	if len(id.AllowedModels) > 0 && !slices.Contains(id.AllowedModels, req.Model) {
		g.metrics.IncRequest("/v1/chat/completions", http.StatusForbidden)
		writeError(w, http.StatusForbidden, "permission_error", "model_not_in_key_scope", "API key is not scoped to access this model", reqID)
		return
	}
	trace.Timeline = append(trace.Timeline, store.TraceStep{
		Step:   "02_schema",
		Status: "ok",
		Detail: fmt.Sprintf("Validated %d message(s) for model %s", len(req.Messages), req.Model),
	})

	decisionID := "dec_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	binding, err := g.store.GetActivePolicyBinding(ctx, id.TenantID, id.AppID)
	if err != nil {
		g.logger.Error("active policy binding lookup failed", "request_id", reqID, "tenant_id", id.TenantID, "error", err)
		g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Security policy binding unavailable", reqID)
		return
	}
	policyVersion := binding.PolicyVersion

	route, err := g.store.ResolveModelRoute(ctx, id.TenantID, id.AppID, req.Model)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_, _ = g.opa.Evaluate(ctx, opa.DecisionInput{
				RouteAllowed:  false,
				MandatoryOK:   true,
				MaskSupported: true,
			})
			trace.InputDecision = "BLOCK"
			trace.ErrorCode = "unauthorized_model"
			trace.ErrorMessage = "Application is not authorized for this model"
			trace.Timeline = append(trace.Timeline, store.TraceStep{
				Step:   "03_route",
				Status: "blocked",
				Detail: "Unauthorized model alias: " + req.Model,
			})
			_ = g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
				TenantID:      id.TenantID,
				AppID:         id.AppID,
				AppSlug:       id.AppSlug,
				RequestID:     reqID,
				ModelAlias:    req.Model,
				PolicyVersion: policyVersion,
				Status:        "unauthorized_model",
				HTTPStatus:    http.StatusForbidden,
				DurationMS:    int(time.Since(started).Milliseconds()),
				DecisionID:    decisionID,
				Decision:      "BLOCK",
				MandatoryOK:   true,
				Trace:         trace,
			})
			g.metrics.IncDecision("BLOCK")
			g.metrics.IncRequest("/v1/chat/completions", http.StatusForbidden)
			writeError(w, http.StatusForbidden, "permission_error", "unauthorized_model", "Application is not authorized for this model", reqID)
			return
		}

		g.logger.Error("resolve model route failed", "request_id", reqID, "tenant_id", id.TenantID, "error", err)
		g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Unable to resolve model route", reqID)
		return
	}

	trace.ProviderSlug = route.ProviderSlug
	trace.UpstreamModel = route.UpstreamModel
	trace.Timeline = append(trace.Timeline, store.TraceStep{
		Step:   "03_route",
		Status: "ok",
		Detail: fmt.Sprintf("Resolved %s -> %s (%s)", route.ModelAlias, route.UpstreamModel, route.ProviderSlug),
	})

	if g.guardrails == nil {
		g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Security enforcement service unavailable", reqID)
		return
	}

	scannerConfigs, _ := g.store.GetProfileScanners(ctx, id.TenantID, binding.ProfileName)
	overrides := toScannerOverrides(scannerConfigs)
	customRuleConfigs, _ := g.store.GetActiveCustomRules(ctx, id.TenantID, binding.ProfileName)
	customRules := toGuardrailsCustomRules(customRuleConfigs)

	// Step 04: Input inspection via Security Plane
	inputSegments := make([]guardrails.Segment, len(req.Messages))
	for i, m := range req.Messages {
		inputSegments[i] = guardrails.Segment{
			ID:   fmt.Sprintf("m%d", i),
			Role: m.Role,
			Text: m.Content,
		}
	}

	guardTimeout := time.Duration(maxInt(settings.GuardrailsTimeoutMS, 100)) * time.Millisecond
	inCtx, inCancel := context.WithTimeout(ctx, guardTimeout)
	inScanStart := time.Now()
	inputScan, err := g.guardrails.InspectInput(inCtx, guardrails.InspectRequest{
		RequestID:        reqID,
		TenantID:         id.TenantID.String(),
		ApplicationID:    id.AppID.String(),
		PolicyVersion:    policyVersion,
		ModelAlias:       route.ModelAlias,
		Profile:          binding.ProfileName,
		Segments:         inputSegments,
		DeadlineMS:       settings.GuardrailsTimeoutMS,
		ScannerOverrides: overrides,
		CustomRules:      customRules,
	})
	inCancel()
	trace.InputGuardrailsMS = int(time.Since(inScanStart).Milliseconds())

	if err != nil {
		g.logger.Error("input guardrails failed (fail-closed)", "request_id", reqID, "tenant_id", id.TenantID, "error", err)
		trace.InputDecision = "BLOCK"
		trace.ErrorCode = "security_unavailable"
		trace.ErrorMessage = "Input guardrails unavailable"
		trace.Timeline = append(trace.Timeline, store.TraceStep{
			Step:       "04_input_guardrails",
			Status:     "error",
			DurationMS: trace.InputGuardrailsMS,
			Detail:     "Mandatory scanner unavailable (fail-closed)",
		})
		_ = g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
			TenantID:      id.TenantID,
			AppID:         id.AppID,
			AppSlug:       id.AppSlug,
			RequestID:     reqID,
			ModelAlias:    req.Model,
			PolicyVersion: policyVersion,
			Status:        "security_unavailable",
			HTTPStatus:    http.StatusServiceUnavailable,
			DurationMS:    int(time.Since(started).Milliseconds()),
			DecisionID:    decisionID,
			Decision:      "BLOCK",
			MandatoryOK:   false,
			Trace:         trace,
		})
		g.metrics.IncDecision("BLOCK")
		g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Security enforcement service unavailable", reqID)
		return
	}

	inDetail := fmt.Sprintf("%s (%d finding(s))", inputScan.Decision, len(inputScan.Findings))
	if inCats := summarizeFindingCategories(inputScan.Findings); inCats != "" {
		inDetail = fmt.Sprintf("%s (%d finding(s): %s)", inputScan.Decision, len(inputScan.Findings), inCats)
	}
	trace.Timeline = append(trace.Timeline, store.TraceStep{
		Step:       "04_input_guardrails",
		Status:     strings.ToLower(inputScan.Decision),
		DurationMS: trace.InputGuardrailsMS,
		Detail:     inDetail,
	})

	// Step 05: OPA input policy evaluation
	opaTimeout := time.Duration(maxInt(settings.OPATimeoutMS, 100)) * time.Millisecond
	opaInCtx, opaInCancel := context.WithTimeout(ctx, opaTimeout)
	opaInStart := time.Now()
	inputDecision, err := g.evaluateOPA(opaInCtx, inputScan)
	opaInCancel()
	trace.OPAInputMS = int(time.Since(opaInStart).Milliseconds())

	if err != nil {
		g.logger.Error("opa input evaluation failed (fail-closed)", "request_id", reqID, "tenant_id", id.TenantID, "error", err)
		trace.InputDecision = "BLOCK"
		trace.ErrorCode = "security_unavailable"
		trace.ErrorMessage = "OPA input evaluation failed"
		trace.Timeline = append(trace.Timeline, store.TraceStep{
			Step:       "05_opa_input",
			Status:     "error",
			DurationMS: trace.OPAInputMS,
			Detail:     "OPA PDP unavailable (fail-closed)",
		})
		_ = g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
			TenantID:      id.TenantID,
			AppID:         id.AppID,
			AppSlug:       id.AppSlug,
			RequestID:     reqID,
			ModelAlias:    req.Model,
			PolicyVersion: policyVersion,
			Status:        "security_unavailable",
			HTTPStatus:    http.StatusServiceUnavailable,
			DurationMS:    int(time.Since(started).Milliseconds()),
			DecisionID:    decisionID,
			Decision:      "BLOCK",
			MandatoryOK:   false,
			Trace:         trace,
		})
		g.metrics.IncDecision("BLOCK")
		g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Security enforcement service unavailable", reqID)
		return
	}

	trace.InputDecision = inputDecision
	trace.Timeline = append(trace.Timeline, store.TraceStep{
		Step:       "05_opa_input",
		Status:     strings.ToLower(inputDecision),
		DurationMS: trace.OPAInputMS,
		Detail:     "OPA decision: " + inputDecision,
	})

	securityEvents := toSecurityEvents("input", decisionID, inputDecision, inputScan.Findings)
	if inputDecision == "BLOCK" {
		blockMsg := "Request blocked by security policy"
		if inCats := summarizeFindingCategories(inputScan.Findings); inCats != "" {
			blockMsg = fmt.Sprintf("Request blocked by security policy [%s]", inCats)
		}
		trace.ErrorCode = "policy_violation"
		trace.ErrorMessage = blockMsg
		_ = g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
			TenantID:       id.TenantID,
			AppID:          id.AppID,
			AppSlug:        id.AppSlug,
			RequestID:      reqID,
			ModelAlias:     req.Model,
			PolicyVersion:  policyVersion,
			Status:         "policy_blocked",
			HTTPStatus:     http.StatusUnprocessableEntity,
			DurationMS:     int(time.Since(started).Milliseconds()),
			DecisionID:     decisionID,
			Decision:       "BLOCK",
			MandatoryOK:    true,
			SecurityEvents: securityEvents,
			Trace:          trace,
		})
		g.metrics.IncDecision("BLOCK")
		g.metrics.IncRequest("/v1/chat/completions", http.StatusUnprocessableEntity)
		writeError(w, http.StatusUnprocessableEntity, "policy_error", "policy_violation", blockMsg, reqID)
		return
	}

	forwardMessages := req.Messages
	if inputDecision == "MASK" {
		if len(inputScan.SanitizedSegments) != len(req.Messages) {
			g.metrics.IncDecision("BLOCK")
			g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
			writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Sanitized segment count mismatch", reqID)
			return
		}
		forwardMessages = make([]litellm.ChatMessage, len(inputScan.SanitizedSegments))
		for i, seg := range inputScan.SanitizedSegments {
			forwardMessages[i] = litellm.ChatMessage{
				Role:    seg.Role,
				Content: seg.Text,
			}
		}
	}

	forwardReq := litellm.ChatCompletionRequest{
		Model:       route.ModelAlias,
		Messages:    forwardMessages,
		Temperature: req.Temperature,
		MaxTokens:   req.MaxTokens,
		Stream:      false,
		User:        req.User,
	}
	if settings.CaptureSanitizedPayloads {
		if b, err := json.Marshal(forwardReq); err == nil {
			trace.ProviderRequestJSON = b
		}
	}

	candidates := g.buildFailoverChain(ctx, id.TenantID, id.AppID, route)

	// Step 06-07: Forward sanitized payload with per-provider circuit breaker & multi-provider failover
	cbThreshold := maxInt(settings.CBFailureThreshold, 1)
	cbCooldown := time.Duration(maxInt(settings.CBCooldownSeconds, 5)) * time.Second

	var (
		upstreamResp       *litellm.ChatCompletionResponse
		upstreamHTTPStatus int
		errDetail          string
		lastErr            error
		selectedRoute      = route
		lastAttemptedRoute = route
		attempts           []store.ProviderAttemptRecord
		totalProviderMS    int
		allCircuitOpen     = true
	)

	for idx, cand := range candidates {
		attemptNo := idx + 1
		if allowed, _ := g.breaker.Allow(cand.ProviderSlug, cbCooldown); !allowed {
			attempts = append(attempts, store.ProviderAttemptRecord{
				ProviderID: cand.ProviderID,
				AttemptNo:  attemptNo,
				Status:     "circuit_open",
				LatencyMS:  0,
			})
			trace.Timeline = append(trace.Timeline, store.TraceStep{
				Step:       fmt.Sprintf("06_provider_cb_skip_%d", attemptNo),
				Status:     "skipped",
				DurationMS: 0,
				Detail:     fmt.Sprintf("Circuit breaker OPEN for %s (%s), failing over", cand.ProviderSlug, cand.ModelAlias),
			})
			continue
		}

		allCircuitOpen = false
		lastAttemptedRoute = cand
		candReq := forwardReq
		candReq.Model = cand.ModelAlias
		candReq.Stream = false

		attemptStart := time.Now()
		var candResp *litellm.ChatCompletionResponse
		var candStatus int
		var candErrDetail string
		var candErr error

		useDynamicProvider := g.providers != nil && strings.TrimSpace(cand.ProviderBaseURL) != "" &&
			!strings.EqualFold(strings.TrimSpace(cand.ProviderType), "litellm_proxy") &&
			!strings.EqualFold(strings.TrimSpace(cand.ProviderType), "litellm")
		if useDynamicProvider {
			res, pErr := g.providers.ChatCompletions(ctx, reqID, providers.Target{
				ProviderSlug:     cand.ProviderSlug,
				ProviderType:     cand.ProviderType,
				BaseURL:          cand.ProviderBaseURL,
				UpstreamModel:    cand.UpstreamModel,
				AuthType:         cand.ProviderAuthType,
				AuthHeader:       cand.ProviderAuthHeader,
				APIVersion:       cand.ProviderAPIVersion,
				ExtraHeaders:     cand.ProviderExtraHeaders,
				SecretCiphertext: cand.ProviderSecretCiphertext,
				SecretRef:        cand.ProviderSecretRef,
			}, candReq)
			if res != nil {
				candResp = res.Response
				candStatus = res.HTTPStatus
				candErrDetail = res.ErrorDetail
				if settings.CaptureSanitizedPayloads && len(res.WireRequestJSON) > 0 {
					trace.ProviderRequestJSON = res.WireRequestJSON
				}
			}
			candErr = pErr
		} else {
			if settings.CaptureSanitizedPayloads {
				if b, mErr := json.Marshal(candReq); mErr == nil {
					trace.ProviderRequestJSON = b
				}
			}
			candResp, candStatus, candErr = g.litellm.ChatCompletions(ctx, reqID, candReq)
		}

		attemptMS := int(time.Since(attemptStart).Milliseconds())
		totalProviderMS += attemptMS

		if candErr == nil && candResp != nil {
			g.breaker.RecordSuccess(cand.ProviderSlug)
			attempts = append(attempts, store.ProviderAttemptRecord{
				ProviderID: cand.ProviderID,
				AttemptNo:  attemptNo,
				Status:     "ok",
				LatencyMS:  attemptMS,
			})
			upstreamResp = candResp
			upstreamHTTPStatus = candStatus
			selectedRoute = cand
			lastErr = nil
			stepName := "06_provider_call"
			stepDetail := fmt.Sprintf("%s -> HTTP %d, total_tokens=%d", cand.ProviderSlug, candStatus, candResp.Usage.TotalTokens)
			if attemptNo > 1 {
				stepName = fmt.Sprintf("06_provider_failover_%d", attemptNo)
				stepDetail = fmt.Sprintf("Failover succeeded via %s (%s) -> HTTP %d, total_tokens=%d", cand.ModelAlias, cand.ProviderSlug, candStatus, candResp.Usage.TotalTokens)
			}
			trace.Timeline = append(trace.Timeline, store.TraceStep{
				Step:       stepName,
				Status:     "ok",
				DurationMS: attemptMS,
				Detail:     stepDetail,
			})
			break
		}

		lastErr = candErr
		upstreamHTTPStatus = candStatus
		errDetail = candErrDetail
		attemptStatus := "provider_error"
		if errors.Is(candErr, litellm.ErrDeadlineExceeded) {
			attemptStatus = "timeout"
		}
		if shouldTripCircuitBreaker(candStatus, candErr) {
			failReason := candErrDetail
			if failReason == "" && candErr != nil {
				failReason = candErr.Error()
			}
			g.breaker.RecordFailure(cand.ProviderSlug, cbThreshold, failReason)
		}
		attempts = append(attempts, store.ProviderAttemptRecord{
			ProviderID: cand.ProviderID,
			AttemptNo:  attemptNo,
			Status:     attemptStatus,
			LatencyMS:  attemptMS,
		})
		trace.Timeline = append(trace.Timeline, store.TraceStep{
			Step:       fmt.Sprintf("06_provider_attempt_%d", attemptNo),
			Status:     "error",
			DurationMS: attemptMS,
			Detail:     fmt.Sprintf("%s (%s) failed: %s (HTTP %d)", cand.ModelAlias, cand.ProviderSlug, attemptStatus, candStatus),
		})
	}

	providerLatency := totalProviderMS
	trace.ProviderMS = providerLatency
	trace.ProviderHTTPStatus = upstreamHTTPStatus
	trace.ProviderSlug = selectedRoute.ProviderSlug
	trace.UpstreamModel = selectedRoute.UpstreamModel

	if upstreamResp == nil {
		status := http.StatusBadGateway
		code := "provider_error"
		errType := "upstream_error"
		msg := "Upstream model provider error"
		attemptStatus := "provider_error"
		if allCircuitOpen {
			status = http.StatusServiceUnavailable
			code = "provider_circuit_open"
			errType = "service_unavailable_error"
			msg = "All upstream providers have open circuit breakers"
			attemptStatus = "circuit_open"
		} else if errors.Is(lastErr, litellm.ErrDeadlineExceeded) {
			status = http.StatusGatewayTimeout
			code = "deadline_exceeded"
			errType = "timeout_error"
			msg = "Request deadline exceeded"
			attemptStatus = "timeout"
		}

		trace.ProviderSlug = lastAttemptedRoute.ProviderSlug
		trace.UpstreamModel = lastAttemptedRoute.UpstreamModel
		trace.ErrorCode = code
		trace.ErrorMessage = msg
		if errDetail != "" {
			trace.ErrorMessage = errDetail
		}
		if settings.CaptureSanitizedPayloads {
			if b, mErr := json.Marshal(map[string]any{"error_code": code, "http_status": status, "upstream_status": upstreamHTTPStatus, "detail": errDetail}); mErr == nil {
				trace.ProviderResponseJSON = b
			}
		}

		_ = g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
			TenantID:        id.TenantID,
			AppID:           id.AppID,
			APIKeyID:        &id.KeyID,
			AppSlug:         id.AppSlug,
			RequestID:       reqID,
			ModelAlias:      req.Model,
			PolicyVersion:   policyVersion,
			Status:          attemptStatus,
			HTTPStatus:      status,
			DurationMS:      int(time.Since(started).Milliseconds()),
			DecisionID:      decisionID,
			Decision:        inputDecision,
			MandatoryOK:     true,
			ProviderCalled:  len(attempts) > 0,
			ProviderID:      lastAttemptedRoute.ProviderID,
			AttemptStatus:   attemptStatus,
			ProviderLatency: providerLatency,
			Attempts:        attempts,
			SecurityEvents:  securityEvents,
			Trace:           trace,
		})

		g.metrics.IncDecision(inputDecision)
		g.metrics.IncRequest("/v1/chat/completions", status)
		writeError(w, status, errType, code, msg, reqID)
		return
	}

	// Step 08: Output inspection + OPA evaluation before release
	outputSegments := make([]guardrails.Segment, len(upstreamResp.Choices))
	for i, ch := range upstreamResp.Choices {
		outputSegments[i] = guardrails.Segment{
			ID:   fmt.Sprintf("c%d", i),
			Role: ch.Message.Role,
			Text: ch.Message.Content,
		}
	}

	outCtx, outCancel := context.WithTimeout(ctx, guardTimeout)
	outScanStart := time.Now()
	outputScan, err := g.guardrails.InspectOutput(outCtx, guardrails.InspectRequest{
		RequestID:        reqID,
		TenantID:         id.TenantID.String(),
		ApplicationID:    id.AppID.String(),
		PolicyVersion:    policyVersion,
		ModelAlias:       selectedRoute.ModelAlias,
		Profile:          binding.ProfileName,
		Segments:         outputSegments,
		DeadlineMS:       settings.GuardrailsTimeoutMS,
		ScannerOverrides: overrides,
		CustomRules:      customRules,
	})
	outCancel()
	trace.OutputGuardrailsMS = int(time.Since(outScanStart).Milliseconds())

	if err != nil {
		g.logger.Error("output guardrails failed (fail-closed)", "request_id", reqID, "tenant_id", id.TenantID, "error", err)
		trace.OutputDecision = "BLOCK"
		trace.ErrorCode = "security_unavailable"
		trace.ErrorMessage = "Output security enforcement unavailable"
		if settings.CaptureSanitizedPayloads {
			if b, mErr := json.Marshal(map[string]any{"redacted": true, "reason": "output_guardrails_unavailable"}); mErr == nil {
				trace.ProviderResponseJSON = b
			}
		}
		trace.Timeline = append(trace.Timeline, store.TraceStep{
			Step:       "07_output_guardrails",
			Status:     "error",
			DurationMS: trace.OutputGuardrailsMS,
			Detail:     "Output guardrails unavailable (fail-closed)",
		})
		_ = g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
			TenantID:         id.TenantID,
			AppID:            id.AppID,
			APIKeyID:         &id.KeyID,
			AppSlug:          id.AppSlug,
			RequestID:        reqID,
			ModelAlias:       req.Model,
			PolicyVersion:    policyVersion,
			Status:           "output_security_unavailable",
			HTTPStatus:       http.StatusServiceUnavailable,
			DurationMS:       int(time.Since(started).Milliseconds()),
			DecisionID:       decisionID,
			Decision:         "BLOCK",
			MandatoryOK:      false,
			ProviderCalled:   true,
			ProviderID:       selectedRoute.ProviderID,
			AttemptStatus:    "ok",
			ProviderLatency:  providerLatency,
			Attempts:         attempts,
			PromptTokens:     upstreamResp.Usage.PromptTokens,
			CompletionTokens: upstreamResp.Usage.CompletionTokens,
			TotalTokens:      upstreamResp.Usage.TotalTokens,
			SecurityEvents:   securityEvents,
			Trace:            trace,
		})
		g.metrics.IncDecision("BLOCK")
		g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Output security enforcement unavailable", reqID)
		return
	}

	outDetail := fmt.Sprintf("%s (%d finding(s))", outputScan.Decision, len(outputScan.Findings))
	if outCats := summarizeFindingCategories(outputScan.Findings); outCats != "" {
		outDetail = fmt.Sprintf("%s (%d finding(s): %s)", outputScan.Decision, len(outputScan.Findings), outCats)
	}
	trace.Timeline = append(trace.Timeline, store.TraceStep{
		Step:       "07_output_guardrails",
		Status:     strings.ToLower(outputScan.Decision),
		DurationMS: trace.OutputGuardrailsMS,
		Detail:     outDetail,
	})

	opaOutCtx, opaOutCancel := context.WithTimeout(ctx, opaTimeout)
	opaOutStart := time.Now()
	outputDecision, err := g.evaluateOPA(opaOutCtx, outputScan)
	opaOutCancel()
	trace.OPAOutputMS = int(time.Since(opaOutStart).Milliseconds())

	if err != nil {
		g.logger.Error("opa output evaluation failed (fail-closed)", "request_id", reqID, "tenant_id", id.TenantID, "error", err)
		trace.OutputDecision = "BLOCK"
		trace.ErrorCode = "security_unavailable"
		trace.ErrorMessage = "OPA output evaluation failed"
		if settings.CaptureSanitizedPayloads {
			if b, mErr := json.Marshal(map[string]any{"redacted": true, "reason": "opa_output_unavailable"}); mErr == nil {
				trace.ProviderResponseJSON = b
			}
		}
		trace.Timeline = append(trace.Timeline, store.TraceStep{
			Step:       "08_opa_output",
			Status:     "error",
			DurationMS: trace.OPAOutputMS,
			Detail:     "OPA output evaluation failed (fail-closed)",
		})
		_ = g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
			TenantID:         id.TenantID,
			AppID:            id.AppID,
			APIKeyID:         &id.KeyID,
			AppSlug:          id.AppSlug,
			RequestID:        reqID,
			ModelAlias:       req.Model,
			PolicyVersion:    policyVersion,
			Status:           "output_security_unavailable",
			HTTPStatus:       http.StatusServiceUnavailable,
			DurationMS:       int(time.Since(started).Milliseconds()),
			DecisionID:       decisionID,
			Decision:         "BLOCK",
			MandatoryOK:      false,
			ProviderCalled:   true,
			ProviderID:       selectedRoute.ProviderID,
			AttemptStatus:    "ok",
			ProviderLatency:  providerLatency,
			Attempts:         attempts,
			PromptTokens:     upstreamResp.Usage.PromptTokens,
			CompletionTokens: upstreamResp.Usage.CompletionTokens,
			TotalTokens:      upstreamResp.Usage.TotalTokens,
			SecurityEvents:   securityEvents,
			Trace:            trace,
		})
		g.metrics.IncDecision("BLOCK")
		g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Output security enforcement unavailable", reqID)
		return
	}

	trace.OutputDecision = outputDecision
	trace.Timeline = append(trace.Timeline, store.TraceStep{
		Step:       "08_opa_output",
		Status:     strings.ToLower(outputDecision),
		DurationMS: trace.OPAOutputMS,
		Detail:     "OPA output decision: " + outputDecision,
	})

	securityEvents = append(securityEvents, toSecurityEvents("output", decisionID, outputDecision, outputScan.Findings)...)
	finalDecision := combineDecisions(inputDecision, outputDecision)

	if outputDecision == "BLOCK" {
		outBlockMsg := "Response blocked by security policy"
		if outCats := summarizeFindingCategories(outputScan.Findings); outCats != "" {
			outBlockMsg = fmt.Sprintf("Response blocked by security policy [%s]", outCats)
		}
		trace.ErrorCode = "policy_violation"
		trace.ErrorMessage = outBlockMsg
		if settings.CaptureSanitizedPayloads {
			if b, mErr := json.Marshal(map[string]any{
				"redacted": true,
				"reason":   "blocked_by_output_policy",
				"usage":    upstreamResp.Usage,
			}); mErr == nil {
				trace.ProviderResponseJSON = b
			}
		}
		_ = g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
			TenantID:         id.TenantID,
			AppID:            id.AppID,
			APIKeyID:         &id.KeyID,
			AppSlug:          id.AppSlug,
			RequestID:        reqID,
			ModelAlias:       req.Model,
			PolicyVersion:    policyVersion,
			Status:           "output_policy_blocked",
			HTTPStatus:       http.StatusUnprocessableEntity,
			DurationMS:       int(time.Since(started).Milliseconds()),
			DecisionID:       decisionID,
			Decision:         "BLOCK",
			MandatoryOK:      true,
			ProviderCalled:   true,
			ProviderID:       selectedRoute.ProviderID,
			AttemptStatus:    "ok",
			ProviderLatency:  providerLatency,
			Attempts:         attempts,
			PromptTokens:     upstreamResp.Usage.PromptTokens,
			CompletionTokens: upstreamResp.Usage.CompletionTokens,
			TotalTokens:      upstreamResp.Usage.TotalTokens,
			SecurityEvents:   securityEvents,
			Trace:            trace,
		})
		g.metrics.IncDecision("BLOCK")
		g.metrics.IncRequest("/v1/chat/completions", http.StatusUnprocessableEntity)
		writeError(w, http.StatusUnprocessableEntity, "policy_error", "policy_violation", outBlockMsg, reqID)
		return
	}

	releaseChoices := upstreamResp.Choices
	if outputDecision == "MASK" {
		if len(outputScan.SanitizedSegments) != len(upstreamResp.Choices) {
			g.metrics.IncDecision("BLOCK")
			g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
			writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Sanitized output segment mismatch", reqID)
			return
		}
		releaseChoices = make([]litellm.ChatCompletionChoice, len(upstreamResp.Choices))
		for i, ch := range upstreamResp.Choices {
			ch.Message.Content = outputScan.SanitizedSegments[i].Text
			releaseChoices[i] = ch
		}
	}

	releasePayload := ChatCompletionResponse{
		ID:        upstreamResp.ID,
		Object:    "chat.completion",
		Created:   upstreamResp.Created,
		Model:     route.ModelAlias,
		Choices:   releaseChoices,
		Usage:     upstreamResp.Usage,
		RequestID: reqID,
	}
	if settings.CaptureSanitizedPayloads {
		if b, mErr := json.Marshal(releasePayload); mErr == nil {
			trace.ProviderResponseJSON = b
		}
	}

	costUSD := (float64(upstreamResp.Usage.PromptTokens)/1_000_000.0)*selectedRoute.InputCostPer1M +
		(float64(upstreamResp.Usage.CompletionTokens)/1_000_000.0)*selectedRoute.OutputCostPer1M

	// Step 09: Persist redacted audit, security events, trace & usage
	keyID := id.KeyID
	if err := g.store.RecordInferenceAudit(ctx, store.InferenceAuditRecord{
		TenantID:         id.TenantID,
		AppID:            id.AppID,
		APIKeyID:         &keyID,
		AppSlug:          id.AppSlug,
		RequestID:        reqID,
		ModelAlias:       req.Model,
		PolicyVersion:    policyVersion,
		Status:           "completed",
		HTTPStatus:       http.StatusOK,
		DurationMS:       int(time.Since(started).Milliseconds()),
		DecisionID:       decisionID,
		Decision:         finalDecision,
		MandatoryOK:      true,
		ProviderCalled:   true,
		ProviderID:       selectedRoute.ProviderID,
		AttemptStatus:    "ok",
		ProviderLatency:  providerLatency,
		Attempts:         attempts,
		PromptTokens:     upstreamResp.Usage.PromptTokens,
		CompletionTokens: upstreamResp.Usage.CompletionTokens,
		TotalTokens:      upstreamResp.Usage.TotalTokens,
		EstimatedCost:    costUSD,
		ActualCost:       costUSD,
		SecurityEvents:   securityEvents,
		Trace:            trace,
	}); err != nil {
		g.logger.Error("mandatory audit persistence failed", "request_id", reqID, "tenant_id", id.TenantID, "error", err)
		g.metrics.IncDecision(finalDecision)
		g.metrics.IncRequest("/v1/chat/completions", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable_error", "security_unavailable", "Mandatory audit persistence unavailable", reqID)
		return
	}

	g.metrics.IncDecision(finalDecision)
	g.metrics.AddTokens(upstreamResp.Usage.PromptTokens, upstreamResp.Usage.CompletionTokens)
	g.metrics.IncRequest("/v1/chat/completions", http.StatusOK)
	if g.limiter != nil {
		g.limiter.RecordTokens(id.KeyID.String(), upstreamResp.Usage.TotalTokens, time.Now().UTC())
	}

	g.logger.Info("chat completion completed",
		"request_id", reqID,
		"tenant_id", id.TenantID,
		"app_id", id.AppID,
		"model_alias", req.Model,
		"served_model", selectedRoute.ModelAlias,
		"provider_slug", selectedRoute.ProviderSlug,
		"stream", req.Stream,
		"decision", finalDecision,
		"status", http.StatusOK,
		"total_tokens", upstreamResp.Usage.TotalTokens,
		"duration_ms", time.Since(started).Milliseconds(),
	)

	if req.Stream {
		writeBufferedSSE(w, releasePayload)
		return
	}
	writeJSON(w, http.StatusOK, releasePayload)
}

func toScannerOverrides(configs []store.ScannerConfig) []guardrails.ScannerOverride {
	if len(configs) == 0 {
		return nil
	}
	out := make([]guardrails.ScannerOverride, 0, len(configs))
	for _, sc := range configs {
		out = append(out, guardrails.ScannerOverride{
			ScannerID: sc.ScannerID,
			Enabled:   sc.Enabled,
			Required:  sc.Required,
			Threshold: sc.Threshold,
			TimeoutMS: sc.TimeoutMS,
		})
	}
	return out
}

func toGuardrailsCustomRules(rules []store.CustomGuardrailRule) []guardrails.CustomRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]guardrails.CustomRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, guardrails.CustomRule{
			ID:        r.ID,
			Name:      r.Name,
			Direction: r.Direction,
			MatchType: r.MatchType,
			Pattern:   r.Pattern,
			Category:  r.Category,
			Action:    r.Action,
			Severity:  r.Severity,
		})
	}
	return out
}

func maxInt(v, fallback int) int {
	if v > 0 {
		return v
	}
	return fallback
}

func (g *Gateway) evaluateOPA(ctx context.Context, scan *guardrails.InspectResponse) (string, error) {
	blockFindings := 0
	maskFindings := 0
	switch scan.Decision {
	case "BLOCK":
		blockFindings = max(1, len(scan.Findings))
	case "MASK":
		maskFindings = max(1, len(scan.Findings))
	}

	return g.opa.Evaluate(ctx, opa.DecisionInput{
		RouteAllowed:  true,
		MandatoryOK:   scan.MandatoryOK,
		BlockFindings: blockFindings,
		MaskFindings:  maskFindings,
		MaskSupported: true,
	})
}

func combineDecisions(inputDecision, outputDecision string) string {
	if inputDecision == "BLOCK" || outputDecision == "BLOCK" {
		return "BLOCK"
	}
	if inputDecision == "MASK" || outputDecision == "MASK" {
		return "MASK"
	}
	return "ALLOW"
}

func toSecurityEvents(direction, decisionID, decision string, findings []guardrails.Finding) []store.SecurityEventRecord {
	if len(findings) == 0 {
		return nil
	}
	events := make([]store.SecurityEventRecord, 0, len(findings))
	for _, f := range findings {
		events = append(events, store.SecurityEventRecord{
			Direction:      direction,
			Category:       f.Category,
			Severity:       f.Severity,
			Action:         decision,
			ScannerID:      f.Scanner,
			ScannerVersion: "v1",
			DecisionID:     decisionID,
		})
	}
	return events
}

func decodeAndValidateChatRequest(rawBody []byte) (*ChatCompletionRequest, error) {
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return nil, fmt.Errorf("request body must not be empty")
	}

	var req ChatCompletionRequest
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, fmt.Errorf("invalid JSON payload: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("unexpected trailing JSON data")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON data")
	}

	if len(strings.TrimSpace(req.Model)) == 0 || len(req.Model) > 128 {
		return nil, fmt.Errorf("model must be between 1 and 128 characters")
	}
	if len(req.Messages) == 0 || len(req.Messages) > 128 {
		return nil, fmt.Errorf("messages must contain between 1 and 128 items")
	}
	for i, m := range req.Messages {
		switch m.Role {
		case "system", "user", "assistant":
		default:
			return nil, fmt.Errorf("messages[%d].role must be system, user, or assistant", i)
		}
		if len(m.Content) == 0 || len(m.Content) > 100000 {
			return nil, fmt.Errorf("messages[%d].content must be between 1 and 100000 characters", i)
		}
	}
	if req.Temperature != nil && (*req.Temperature < 0 || *req.Temperature > 2) {
		return nil, fmt.Errorf("temperature must be between 0 and 2")
	}
	if req.MaxTokens != nil && (*req.MaxTokens < 1 || *req.MaxTokens > 16384) {
		return nil, fmt.Errorf("max_tokens must be between 1 and 16384")
	}
	if len(req.User) > 128 {
		return nil, fmt.Errorf("user must not exceed 128 characters")
	}
	return &req, nil
}

func (g *Gateway) verifyKeyHMAC(r *http.Request, id auth.Identity, rawBody []byte, forceRequired bool) error {
	if !id.RequireHMACSignature && !forceRequired {
		return nil
	}
	secret, err := providers.Decrypt(id.HMACSecretCiphertext, g.providerSecretKey)
	if err != nil || secret == "" {
		return errors.New("API key signing secret is unavailable or required by tenant policy")
	}
	return auth.VerifyHMACSignature(
		r.Method,
		r.URL.Path,
		r.Header.Get("X-Timestamp"),
		r.Header.Get("X-Signature"),
		rawBody,
		secret,
		time.Now().UTC(),
	)
}

func (g *Gateway) authenticateInternal(r *http.Request) bool {
	if g.internalToken == "" {
		return false
	}
	tok := strings.TrimSpace(r.Header.Get("X-Internal-Token"))
	if tok == "" {
		if h := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(h, "Bearer ") {
			tok = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}
	}
	return len(tok) > 0 && subtle.ConstantTimeCompare([]byte(tok), []byte(g.internalToken)) == 1
}

func (g *Gateway) handleInternalListCircuitBreakers(w http.ResponseWriter, r *http.Request) {
	reqID := RequestIDFromContext(r.Context())
	if !g.authenticateInternal(r) {
		writeError(w, http.StatusUnauthorized, "authentication_error", "invalid_internal_token", "Unauthorized internal request", reqID)
		return
	}
	cooldownSec, _ := strconv.Atoi(r.URL.Query().Get("cooldown_seconds"))
	if cooldownSec < 5 {
		cooldownSec = 30
	}
	items := g.breaker.Snapshot(time.Duration(cooldownSec) * time.Second)
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (g *Gateway) handleInternalResetCircuitBreaker(w http.ResponseWriter, r *http.Request) {
	reqID := RequestIDFromContext(r.Context())
	if !g.authenticateInternal(r) {
		writeError(w, http.StatusUnauthorized, "authentication_error", "invalid_internal_token", "Unauthorized internal request", reqID)
		return
	}
	slug := strings.TrimSpace(chi.URLParam(r, "slug"))
	if slug == "" {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "invalid_request", "provider slug is required", reqID)
		return
	}
	g.breaker.Reset(slug)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "provider_slug": slug, "state": circuitbreaker.StateClosed})
}

func summarizeFindingCategories(findings []guardrails.Finding) string {
	if len(findings) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(findings))
	cats := make([]string, 0, len(findings))
	for _, f := range findings {
		c := strings.TrimSpace(f.Category)
		if c == "" {
			continue
		}
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		cats = append(cats, c)
	}
	return strings.Join(cats, ", ")
}

func (g *Gateway) buildFailoverChain(ctx context.Context, tenantID, appID uuid.UUID, primary *store.ModelRoute) []*store.ModelRoute {
	chain := []*store.ModelRoute{primary}
	visited := map[string]bool{primary.ModelAlias: true}
	cur := primary
	for len(chain) < 3 {
		nextAlias := strings.TrimSpace(cur.FallbackModelAlias)
		if nextAlias == "" || visited[nextAlias] {
			break
		}
		visited[nextAlias] = true
		nextRoute, err := g.store.ResolveModelRoute(ctx, tenantID, appID, nextAlias)
		if err != nil || nextRoute == nil {
			break
		}
		if strings.EqualFold(strings.TrimSpace(nextRoute.RoutePolicy), "deny") {
			cur = nextRoute
			continue
		}
		chain = append(chain, nextRoute)
		cur = nextRoute
	}
	return chain
}

func shouldTripCircuitBreaker(httpStatus int, err error) bool {
	if errors.Is(err, litellm.ErrDeadlineExceeded) {
		return true
	}
	return httpStatus == 0 || httpStatus == http.StatusTooManyRequests || httpStatus >= http.StatusInternalServerError
}

func writeBufferedSSE(w http.ResponseWriter, payload ChatCompletionResponse) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	if payload.RequestID != "" {
		w.Header().Set("X-Request-Id", payload.RequestID)
	}
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	emit := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			return
		}
		_, _ = w.Write([]byte("data: "))
		_, _ = w.Write(b)
		_, _ = w.Write([]byte("\n\n"))
		if canFlush {
			flusher.Flush()
		}
	}

	content := ""
	finishReason := "stop"
	if len(payload.Choices) > 0 {
		content = payload.Choices[0].Message.Content
		if payload.Choices[0].FinishReason != "" {
			finishReason = payload.Choices[0].FinishReason
		}
	}

	emit(map[string]any{
		"id":      payload.ID,
		"object":  "chat.completion.chunk",
		"created": payload.Created,
		"model":   payload.Model,
		"choices": []map[string]any{
			{
				"index":         0,
				"delta":         map[string]any{"role": "assistant"},
				"finish_reason": nil,
			},
		},
	})

	runes := []rune(content)
	const chunkRunes = 24
	for i := 0; i < len(runes); i += chunkRunes {
		end := i + chunkRunes
		if end > len(runes) {
			end = len(runes)
		}
		emit(map[string]any{
			"id":      payload.ID,
			"object":  "chat.completion.chunk",
			"created": payload.Created,
			"model":   payload.Model,
			"choices": []map[string]any{
				{
					"index":         0,
					"delta":         map[string]any{"content": string(runes[i:end])},
					"finish_reason": nil,
				},
			},
		})
	}

	emit(map[string]any{
		"id":         payload.ID,
		"object":     "chat.completion.chunk",
		"created":    payload.Created,
		"model":      payload.Model,
		"choices":    []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": finishReason}},
		"usage":      payload.Usage,
		"request_id": payload.RequestID,
	})
	_, _ = w.Write([]byte("data: [DONE]\n\n"))
	if canFlush {
		flusher.Flush()
	}
}
