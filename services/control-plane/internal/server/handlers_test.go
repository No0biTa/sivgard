package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ai-guardrails/platform/services/control-plane/internal/store"
	"github.com/google/uuid"
)

const testAdminTok = "adm_dev_local_admin_token_0001"

func newTestRouter(t *testing.T, gwHandler, guardHandler, opaHandler http.HandlerFunc) (http.Handler, *store.MockStore) {
	t.Helper()
	gwSrv := httptest.NewServer(gwHandler)
	t.Cleanup(gwSrv.Close)
	guardSrv := httptest.NewServer(guardHandler)
	t.Cleanup(guardSrv.Close)
	opaSrv := httptest.NewServer(opaHandler)
	t.Cleanup(opaSrv.Close)

	st := store.NewMockStore()
	h := NewRouter(Dependencies{
		Store:         st,
		AdminToken:    testAdminTok,
		APIKeyPepper:  "dev-pepper",
		DefaultTenant: uuid.MustParse("00000000-0000-4000-8000-000000000001"),
		GatewayURL:    gwSrv.URL,
		GuardrailsURL: guardSrv.URL,
		InternalToken: "internal-tok",
		OPAURL:        opaSrv.URL,
	})
	return h, st
}

func okProbe(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func doAdminReq(h http.Handler, method, path, tok string, body any) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAdminAuthAndEndpoints(t *testing.T) {
	guardStub := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			okProbe(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer internal-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"decision":"MASK","policy_version":"v1","findings":[],"sanitized_segments":[{"id":"m0","role":"user","text":"[EMAIL_01]"}],"mandatory_ok":true,"duration_ms":2}`))
	}
	gwStub := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			okProbe(w, r)
			return
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":{"code":"policy_violation","message":"blocked"},"request_id":"req_1"}`))
	}

	h, st := newTestRouter(t, gwStub, guardStub, okProbe)

	t.Run("rejects missing or client gw_ token", func(t *testing.T) {
		if rec := doAdminReq(h, http.MethodGet, "/admin/v1/overview", "", nil); rec.Code != 401 {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
		if rec := doAdminReq(h, http.MethodGet, "/admin/v1/overview", "gw_dev_local_test_key_0001", nil); rec.Code != 401 {
			t.Fatalf("expected 401 for gw_ key, got %d", rec.Code)
		}
	})

	t.Run("overview & service probes", func(t *testing.T) {
		rec := doAdminReq(h, http.MethodGet, "/admin/v1/overview", testAdminTok, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"gateway":"ok"`) {
			t.Fatalf("unexpected overview: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("create app & create/revoke api key", func(t *testing.T) {
		recApp := doAdminReq(h, http.MethodPost, "/admin/v1/applications", testAdminTok, map[string]string{
			"slug": "rag-bot",
			"name": "RAG Assistant",
		})
		if recApp.Code != 201 || len(st.Apps) != 1 {
			t.Fatalf("expected 201 create app, got %d %s", recApp.Code, recApp.Body.String())
		}

		recKey := doAdminReq(h, http.MethodPost, "/admin/v1/api-keys", testAdminTok, map[string]any{
			"app_id":                 st.Apps[0].ID.String(),
			"name":                   "Production Backend",
			"expires_in_days":        30,
			"rate_limit_rpm":         60,
			"rate_limit_tpm":         20000,
			"daily_token_quota":      100000,
			"allowed_cidrs":          []string{"10.0.0.0/8", "127.0.0.1"},
			"allowed_models":         []string{"internal-chat"},
			"require_hmac_signature": true,
		})
		if recKey.Code != 201 || !strings.Contains(recKey.Body.String(), "gw_live_") || !strings.Contains(recKey.Body.String(), "hmac_") {
			t.Fatalf("expected 201 hardened key + hmac secret, got %d %s", recKey.Code, recKey.Body.String())
		}
		if recKey.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("expected security headers on admin response")
		}

		// Invalid CIDR returns 400
		recBadCidr := doAdminReq(h, http.MethodPost, "/admin/v1/api-keys", testAdminTok, map[string]any{
			"app_id":        st.Apps[0].ID.String(),
			"allowed_cidrs": []string{"not-an-ip"},
		})
		if recBadCidr.Code != 400 {
			t.Fatalf("expected 400 for invalid CIDR, got %d", recBadCidr.Code)
		}

		// Update security policy + rotate HMAC secret
		recUpdKey := doAdminReq(h, http.MethodPut, "/admin/v1/api-keys/"+st.Keys[0].ID.String(), testAdminTok, map[string]any{
			"name":                   "Updated Backend",
			"rate_limit_rpm":         120,
			"allowed_cidrs":          []string{"192.168.1.0/24"},
			"allowed_models":         []string{"internal-chat", "claude-sonnet"},
			"require_hmac_signature": true,
			"rotate_hmac_secret":     true,
		})
		if recUpdKey.Code != 200 || !strings.Contains(recUpdKey.Body.String(), "hmac_") || st.Keys[0].RateLimitRPM != 120 {
			t.Fatalf("expected 200 update key + rotated secret, got %d %s", recUpdKey.Code, recUpdKey.Body.String())
		}

		recRev := doAdminReq(h, http.MethodPost, "/admin/v1/api-keys/"+st.Keys[0].ID.String()+"/revoke", testAdminTok, nil)
		if recRev.Code != 200 || st.Keys[0].RevokedAt == nil {
			t.Fatalf("expected 200 revoke, got %d", recRev.Code)
		}
	})

	t.Run("publish immutable policy version", func(t *testing.T) {
		polID := uuid.New()
		rec := doAdminReq(h, http.MethodPost, "/admin/v1/policies/"+polID.String()+"/publish", testAdminTok, map[string]string{
			"version":     "v2",
			"bundle_rego": "package ai.guardrails",
		})
		if rec.Code != 200 || len(st.Policies) != 1 || st.Policies[0].Version != "v2" {
			t.Fatalf("expected 200 publish policy, got %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("guardrails dry-run & playground proxy", func(t *testing.T) {
		recDry := doAdminReq(h, http.MethodPost, "/admin/v1/guardrails/dry-run", testAdminTok, map[string]string{
			"text": "demo@example.com",
		})
		if recDry.Code != 200 || !strings.Contains(recDry.Body.String(), "[EMAIL_01]") {
			t.Fatalf("unexpected dry-run: %d %s", recDry.Code, recDry.Body.String())
		}

		recPlay := doAdminReq(h, http.MethodPost, "/admin/v1/playground/chat", testAdminTok, map[string]any{
			"api_key":  "gw_dev_local_test_key_0001",
			"model":    "internal-chat",
			"messages": []map[string]string{{"role": "user", "content": "hi"}},
		})
		if recPlay.Code != 200 || !strings.Contains(recPlay.Body.String(), `"http_status":422`) {
			t.Fatalf("unexpected playground response: %d %s", recPlay.Code, recPlay.Body.String())
		}
	})

	t.Run("requests list, trace detail, dynamic settings, scanners, providers/routes, policy activation", func(t *testing.T) {
		st.Requests = []store.RequestSummaryItem{{
			RequestID:     "req_trace_1",
			AppSlug:       "internal-chatbot",
			ModelAlias:    "internal-chat",
			PolicyVersion: "v1",
			Status:        "completed",
			HTTPStatus:    200,
			HasTrace:      true,
		}}
		st.TraceByID["req_trace_1"] = &store.RequestTraceDetail{
			Request:         st.Requests[0],
			ProviderSlug:    "mock-provider",
			ProviderRequest: map[string]any{"model": "internal-chat"},
			ProviderResponse: map[string]any{"id": "chatcmpl-1"},
			Timeline:        []store.TraceStep{{Step: "01_auth", Status: "ok", DurationMS: 1}},
		}

		recList := doAdminReq(h, http.MethodGet, "/admin/v1/requests", testAdminTok, nil)
		if recList.Code != 200 || !strings.Contains(recList.Body.String(), "req_trace_1") {
			t.Fatalf("unexpected requests list: %d %s", recList.Code, recList.Body.String())
		}

		recTrace := doAdminReq(h, http.MethodGet, "/admin/v1/requests/req_trace_1", testAdminTok, nil)
		if recTrace.Code != 200 || !strings.Contains(recTrace.Body.String(), "mock-provider") {
			t.Fatalf("unexpected trace detail: %d %s", recTrace.Code, recTrace.Body.String())
		}

		recSet := doAdminReq(h, http.MethodPut, "/admin/v1/settings", testAdminTok, map[string]any{
			"capture_sanitized_payloads": false,
			"max_body_bytes":             131072,
			"request_timeout_ms":         15000,
			"guardrails_timeout_ms":      2000,
			"opa_timeout_ms":             1500,
		})
		if recSet.Code != 200 || st.Settings.CaptureSanitizedPayloads {
			t.Fatalf("unexpected settings update: %d %s", recSet.Code, recSet.Body.String())
		}

		scID := uuid.New()
		st.Guardrails.Scanners = []store.ScannerItem{{ID: scID, ScannerID: "pii", Threshold: 0.7, Required: true, TimeoutMS: 1500, Enabled: true}}
		recSc := doAdminReq(h, http.MethodPut, "/admin/v1/scanners/"+scID.String(), testAdminTok, map[string]any{
			"threshold":  0.85,
			"required":   false,
			"timeout_ms": 1800,
			"enabled":    false,
		})
		if recSc.Code != 200 || st.Guardrails.Scanners[0].Enabled || st.Guardrails.Scanners[0].Threshold != 0.85 {
			t.Fatalf("unexpected scanner update: %d %s", recSc.Code, recSc.Body.String())
		}

		probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/models" && r.Header.Get("Authorization") == "Bearer sk-vllm-secret-5566" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": []map[string]string{{"id": "Qwen/Qwen2.5"}},
				})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer probeSrv.Close()

		st.Apps = append(st.Apps, store.Application{ID: uuid.New(), Slug: "internal-chatbot", Name: "Chatbot", Status: "active"})
		recPrv := doAdminReq(h, http.MethodPost, "/admin/v1/providers", testAdminTok, map[string]any{
			"slug":                   "vllm-local",
			"provider_type":          "openai_compatible",
			"base_url":               probeSrv.URL + "/v1",
			"auth_type":              "bearer",
			"api_key":                "sk-vllm-secret-5566",
			"initial_model_alias":    "vllm-fast",
			"initial_upstream_model": "Qwen/Qwen2.5",
			"bind_default_app":       true,
		})
		if recPrv.Code != 201 || len(st.Providers) != 1 || len(st.Models) != 1 || len(st.Routes) != 1 {
			t.Fatalf("unexpected create provider+quick route: %d %s", recPrv.Code, recPrv.Body.String())
		}
		if strings.Contains(recPrv.Body.String(), "sk-vllm-secret-5566") || !strings.Contains(recPrv.Body.String(), `"secret_last4":"5566"`) {
			t.Fatalf("secret leaked or missing last4 in response: %s", recPrv.Body.String())
		}

		// Updating without api_key keeps stored encrypted secret intact
		recUpd := doAdminReq(h, http.MethodPut, "/admin/v1/providers/"+st.Providers[0].ID.String(), testAdminTok, map[string]any{
			"base_url":  probeSrv.URL + "/v1",
			"residency": "local",
			"status":    "active",
		})
		if recUpd.Code != 200 || st.ProviderSecrets[st.Providers[0].ID] == "" {
			t.Fatalf("expected update to keep encrypted secret, got %d %s", recUpd.Code, recUpd.Body.String())
		}

		recTestPrv := doAdminReq(h, http.MethodPost, "/admin/v1/providers/"+st.Providers[0].ID.String()+"/test", testAdminTok, nil)
		if recTestPrv.Code != 200 || !strings.Contains(recTestPrv.Body.String(), `"ok":true`) || !strings.Contains(recTestPrv.Body.String(), "Qwen/Qwen2.5") {
			t.Fatalf("unexpected provider test response: %d %s", recTestPrv.Code, recTestPrv.Body.String())
		}

		recMdl := doAdminReq(h, http.MethodPost, "/admin/v1/models", testAdminTok, map[string]string{
			"provider_id": st.Providers[0].ID.String(), "model_alias": "vllm-qwen", "upstream_model": "Qwen/Qwen2.5",
		})
		if recMdl.Code != 201 || len(st.Models) != 2 {
			t.Fatalf("unexpected create model: %d %s", recMdl.Code, recMdl.Body.String())
		}

		oldPol := uuid.New()
		st.Policies = append(st.Policies, store.PolicyVersionItem{ID: oldPol, Version: "v1", Status: "rolled_back"})
		recAct := doAdminReq(h, http.MethodPost, "/admin/v1/policy-versions/"+oldPol.String()+"/activate", testAdminTok, nil)
		if recAct.Code != 200 || !strings.Contains(recAct.Body.String(), `"status":"active"`) {
			t.Fatalf("unexpected activate policy: %d %s", recAct.Code, recAct.Body.String())
		}

		// Discover models (preview + saved provider) & bulk import
		recDisc := doAdminReq(h, http.MethodPost, "/admin/v1/providers/discover-models", testAdminTok, map[string]any{
			"provider_id": st.Providers[0].ID.String(),
		})
		if recDisc.Code != 200 || !strings.Contains(recDisc.Body.String(), "Qwen/Qwen2.5") {
			t.Fatalf("unexpected discover-models response: %d %s", recDisc.Code, recDisc.Body.String())
		}
		recImp := doAdminReq(h, http.MethodPost, "/admin/v1/providers/"+st.Providers[0].ID.String()+"/import-models", testAdminTok, map[string]any{
			"bind_default_app": true,
			"models": []map[string]string{
				{"model_alias": "alibaba-qwen", "upstream_model": "Qwen/Qwen2.5"},
			},
		})
		if recImp.Code != 200 || !strings.Contains(recImp.Body.String(), `"imported":1`) {
			t.Fatalf("unexpected import-models: %d %s", recImp.Code, recImp.Body.String())
		}

		// Custom guardrail rules CRUD + invalid regex rejection
		recBadRegex := doAdminReq(h, http.MethodPost, "/admin/v1/guardrails/rules", testAdminTok, map[string]any{
			"name": "Bad Regex", "match_type": "regex", "pattern": "[unclosed", "action": "BLOCK",
		})
		if recBadRegex.Code != 400 {
			t.Fatalf("expected 400 on invalid regex, got %d", recBadRegex.Code)
		}
		recRule := doAdminReq(h, http.MethodPost, "/admin/v1/guardrails/rules", testAdminTok, map[string]any{
			"profile_name": "standard", "name": "Mask Garuda", "direction": "input",
			"match_type": "keyword", "pattern": "Project Garuda", "category": "PROJECT_GARUDA", "action": "MASK", "severity": "high",
		})
		if recRule.Code != 201 || len(st.CustomRules) != 1 {
			t.Fatalf("unexpected create custom rule: %d %s", recRule.Code, recRule.Body.String())
		}
		ruleID := st.CustomRules[0].ID.String()
		recUpdRule := doAdminReq(h, http.MethodPut, "/admin/v1/guardrails/rules/"+ruleID, testAdminTok, map[string]any{
			"profile_name": "standard", "name": "Mask Garuda", "direction": "input",
			"match_type": "keyword", "pattern": "Project Garuda", "category": "PROJECT_GARUDA", "action": "MASK", "severity": "high", "enabled": false,
		})
		if recUpdRule.Code != 200 || st.CustomRules[0].Enabled {
			t.Fatalf("unexpected update custom rule: %d %s", recUpdRule.Code, recUpdRule.Body.String())
		}
		recDelRule := doAdminReq(h, http.MethodDelete, "/admin/v1/guardrails/rules/"+ruleID, testAdminTok, nil)
		if recDelRule.Code != 200 || len(st.CustomRules) != 0 {
			t.Fatalf("unexpected delete custom rule: %d", recDelRule.Code)
		}
	})
}

func TestFailoverSettingsCircuitBreakerAndSSEPlayground(t *testing.T) {
	gwStub := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/v1/circuit-breakers":
			if r.Header.Get("X-Internal-Token") != "internal-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"provider_slug":"primary-p","state":"open","consecutive_failures":3,"total_failures":3,"total_successes":0,"retry_after_seconds":25}]}`))
		case "/internal/v1/circuit-breakers/primary-p/reset":
			if r.Header.Get("X-Internal-Token") != "internal-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"provider_slug":"primary-p","state":"closed"}`))
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			_, _ = w.Write([]byte("data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\ndata: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\ndata: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"SSE!\"}}]}\n\ndata: [DONE]\n\n"))
		default:
			okProbe(w, r)
		}
	}

	h, st := newTestRouter(t, gwStub, okProbe, okProbe)

	// 1. Update tenant settings with allow_buffered_streaming + CB thresholds
	recSet := doAdminReq(h, http.MethodPut, "/admin/v1/settings", testAdminTok, map[string]any{
		"capture_sanitized_payloads": true,
		"max_body_bytes":             262144,
		"request_timeout_ms":         30000,
		"guardrails_timeout_ms":      2500,
		"opa_timeout_ms":             2000,
		"allow_buffered_streaming":   true,
		"cb_failure_threshold":       4,
		"cb_cooldown_seconds":        45,
	})
	if recSet.Code != 200 || !st.Settings.AllowBufferedStreaming || st.Settings.CBFailureThreshold != 4 || st.Settings.CBCooldownSeconds != 45 {
		t.Fatalf("unexpected settings update: %d %s", recSet.Code, recSet.Body.String())
	}

	// 2. Model fallback alias & self-fallback rejection
	prvID := uuid.New()
	recSelf := doAdminReq(h, http.MethodPost, "/admin/v1/models", testAdminTok, map[string]string{
		"provider_id":          prvID.String(),
		"model_alias":          "primary-chat",
		"upstream_model":       "gpt-4o-mini",
		"fallback_model_alias": "primary-chat",
	})
	if recSelf.Code != 400 {
		t.Fatalf("expected 400 on self-fallback model, got %d (%s)", recSelf.Code, recSelf.Body.String())
	}

	recMdl := doAdminReq(h, http.MethodPost, "/admin/v1/models", testAdminTok, map[string]string{
		"provider_id":          prvID.String(),
		"model_alias":          "primary-chat",
		"upstream_model":       "gpt-4o-mini",
		"fallback_model_alias": "internal-chat",
	})
	if recMdl.Code != 201 || len(st.Models) != 1 || st.Models[0].FallbackModelAlias != "internal-chat" {
		t.Fatalf("unexpected create model with fallback: %d %s", recMdl.Code, recMdl.Body.String())
	}

	recUpd := doAdminReq(h, http.MethodPut, "/admin/v1/models/"+st.Models[0].ModelID.String(), testAdminTok, map[string]string{
		"upstream_model":       "gpt-4o-mini",
		"residency":            "global",
		"status":               "active",
		"fallback_model_alias": "backup-chat",
	})
	if recUpd.Code != 200 || st.Models[0].FallbackModelAlias != "backup-chat" {
		t.Fatalf("unexpected update model fallback: %d %s", recUpd.Code, recUpd.Body.String())
	}

	// 3. Circuit breaker list & reset proxy
	recCB := doAdminReq(h, http.MethodGet, "/admin/v1/circuit-breakers", testAdminTok, nil)
	if recCB.Code != 200 || !strings.Contains(recCB.Body.String(), `"provider_slug":"primary-p"`) {
		t.Fatalf("unexpected CB list proxy: %d %s", recCB.Code, recCB.Body.String())
	}
	recReset := doAdminReq(h, http.MethodPost, "/admin/v1/circuit-breakers/primary-p/reset", testAdminTok, nil)
	if recReset.Code != 200 || !strings.Contains(recReset.Body.String(), `"state":"closed"`) {
		t.Fatalf("unexpected CB reset proxy: %d %s", recReset.Code, recReset.Body.String())
	}

	// 4. Playground SSE parsing
	recPlay := doAdminReq(h, http.MethodPost, "/admin/v1/playground/chat", testAdminTok, map[string]any{
		"api_key":  "gw_test",
		"model":    "internal-chat",
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
		"stream":   true,
	})
	if recPlay.Code != 200 || !strings.Contains(recPlay.Body.String(), `"assembled_content":"Hello SSE!"`) {
		t.Fatalf("unexpected playground SSE response: %d %s", recPlay.Code, recPlay.Body.String())
	}
}

func TestSHA256TokenRotationAdminTokensAndAnalytics(t *testing.T) {
	h, st := newTestRouter(t, okProbe, okProbe, okProbe)

	// 1. Create App & API Key -> rotate API Key with CSPRNG-SHA256
	recApp := doAdminReq(h, http.MethodPost, "/admin/v1/applications", testAdminTok, map[string]string{"slug": "finops-app", "name": "FinOps App"})
	if recApp.Code != 201 {
		t.Fatalf("create app failed: %d %s", recApp.Code, recApp.Body.String())
	}
	recKey := doAdminReq(h, http.MethodPost, "/admin/v1/api-keys", testAdminTok, map[string]any{
		"app_id": st.Apps[0].ID.String(),
		"name":   "finops-key",
	})
	if recKey.Code != 201 || !strings.Contains(recKey.Body.String(), `"algorithm":"CSPRNG-SHA256"`) || !strings.Contains(recKey.Body.String(), "gw_live_") {
		t.Fatalf("create sha256 api key failed: %d %s", recKey.Code, recKey.Body.String())
	}
	var keyResp struct {
		Key          store.APIKeyItem `json:"key"`
		PlaintextKey string           `json:"plaintext_key"`
	}
	_ = json.Unmarshal(recKey.Body.Bytes(), &keyResp)
	if len(keyResp.PlaintextKey) != len("gw_live_")+64 {
		t.Fatalf("expected 64-hex SHA256 key, got len=%d (%s)", len(keyResp.PlaintextKey), keyResp.PlaintextKey)
	}

	recRot := doAdminReq(h, http.MethodPost, "/admin/v1/api-keys/"+keyResp.Key.ID.String()+"/rotate", testAdminTok, nil)
	if recRot.Code != 200 || !strings.Contains(recRot.Body.String(), `"algorithm":"CSPRNG-SHA256"`) {
		t.Fatalf("rotate api key failed: %d %s", recRot.Code, recRot.Body.String())
	}
	var rotResp struct {
		PlaintextKey string `json:"plaintext_key"`
	}
	_ = json.Unmarshal(recRot.Body.Bytes(), &rotResp)
	if rotResp.PlaintextKey == keyResp.PlaintextKey || len(rotResp.PlaintextKey) != len("gw_live_")+64 {
		t.Fatalf("expected distinct 64-hex rotated key")
	}

	// 2. Update App Budget & Model Costs
	recUpdApp := doAdminReq(h, http.MethodPut, "/admin/v1/applications/"+st.Apps[0].ID.String(), testAdminTok, map[string]any{
		"name": "FinOps App", "status": "active", "profile_name": "standard", "monthly_budget_usd": 25.5, "budget_action": "block",
	})
	if recUpdApp.Code != 200 || st.Apps[0].MonthlyBudgetUSD != 25.5 || st.Apps[0].BudgetAction != "block" {
		t.Fatalf("update app budget failed: %d %s", recUpdApp.Code, recUpdApp.Body.String())
	}

	// 3. Generate SHA-256 Admin Token, authenticate with it, then revoke it -> 401
	recAdm := doAdminReq(h, http.MethodPost, "/admin/v1/admin-tokens", testAdminTok, map[string]any{
		"name": "CI/CD SHA256 Token", "expires_in_days": 7,
	})
	if recAdm.Code != 201 || !strings.Contains(recAdm.Body.String(), `"algorithm":"CSPRNG-SHA256"`) {
		t.Fatalf("create admin token failed: %d %s", recAdm.Code, recAdm.Body.String())
	}
	var admResp struct {
		Token          store.AdminTokenItem `json:"token"`
		PlaintextToken string               `json:"plaintext_token"`
	}
	_ = json.Unmarshal(recAdm.Body.Bytes(), &admResp)
	if !strings.HasPrefix(admResp.PlaintextToken, "adm_live_") || len(admResp.PlaintextToken) != len("adm_live_")+64 {
		t.Fatalf("unexpected admin token format: %s", admResp.PlaintextToken)
	}

	st.Analytics = &store.AnalyticsResponse{
		TotalSpendUSD: 1.25,
		MonthSpendUSD: 1.25,
		TotalTokens:   1000,
		TotalRequests: 5,
		ByModel:       []store.AnalyticsByModel{{ModelAlias: "internal-chat", SpendUSD: 1.25}},
		ByApp:         []store.AnalyticsByApp{},
		Daily:         []store.AnalyticsDailyPoint{},
	}
	recAna := doAdminReq(h, http.MethodGet, "/admin/v1/analytics", admResp.PlaintextToken, nil)
	if recAna.Code != 200 || !strings.Contains(recAna.Body.String(), `"total_spend_usd":1.25`) {
		t.Fatalf("expected analytics accessible with SHA-256 admin token, got %d (%s)", recAna.Code, recAna.Body.String())
	}

	recRev := doAdminReq(h, http.MethodPost, "/admin/v1/admin-tokens/"+admResp.Token.ID.String()+"/revoke", testAdminTok, nil)
	if recRev.Code != 200 {
		t.Fatalf("revoke admin token failed: %d", recRev.Code)
	}
	recAfterRev := doAdminReq(h, http.MethodGet, "/admin/v1/analytics", admResp.PlaintextToken, nil)
	if recAfterRev.Code != 401 {
		t.Fatalf("expected 401 after revoking SHA-256 admin token, got %d", recAfterRev.Code)
	}
}

func TestWebhookCRUDAndSignedDelivery(t *testing.T) {
	var seenEvent, seenTS, seenSig, seenBody string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenEvent = r.Header.Get("X-AI-Gateway-Event")
		seenTS = r.Header.Get("X-AI-Gateway-Timestamp")
		seenSig = r.Header.Get("X-AI-Gateway-Signature")
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		seenBody = buf.String()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer receiver.Close()

	h, st := newTestRouter(t, okProbe, okProbe, okProbe)

	// 1. Create webhook -> generates whsec_<64-hex> CSPRNG SHA-256 secret
	recCreate := doAdminReq(h, http.MethodPost, "/admin/v1/webhooks", testAdminTok, map[string]any{
		"name":        "SOC Splunk HEC",
		"url":         receiver.URL,
		"event_types": []string{"security.block", "budget.exceeded"},
	})
	if recCreate.Code != 201 || !strings.Contains(recCreate.Body.String(), `"algorithm":"CSPRNG-SHA256"`) {
		t.Fatalf("create webhook failed: %d %s", recCreate.Code, recCreate.Body.String())
	}
	var createResp struct {
		Webhook         store.WebhookEndpointItem `json:"webhook"`
		PlaintextSecret string                    `json:"plaintext_secret"`
	}
	_ = json.Unmarshal(recCreate.Body.Bytes(), &createResp)
	if !strings.HasPrefix(createResp.PlaintextSecret, "whsec_") || len(createResp.PlaintextSecret) != len("whsec_")+64 {
		t.Fatalf("expected 64-hex whsec_ secret, got %s", createResp.PlaintextSecret)
	}

	// 2. Test signed delivery & verify X-AI-Gateway-Signature
	recTest := doAdminReq(h, http.MethodPost, "/admin/v1/webhooks/"+createResp.Webhook.ID.String()+"/test", testAdminTok, nil)
	if recTest.Code != 200 || !strings.Contains(recTest.Body.String(), `"ok":true`) {
		t.Fatalf("test webhook failed: %d %s", recTest.Code, recTest.Body.String())
	}
	if seenEvent != "webhook.test" || seenTS == "" || !strings.HasPrefix(seenSig, "sha256=") || !strings.Contains(seenBody, "webhook.test") {
		t.Fatalf("unexpected delivered webhook headers/body: event=%s ts=%s sig=%s body=%s", seenEvent, seenTS, seenSig, seenBody)
	}

	// 3. Delete webhook
	recDel := doAdminReq(h, http.MethodDelete, "/admin/v1/webhooks/"+createResp.Webhook.ID.String(), testAdminTok, nil)
	if recDel.Code != 200 || len(st.Webhooks) != 0 {
		t.Fatalf("delete webhook failed: %d", recDel.Code)
	}
}

func TestMatureTenantConfigValidationAndEnforcement(t *testing.T) {
	h, st := newTestRouter(t, okProbe, okProbe, okProbe)
	appID := uuid.New()
	st.Apps = []store.Application{{
		ID:          appID,
		TenantID:    uuid.MustParse("00000000-0000-4000-8000-000000000001"),
		Slug:        "demo-app",
		Name:        "Demo App",
		Status:      "active",
		ProfileName: "standard",
	}}

	// 1. Reject invalid CIDR & invalid environment
	recBadEnv := doAdminReq(h, http.MethodPut, "/admin/v1/settings", testAdminTok, map[string]any{
		"environment":                "sandbox",
		"max_body_bytes":             262144,
		"request_timeout_ms":         30000,
		"guardrails_timeout_ms":      2500,
		"opa_timeout_ms":             2000,
		"capture_sanitized_payloads": true,
	})
	if recBadEnv.Code != 400 {
		t.Fatalf("expected 400 for invalid environment, got %d", recBadEnv.Code)
	}

	recBadCIDR := doAdminReq(h, http.MethodPut, "/admin/v1/settings", testAdminTok, map[string]any{
		"tenant_allowed_cidrs":       []string{"not-an-ip"},
		"max_body_bytes":             262144,
		"request_timeout_ms":         30000,
		"guardrails_timeout_ms":      2500,
		"opa_timeout_ms":             2000,
		"capture_sanitized_payloads": true,
	})
	if recBadCIDR.Code != 400 {
		t.Fatalf("expected 400 for invalid tenant CIDR, got %d", recBadCIDR.Code)
	}

	// 2. Update mature tenant settings
	recUpd := doAdminReq(h, http.MethodPut, "/admin/v1/settings", testAdminTok, map[string]any{
		"tenant_name":                "Acme Financial Corp",
		"environment":                "staging",
		"default_profile":            "restricted",
		"allowed_residencies":        []string{"id-local", "ap-southeast-1"},
		"audit_retention_days":       365,
		"default_key_expiry_days":    45,
		"require_key_expiry":         true,
		"enforce_hmac_all_keys":      true,
		"tenant_allowed_cidrs":       []string{"10.0.0.0/8", "203.0.113.12"},
		"tenant_rate_limit_rpm":      500,
		"capture_sanitized_payloads": true,
		"max_body_bytes":             1048576,
		"request_timeout_ms":         30000,
		"guardrails_timeout_ms":      2500,
		"opa_timeout_ms":             2000,
		"allow_buffered_streaming":   true,
		"cb_failure_threshold":       5,
		"cb_cooldown_seconds":        45,
	})
	if recUpd.Code != 200 {
		t.Fatalf("expected 200 updating mature tenant settings, got %d (%s)", recUpd.Code, recUpd.Body.String())
	}
	var updated store.TenantSettingsItem
	_ = json.Unmarshal(recUpd.Body.Bytes(), &updated)
	if updated.TenantName != "Acme Financial Corp" || updated.Environment != "staging" || updated.AuditRetentionDays != 365 || updated.TenantRateLimitRPM != 500 || !updated.EnforceHMACAllKeys {
		t.Fatalf("unexpected updated settings: %+v", updated)
	}
	if len(updated.TenantAllowedCIDRs) != 2 || updated.TenantAllowedCIDRs[1] != "203.0.113.12/32" {
		t.Fatalf("expected normalized CIDRs, got %+v", updated.TenantAllowedCIDRs)
	}

	// 3. New API key automatically inherits default expiry (45d) & enforced HMAC signing
	recKey := doAdminReq(h, http.MethodPost, "/admin/v1/api-keys", testAdminTok, map[string]any{
		"app_id": appID.String(),
		"name":   "enforced-policy-key",
	})
	if recKey.Code != 201 {
		t.Fatalf("expected 201 creating key under tenant policy, got %d (%s)", recKey.Code, recKey.Body.String())
	}
	var keyResp struct {
		Key                 store.APIKeyItem `json:"key"`
		PlaintextHMACSecret string           `json:"plaintext_hmac_secret"`
	}
	_ = json.Unmarshal(recKey.Body.Bytes(), &keyResp)
	if !keyResp.Key.RequireHMACSignature || keyResp.Key.ExpiresAt == nil || !strings.HasPrefix(keyResp.PlaintextHMACSecret, "hmac_") {
		t.Fatalf("expected key to inherit tenant expiry & HMAC enforcement, got %+v (hmac=%q)", keyResp.Key, keyResp.PlaintextHMACSecret)
	}
}

func TestProviderTestRetriesTransient503AndFallsBackToActiveModel(t *testing.T) {
	t.Run("retries transient 503 Envoy reset on GET /models and succeeds", func(t *testing.T) {
		var calls int
		upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("upstream connect error or disconnect/reset before headers. reset reason: connection termination"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[{"id":"deepseek-v4.1-flash"}]}`))
		}))
		defer upstreamSrv.Close()

		h, st := newTestRouter(t, okProbe, okProbe, okProbe)
		prvID := uuid.New()
		st.Providers = []store.ProviderItem{{
			ID:           prvID,
			Slug:         "alibaba-token-plan",
			ProviderType: "openai_compatible",
			BaseURL:      upstreamSrv.URL + "/v1",
			AuthType:     "none",
			Residency:    "ap-southeast-1",
			Status:       "active",
		}}

		rec := doAdminReq(h, http.MethodPost, "/admin/v1/providers/"+prvID.String()+"/test", testAdminTok, map[string]any{})
		if rec.Code != 200 {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		var out struct {
			OK           bool     `json:"ok"`
			HTTPStatus   int      `json:"http_status"`
			Message      string   `json:"message"`
			SampleModels []string `json:"sample_models"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if !out.OK || out.HTTPStatus != 200 || len(out.SampleModels) != 1 || out.SampleModels[0] != "deepseek-v4.1-flash" {
			t.Fatalf("unexpected retry outcome: %+v (calls=%d)", out, calls)
		}
		if calls != 2 {
			t.Fatalf("expected 2 attempts on transient 503, got %d", calls)
		}
	})

	t.Run("falls back to active configured model chat completion when GET /models keeps returning 503", func(t *testing.T) {
		var modelsCalls, chatCalls int
		upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/models") {
				modelsCalls++
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("upstream connect error or disconnect/reset before headers. reset reason: connection termination"))
				return
			}
			if strings.HasSuffix(r.URL.Path, "/chat/completions") {
				chatCalls++
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"chatcmpl-test","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer upstreamSrv.Close()

		h, st := newTestRouter(t, okProbe, okProbe, okProbe)
		prvID := uuid.New()
		st.Providers = []store.ProviderItem{{
			ID:           prvID,
			Slug:         "alibaba-token-plan",
			ProviderType: "openai_compatible",
			BaseURL:      upstreamSrv.URL + "/v1",
			AuthType:     "none",
			Residency:    "ap-southeast-1",
			Status:       "active",
		}}
		st.Models = []store.ModelRouteItem{{
			ModelID:       uuid.New(),
			ModelAlias:    "deepseek-v4.1-flash",
			UpstreamModel: "deepseek-v4.1-flash",
			ModelStatus:   "active",
			ProviderSlug:  "alibaba-token-plan",
			ProviderType:  "openai_compatible",
		}}

		rec := doAdminReq(h, http.MethodPost, "/admin/v1/providers/"+prvID.String()+"/test", testAdminTok, map[string]any{})
		if rec.Code != 200 {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		var out struct {
			OK           bool     `json:"ok"`
			HTTPStatus   int      `json:"http_status"`
			Message      string   `json:"message"`
			SampleModels []string `json:"sample_models"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if !out.OK || out.HTTPStatus != 200 || !strings.Contains(out.Message, "deepseek-v4.1-flash") {
			t.Fatalf("expected active-model fallback success, got %+v (modelsCalls=%d chatCalls=%d)", out, modelsCalls, chatCalls)
		}
		if modelsCalls != 2 || chatCalls != 1 {
			t.Fatalf("expected 2 /models attempts + 1 /chat/completions fallback, got models=%d chat=%d", modelsCalls, chatCalls)
		}
	})
}
