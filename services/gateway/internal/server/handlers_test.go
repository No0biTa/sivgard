package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-guardrails/platform/services/gateway/internal/auth"
	"github.com/ai-guardrails/platform/services/gateway/internal/guardrails"
	"github.com/ai-guardrails/platform/services/gateway/internal/litellm"
	"github.com/ai-guardrails/platform/services/gateway/internal/opa"
	"github.com/ai-guardrails/platform/services/gateway/internal/providers"
	"github.com/ai-guardrails/platform/services/gateway/internal/store"
	"github.com/google/uuid"
)

const (
	testPepper        = "dev-pepper-change-me-32bytes-min"
	testAPIKey        = "gw_dev_local_test_key_0001"
	testInternalToken = "dev-internal-token-change-me"
)

func setupTestEnv(
	t *testing.T,
	opaHandler http.HandlerFunc,
	guardHandler http.HandlerFunc,
	llmHandler http.HandlerFunc,
) (http.Handler, *store.MockStore, *atomic.Int32) {
	t.Helper()

	var llmCalls atomic.Int32
	opaSrv := httptest.NewServer(opaHandler)
	t.Cleanup(opaSrv.Close)

	guardSrv := httptest.NewServer(guardHandler)
	t.Cleanup(guardSrv.Close)

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		llmHandler(w, r)
	}))
	t.Cleanup(llmSrv.Close)

	tenantID := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	appID := uuid.MustParse("00000000-0000-4000-8000-000000000011")
	providerID := uuid.MustParse("00000000-0000-4000-8000-000000000021")
	modelID := uuid.MustParse("00000000-0000-4000-8000-000000000031")

	st := store.NewMockStore()
	st.KeysByHash[auth.HashAPIKey(testAPIKey, testPepper)] = &store.APIKeyRecord{
		KeyID:        uuid.New(),
		TenantID:     tenantID,
		AppID:        appID,
		Roles:        []string{"inference"},
		TenantStatus: "active",
		AppStatus:    "active",
		AppSlug:      "internal-chatbot",
	}
	st.Models = []store.AuthorizedModel{
		{
			ModelID:       modelID,
			ModelAlias:    "internal-chat",
			UpstreamModel: "openai/mock-chat",
			ProviderSlug:  "mock-provider",
		},
	}
	st.RoutesByAlias["internal-chat"] = &store.ModelRoute{
		ModelID:       modelID,
		ModelAlias:    "internal-chat",
		UpstreamModel: "openai/mock-chat",
		ProviderID:    providerID,
		ProviderSlug:  "mock-provider",
	}
	st.Binding = &store.PolicyBinding{
		PolicyVersion: "v1",
		ProfileName:   "standard",
		StrictBuffer:  true,
	}
	st.Settings = &store.TenantSettings{
		CaptureSanitizedPayloads: true,
		MaxBodyBytes:             1024,
		RequestTimeoutMS:         500,
		GuardrailsTimeoutMS:      200,
		OPATimeoutMS:             200,
	}

	router := NewRouter(Dependencies{
		Store:          st,
		OPA:            opa.NewClient(opaSrv.URL, 200*time.Millisecond),
		Guardrails:     guardrails.NewClient(guardSrv.URL, testInternalToken, 200*time.Millisecond),
		LiteLLM:        litellm.NewClient(llmSrv.URL, "master-key", 200*time.Millisecond),
		APIKeyPepper:   testPepper,
		MaxBodyBytes:   1024,
		RequestTimeout: 500 * time.Millisecond,
	})
	return router, st, &llmCalls
}

func defaultOPAOK(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/health" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
		return
	}
	var payload struct {
		Input opa.DecisionInput `json:"input"`
	}
	_ = json.NewDecoder(r.Body).Decode(&payload)
	decision := "ALLOW"
	if !payload.Input.RouteAllowed || !payload.Input.MandatoryOK || payload.Input.BlockFindings > 0 {
		decision = "BLOCK"
	} else if payload.Input.MaskFindings > 0 {
		decision = "MASK"
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"result":"` + decision + `"}`))
}

func defaultGuardrailsOK(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/readyz" || r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	var req guardrails.InspectRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(guardrails.InspectResponse{
		Decision:          "ALLOW",
		PolicyVersion:     req.PolicyVersion,
		Findings:          []guardrails.Finding{},
		SanitizedSegments: req.Segments,
		MandatoryOK:       true,
		DurationMS:        2,
	})
}

func defaultLLMOK(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{
		"id":"chatcmpl-123","object":"chat.completion","created":1700000000,"model":"mock-chat",
		"choices":[{"index":0,"message":{"role":"assistant","content":"Hello back"},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}
	}`))
}

func doReq(h http.Handler, method, path, apiKey string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeErrCode(t *testing.T, body []byte) ErrorResponse {
	t.Helper()
	var resp ErrorResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("failed decoding error response %q: %v", string(body), err)
	}
	if resp.RequestID == "" {
		t.Fatalf("expected non-empty request_id in error response")
	}
	return resp
}

func TestChatCompletionsSuccessAndAudit(t *testing.T) {
	h, st, llmCalls := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)
	body := []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"Hello gateway"}]}`)

	rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if llmCalls.Load() != 1 {
		t.Fatalf("expected 1 llm call, got %d", llmCalls.Load())
	}

	var resp ChatCompletionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode resp: %v", err)
	}
	if resp.Model != "internal-chat" || resp.Usage.TotalTokens != 6 || resp.RequestID == "" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(st.Recorded) != 1 || st.Recorded[0].Status != "completed" || st.Recorded[0].TotalTokens != 6 {
		t.Fatalf("expected 1 completed audit record, got %+v", st.Recorded)
	}
	if st.Recorded[0].Trace == nil || len(st.Recorded[0].Trace.Timeline) < 6 {
		t.Fatalf("expected detailed trace timeline, got %+v", st.Recorded[0].Trace)
	}
}

func TestDynamicTraceCaptureAndScannerOverrides(t *testing.T) {
	t.Run("captures sanitized provider request & response when enabled and passes scanner overrides", func(t *testing.T) {
		var seenOverrides []guardrails.ScannerOverride
		guardHandler := func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/internal/v1/inspect/input" {
				var req guardrails.InspectRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				seenOverrides = req.ScannerOverrides
				_ = json.NewEncoder(w).Encode(guardrails.InspectResponse{
					Decision:      "MASK",
					PolicyVersion: "v1",
					Findings: []guardrails.Finding{{
						SegmentID: "m0", Start: 7, End: 23, Category: "EMAIL_ADDRESS", Severity: "medium", Scanner: "pii", Confidence: 0.95,
					}},
					SanitizedSegments: []guardrails.Segment{{ID: "m0", Role: "user", Text: "Email: [EMAIL_01]"}},
					MandatoryOK:       true,
					DurationMS:        3,
				})
				return
			}
			defaultGuardrailsOK(w, r)
		}
		h, st, _ := setupTestEnv(t, defaultOPAOK, guardHandler, defaultLLMOK)
		st.Scanners = []store.ScannerConfig{
			{ScannerID: "pii", Version: "v1", Threshold: 0.65, Required: true, TimeoutMS: 1200, Enabled: true},
		}

		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"Email: demo@example.com"}]}`))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if len(seenOverrides) != 1 || seenOverrides[0].Threshold != 0.65 {
			t.Fatalf("expected scanner overrides forwarded, got %+v", seenOverrides)
		}
		tr := st.Recorded[0].Trace
		if tr == nil || !strings.Contains(string(tr.ProviderRequestJSON), "[EMAIL_01]") || strings.Contains(string(tr.ProviderRequestJSON), "demo@example.com") {
			t.Fatalf("expected sanitized ProviderRequestJSON without raw email, got %s", string(tr.ProviderRequestJSON))
		}
		if !strings.Contains(string(tr.ProviderResponseJSON), "Hello back") {
			t.Fatalf("expected ProviderResponseJSON captured, got %s", string(tr.ProviderResponseJSON))
		}
	})

	t.Run("omits provider payload JSON when capture_sanitized_payloads=false", func(t *testing.T) {
		h, st, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)
		st.Settings.CaptureSanitizedPayloads = false

		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hello"}]}`))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		tr := st.Recorded[0].Trace
		if tr == nil || len(tr.ProviderRequestJSON) != 0 || len(tr.ProviderResponseJSON) != 0 || len(tr.Timeline) < 6 {
			t.Fatalf("expected nil payload JSONs and valid timeline, got %+v", tr)
		}
	})
}

func TestGuardrailsIntegrationFlows(t *testing.T) {
	t.Run("input PII masked before LiteLLM and security_events recorded", func(t *testing.T) {
		var forwardedBody string
		guardHandler := func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/internal/v1/inspect/input" {
				var req guardrails.InspectRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				_ = json.NewEncoder(w).Encode(guardrails.InspectResponse{
					Decision:      "MASK",
					PolicyVersion: "v1",
					Findings: []guardrails.Finding{{
						SegmentID: "m0", Start: 7, End: 23, Category: "EMAIL_ADDRESS", Severity: "medium", Scanner: "pii", Confidence: 0.95,
					}},
					SanitizedSegments: []guardrails.Segment{{ID: "m0", Role: "user", Text: "Email: [EMAIL_01]"}},
					MandatoryOK:       true,
					DurationMS:        4,
				})
				return
			}
			defaultGuardrailsOK(w, r)
		}
		llmHandler := func(w http.ResponseWriter, r *http.Request) {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			forwardedBody = buf.String()
			defaultLLMOK(w, r)
		}

		h, st, _ := setupTestEnv(t, defaultOPAOK, guardHandler, llmHandler)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"Email: demo@example.com"}]}`))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if strings.Contains(forwardedBody, "demo@example.com") || !strings.Contains(forwardedBody, "[EMAIL_01]") {
			t.Fatalf("expected masked payload forwarded to LiteLLM, got %s", forwardedBody)
		}
		if len(st.Recorded) != 1 || st.Recorded[0].Decision != "MASK" || len(st.Recorded[0].SecurityEvents) != 1 {
			t.Fatalf("expected MASK audit & security_event, got %+v", st.Recorded)
		}
		ev := st.Recorded[0].SecurityEvents[0]
		if ev.Direction != "input" || ev.Action != "MASK" || ev.Category != "EMAIL_ADDRESS" {
			t.Fatalf("unexpected security event: %+v", ev)
		}
	})

	t.Run("input secret BLOCK never calls LiteLLM", func(t *testing.T) {
		guardHandler := func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/internal/v1/inspect/input" {
				_ = json.NewEncoder(w).Encode(guardrails.InspectResponse{
					Decision:      "BLOCK",
					PolicyVersion: "v1",
					Findings: []guardrails.Finding{{
						SegmentID: "m0", Start: 0, End: 20, Category: "SECRET_AWS_KEY", Severity: "critical", Scanner: "secret", Confidence: 0.98,
					}},
					SanitizedSegments: []guardrails.Segment{},
					MandatoryOK:       true,
					DurationMS:        2,
				})
				return
			}
			defaultGuardrailsOK(w, r)
		}

		h, st, llmCalls := setupTestEnv(t, defaultOPAOK, guardHandler, defaultLLMOK)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"AKIAIOSFODNN7EXAMPLE"}]}`))
		if rec.Code != http.StatusUnprocessableEntity || llmCalls.Load() != 0 {
			t.Fatalf("expected 422 & 0 llm calls, got %d calls=%d", rec.Code, llmCalls.Load())
		}
		if decodeErrCode(t, rec.Body.Bytes()).Error.Code != "policy_violation" {
			t.Fatalf("expected policy_violation")
		}
		if len(st.Recorded) != 1 || len(st.Recorded[0].SecurityEvents) != 1 || st.Recorded[0].SecurityEvents[0].Action != "BLOCK" {
			t.Fatalf("expected BLOCK security_event, got %+v", st.Recorded)
		}
	})

	t.Run("input guardrails 503 fails closed", func(t *testing.T) {
		guardHandler := func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		h, _, llmCalls := setupTestEnv(t, defaultOPAOK, guardHandler, defaultLLMOK)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hello"}]}`))
		if rec.Code != http.StatusServiceUnavailable || llmCalls.Load() != 0 {
			t.Fatalf("expected 503 & 0 llm calls, got %d calls=%d", rec.Code, llmCalls.Load())
		}
		if decodeErrCode(t, rec.Body.Bytes()).Error.Code != "security_unavailable" {
			t.Fatalf("expected security_unavailable")
		}
	})

	t.Run("output PII leak masked before release", func(t *testing.T) {
		guardHandler := func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/internal/v1/inspect/output" {
				_ = json.NewEncoder(w).Encode(guardrails.InspectResponse{
					Decision:      "MASK",
					PolicyVersion: "v1",
					Findings: []guardrails.Finding{{
						SegmentID: "c0", Start: 7, End: 28, Category: "EMAIL_ADDRESS", Severity: "medium", Scanner: "pii", Confidence: 0.95,
					}},
					SanitizedSegments: []guardrails.Segment{{ID: "c0", Role: "assistant", Text: "Email: [EMAIL_01]"}},
					MandatoryOK:       true,
					DurationMS:        3,
				})
				return
			}
			defaultGuardrailsOK(w, r)
		}
		llmHandler := func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"id":"chatcmpl-123","object":"chat.completion","created":1700000000,"model":"mock-chat",
				"choices":[{"index":0,"message":{"role":"assistant","content":"Email: leak.test@example.com"},"finish_reason":"stop"}],
				"usage":{"prompt_tokens":4,"completion_tokens":5,"total_tokens":9}
			}`))
		}

		h, st, _ := setupTestEnv(t, defaultOPAOK, guardHandler, llmHandler)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "leak.test@example.com") || !strings.Contains(rec.Body.String(), "[EMAIL_01]") {
			t.Fatalf("expected masked output in response, got %s", rec.Body.String())
		}
		if len(st.Recorded) != 1 || len(st.Recorded[0].SecurityEvents) != 1 || st.Recorded[0].SecurityEvents[0].Direction != "output" {
			t.Fatalf("expected output security event, got %+v", st.Recorded)
		}
	})

	t.Run("output secret leak BLOCK prevents release", func(t *testing.T) {
		guardHandler := func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/internal/v1/inspect/output" {
				_ = json.NewEncoder(w).Encode(guardrails.InspectResponse{
					Decision:      "BLOCK",
					PolicyVersion: "v1",
					Findings: []guardrails.Finding{{
						SegmentID: "c0", Start: 0, End: 20, Category: "SECRET_AWS_KEY", Severity: "critical", Scanner: "secret", Confidence: 0.98,
					}},
					SanitizedSegments: []guardrails.Segment{},
					MandatoryOK:       true,
					DurationMS:        2,
				})
				return
			}
			defaultGuardrailsOK(w, r)
		}
		llmHandler := func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"id":"chatcmpl-123","object":"chat.completion","created":1700000000,"model":"mock-chat",
				"choices":[{"index":0,"message":{"role":"assistant","content":"AKIAIOSFODNN7EXAMPLE"},"finish_reason":"stop"}],
				"usage":{"prompt_tokens":4,"completion_tokens":5,"total_tokens":9}
			}`))
		}

		h, _, _ := setupTestEnv(t, defaultOPAOK, guardHandler, llmHandler)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422, got %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("leaked secret in response body")
		}
	})

	t.Run("output guardrails timeout fails closed 503", func(t *testing.T) {
		guardHandler := func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/internal/v1/inspect/output" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			defaultGuardrailsOK(w, r)
		}
		h, _, _ := setupTestEnv(t, defaultOPAOK, guardHandler, defaultLLMOK)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "Hello back") {
			t.Fatalf("expected 503 & no unvalidated output, got %d (%s)", rec.Code, rec.Body.String())
		}
	})
}

func TestListModelsAuthorizedOnly(t *testing.T) {
	h, _, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)

	rec := doReq(h, http.MethodGet, "/v1/models", testAPIKey, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var resp ModelListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode models: %v", err)
	}
	if len(resp.Data) != 1 || resp.Data[0].ID != "internal-chat" {
		t.Fatalf("unexpected models: %+v", resp.Data)
	}
}

func TestErrorMappings(t *testing.T) {
	t.Run("401 invalid api key", func(t *testing.T) {
		h, _, llmCalls := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", "wrong_key", []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
		errResp := decodeErrCode(t, rec.Body.Bytes())
		if errResp.Error.Code != "invalid_api_key" || llmCalls.Load() != 0 {
			t.Fatalf("unexpected error=%+v llmCalls=%d", errResp, llmCalls.Load())
		}
	})

	t.Run("403 unauthorized model", func(t *testing.T) {
		h, st, llmCalls := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"forbidden-model","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
		errResp := decodeErrCode(t, rec.Body.Bytes())
		if errResp.Error.Code != "unauthorized_model" || llmCalls.Load() != 0 || len(st.Recorded) != 1 {
			t.Fatalf("unexpected err=%+v llmCalls=%d recorded=%d", errResp, llmCalls.Load(), len(st.Recorded))
		}
	})

	t.Run("400 stream rejected & unknown fields", func(t *testing.T) {
		h, _, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusBadRequest || decodeErrCode(t, rec.Body.Bytes()).Error.Code != "invalid_request" {
			t.Fatalf("expected 400 invalid_request for stream=true, got %d", rec.Code)
		}

		rec2 := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","unknown":1,"messages":[{"role":"user","content":"hi"}]}`))
		if rec2.Code != http.StatusBadRequest || decodeErrCode(t, rec2.Body.Bytes()).Error.Code != "invalid_request" {
			t.Fatalf("expected 400 invalid_request for unknown field, got %d", rec2.Code)
		}
	})

	t.Run("413 payload too large", func(t *testing.T) {
		h, _, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)
		huge := `{"model":"internal-chat","messages":[{"role":"user","content":"` + strings.Repeat("a", 2048) + `"}]}`
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(huge))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d", rec.Code)
		}
		if decodeErrCode(t, rec.Body.Bytes()).Error.Code != "payload_too_large" {
			t.Fatalf("expected payload_too_large code")
		}
	})

	t.Run("422 opa block never calls litellm", func(t *testing.T) {
		h, _, llmCalls := setupTestEnv(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"result":"BLOCK"}`))
		}, defaultGuardrailsOK, defaultLLMOK)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusUnprocessableEntity || llmCalls.Load() != 0 {
			t.Fatalf("expected 422 & 0 llm calls, got %d calls=%d", rec.Code, llmCalls.Load())
		}
		if decodeErrCode(t, rec.Body.Bytes()).Error.Code != "policy_violation" {
			t.Fatalf("expected policy_violation")
		}
	})

	t.Run("503 opa timeout fail-closed", func(t *testing.T) {
		h, _, llmCalls := setupTestEnv(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}, defaultGuardrailsOK, defaultLLMOK)
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusServiceUnavailable || llmCalls.Load() != 0 {
			t.Fatalf("expected 503 & 0 llm calls, got %d calls=%d", rec.Code, llmCalls.Load())
		}
		if decodeErrCode(t, rec.Body.Bytes()).Error.Code != "security_unavailable" {
			t.Fatalf("expected security_unavailable")
		}
	})

	t.Run("502 provider error", func(t *testing.T) {
		h, _, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		})
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusBadGateway || decodeErrCode(t, rec.Body.Bytes()).Error.Code != "provider_error" {
			t.Fatalf("expected 502 provider_error, got %d", rec.Code)
		}
	})

	t.Run("504 provider deadline exceeded", func(t *testing.T) {
		h, _, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(350 * time.Millisecond)
			defaultLLMOK(w, nil)
		})
		rec := doReq(h, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`))
		if rec.Code != http.StatusGatewayTimeout || decodeErrCode(t, rec.Body.Bytes()).Error.Code != "deadline_exceeded" {
			t.Fatalf("expected 504 deadline_exceeded, got %d (%s)", rec.Code, rec.Body.String())
		}
	})
}

func TestProbesAndMetrics(t *testing.T) {
	h, st, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)

	recH := doReq(h, http.MethodGet, "/healthz", "", nil)
	if recH.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", recH.Code)
	}

	recR := doReq(h, http.MethodGet, "/readyz", "", nil)
	if recR.Code != http.StatusOK {
		t.Fatalf("expected 200 on /readyz, got %d", recR.Code)
	}

	st.PingErr = errors.New("db down")
	recRDown := doReq(h, http.MethodGet, "/readyz", "", nil)
	if recRDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on degraded /readyz, got %d", recRDown.Code)
	}
	st.PingErr = nil

	// /readyz returns 503 when Guardrails is down
	hDown, _, _ := setupTestEnv(t, defaultOPAOK, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}, defaultLLMOK)
	recGuardDown := doReq(hDown, http.MethodGet, "/readyz", "", nil)
	if recGuardDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when guardrails down, got %d", recGuardDown.Code)
	}

	recM := doReq(h, http.MethodGet, "/metrics", "", nil)
	if recM.Code != http.StatusOK || !strings.Contains(recM.Body.String(), "gateway_requests_total") {
		t.Fatalf("expected prometheus metrics, got %d (%s)", recM.Code, recM.Body.String())
	}
}

func TestDynamicUniversalProviderRouting(t *testing.T) {
	const masterKey = "test-provider-secret-encryption-key"
	sealed, err := providers.Encrypt("sk-ant-secret-9999", masterKey)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	var seenKey, seenVer, seenBody string
	anthropicSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenKey = r.Header.Get("x-api-key")
		seenVer = r.Header.Get("anthropic-version")
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		seenBody = buf.String()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":          "msg_dyn_1",
			"model":       "claude-3-5-sonnet-latest",
			"stop_reason": "end_turn",
			"content":     []map[string]string{{"type": "text", "text": "Dynamic Claude reply"}},
			"usage":       map[string]int{"input_tokens": 11, "output_tokens": 6},
		})
	}))
	defer anthropicSrv.Close()

	opaSrv := httptest.NewServer(http.HandlerFunc(defaultOPAOK))
	defer opaSrv.Close()

	guardSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/input") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision":           "MASK",
				"policy_version":     "v1",
				"findings":           []map[string]any{{"segment_id": "m0", "category": "EMAIL", "severity": "medium", "scanner": "pii", "confidence": 0.99}},
				"sanitized_segments": []map[string]string{{"id": "m0", "role": "user", "text": "Contact [EMAIL_01]"}},
				"mandatory_ok":       true,
				"duration_ms":        2,
			})
			return
		}
		defaultGuardrailsOK(w, r)
	}))
	defer guardSrv.Close()

	tenantID := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	appID := uuid.MustParse("00000000-0000-4000-8000-000000000011")
	st := store.NewMockStore()
	st.KeysByHash[auth.HashAPIKey(testAPIKey, testPepper)] = &store.APIKeyRecord{
		KeyID:        uuid.New(),
		TenantID:     tenantID,
		AppID:        appID,
		Roles:        []string{"inference"},
		TenantStatus: "active",
		AppStatus:    "active",
		AppSlug:      "internal-chatbot",
	}
	st.RoutesByAlias["claude-sonnet"] = &store.ModelRoute{
		ModelID:                  uuid.New(),
		ModelAlias:               "claude-sonnet",
		UpstreamModel:            "claude-3-5-sonnet-latest",
		ProviderID:               uuid.New(),
		ProviderSlug:             "anthropic-prod",
		ProviderType:             "anthropic",
		ProviderBaseURL:          anthropicSrv.URL,
		ProviderAuthType:         "api_key_header",
		ProviderSecretCiphertext: sealed,
	}
	st.Binding = &store.PolicyBinding{PolicyVersion: "v1", ProfileName: "standard", StrictBuffer: true}

	router := NewRouter(Dependencies{
		Store:        st,
		OPA:          opa.NewClient(opaSrv.URL, time.Second),
		Guardrails:   guardrails.NewClient(guardSrv.URL, testInternalToken, time.Second),
		LiteLLM:      litellm.NewClient("http://127.0.0.1:9", "unused", time.Second),
		Providers:    providers.NewRouter(masterKey, 2*time.Second),
		APIKeyPepper: testPepper,
	})

	rec := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"claude-sonnet","messages":[{"role":"user","content":"Contact secret@example.com"}]}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 routing directly to anthropic provider, got %d (%s)", rec.Code, rec.Body.String())
	}
	if seenKey != "sk-ant-secret-9999" || seenVer != "2023-06-01" {
		t.Fatalf("unexpected anthropic headers: key=%q ver=%q", seenKey, seenVer)
	}
	if strings.Contains(seenBody, "secret@example.com") || !strings.Contains(seenBody, "[EMAIL_01]") {
		t.Fatalf("expected masked payload sent to anthropic, got %s", seenBody)
	}
	if len(st.Recorded) != 1 || st.Recorded[0].Trace == nil || !strings.Contains(string(st.Recorded[0].Trace.ProviderRequestJSON), "[EMAIL_01]") {
		t.Fatalf("expected sanitized Anthropic wire payload stored in trace")
	}
}

func TestEndpointSecurityControls(t *testing.T) {
	const masterKey = "test-master-secret-key"
	hmacPlain := "hmac_unit_test_secret_1234"
	hmacSealed, err := providers.Encrypt(hmacPlain, masterKey)
	if err != nil {
		t.Fatalf("encrypt hmac secret: %v", err)
	}

	_, st, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)
	keyHash := auth.HashAPIKey(testAPIKey, testPepper)
	keyRec := st.KeysByHash[keyHash]
	keyRec.RateLimitRPM = 2
	keyRec.DailyTokenQuota = 1000
	keyRec.AllowedCIDRs = []string{"127.0.0.1/32", "192.0.2.0/24"}
	keyRec.AllowedModels = []string{"internal-chat"}
	keyRec.RequireHMACSignature = true
	keyRec.HMACSecretCiphertext = hmacSealed

	opaSrv := httptest.NewServer(http.HandlerFunc(defaultOPAOK))
	defer opaSrv.Close()
	guardSrv := httptest.NewServer(http.HandlerFunc(defaultGuardrailsOK))
	defer guardSrv.Close()
	llmSrv := httptest.NewServer(http.HandlerFunc(defaultLLMOK))
	defer llmSrv.Close()

	router := NewRouter(Dependencies{
		Store:             st,
		OPA:               opa.NewClient(opaSrv.URL, time.Second),
		Guardrails:        guardrails.NewClient(guardSrv.URL, testInternalToken, time.Second),
		LiteLLM:           litellm.NewClient(llmSrv.URL, "k", time.Second),
		APIKeyPepper:      testPepper,
		ProviderSecretKey: masterKey,
	})

	doSecurityReq := func(remoteIP string, bodyBytes []byte, signed bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(bodyBytes))
		r.RemoteAddr = remoteIP
		r.Header.Set("Authorization", "Bearer "+testAPIKey)
		r.Header.Set("Content-Type", "application/json")
		if signed {
			ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
			sig := auth.ComputeHMACSignature(http.MethodPost, "/v1/chat/completions", ts, bodyBytes, hmacPlain)
			r.Header.Set("X-Timestamp", ts)
			r.Header.Set("X-Signature", sig)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, r)
		return rec
	}

	bodyChat := []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hi"}]}`)

	// 1. Blocked IP -> 403 ip_not_allowed + security headers
	recIP := doSecurityReq("203.0.113.5:5000", bodyChat, false)
	if recIP.Code != http.StatusForbidden || decodeErrCode(t, recIP.Body.Bytes()).Error.Code != "ip_not_allowed" {
		t.Fatalf("expected 403 ip_not_allowed, got %d (%s)", recIP.Code, recIP.Body.String())
	}
	if recIP.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected security headers on response")
	}

	// 2. Missing HMAC -> 401 invalid_signature
	recNoSig := doSecurityReq("127.0.0.1:5000", bodyChat, false)
	if recNoSig.Code != http.StatusUnauthorized || decodeErrCode(t, recNoSig.Body.Bytes()).Error.Code != "invalid_signature" {
		t.Fatalf("expected 401 invalid_signature, got %d (%s)", recNoSig.Code, recNoSig.Body.String())
	}

	// 3. Valid HMAC + model outside key scope -> 403 model_not_in_key_scope
	recScope := doSecurityReq("127.0.0.1:5000", []byte(`{"model":"other-model","messages":[{"role":"user","content":"hi"}]}`), true)
	if recScope.Code != http.StatusForbidden || decodeErrCode(t, recScope.Body.Bytes()).Error.Code != "model_not_in_key_scope" {
		t.Fatalf("expected 403 model_not_in_key_scope, got %d (%s)", recScope.Code, recScope.Body.String())
	}

	// 4. Signed request #2 succeeds (note #3 above already consumed 1 RPM slot from keyRec!) -> 200 OK
	recOK := doSecurityReq("127.0.0.1:5000", bodyChat, true)
	if recOK.Code != http.StatusOK || recOK.Header().Get("X-RateLimit-Limit-Requests") != "2" {
		t.Fatalf("expected 200 with X-RateLimit-Limit-Requests=2, got %d (%s)", recOK.Code, recOK.Body.String())
	}

	// 5. Next request within same 60s window exceeds RPM=2 -> 429 rate_limit_exceeded + Retry-After
	rec429 := doSecurityReq("127.0.0.1:5000", bodyChat, true)
	if rec429.Code != http.StatusTooManyRequests || decodeErrCode(t, rec429.Body.Bytes()).Error.Code != "rate_limit_exceeded" {
		t.Fatalf("expected 429 rate_limit_exceeded, got %d (%s)", rec429.Code, rec429.Body.String())
	}
	if rec429.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}

	// 6. Daily token quota exceeded -> 429 daily_quota_exceeded
	keyRec.RateLimitRPM = 0
	st.DailyTokensByKey[keyRec.KeyID] = 1500
	recQuota := doSecurityReq("127.0.0.1:5000", bodyChat, true)
	if recQuota.Code != http.StatusTooManyRequests || decodeErrCode(t, recQuota.Body.Bytes()).Error.Code != "daily_quota_exceeded" {
		t.Fatalf("expected 429 daily_quota_exceeded, got %d (%s)", recQuota.Code, recQuota.Body.String())
	}
}

func TestMultiProviderFailoverAndCircuitBreaker(t *testing.T) {
	var primaryCalls, backupCalls atomic.Int32

	failingPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream down"}}`))
	}))
	defer failingPrimary.Close()

	healthyBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-backup-1",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "backup-gpt",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]string{"role": "assistant", "content": "Backup model served cleanly"},
				"finish_reason": "stop",
			}},
			"usage": map[string]int{"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9},
		})
	}))
	defer healthyBackup.Close()

	opaSrv := httptest.NewServer(http.HandlerFunc(defaultOPAOK))
	defer opaSrv.Close()
	guardSrv := httptest.NewServer(http.HandlerFunc(defaultGuardrailsOK))
	defer guardSrv.Close()

	tenantID := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	appID := uuid.MustParse("00000000-0000-4000-8000-000000000011")
	st := store.NewMockStore()
	st.KeysByHash[auth.HashAPIKey(testAPIKey, testPepper)] = &store.APIKeyRecord{
		KeyID:        uuid.New(),
		TenantID:     tenantID,
		AppID:        appID,
		Roles:        []string{"inference"},
		TenantStatus: "active",
		AppStatus:    "active",
		AppSlug:      "internal-chatbot",
	}
	st.Binding = &store.PolicyBinding{PolicyVersion: "v1", ProfileName: "standard", StrictBuffer: true}
	st.Settings = &store.TenantSettings{
		CaptureSanitizedPayloads: true,
		MaxBodyBytes:             262144,
		RequestTimeoutMS:         5000,
		GuardrailsTimeoutMS:      1000,
		OPATimeoutMS:             1000,
		CBFailureThreshold:       1,
		CBCooldownSeconds:        60,
	}
	st.RoutesByAlias["primary-chat"] = &store.ModelRoute{
		ModelID:            uuid.New(),
		ModelAlias:         "primary-chat",
		UpstreamModel:      "primary-v1",
		ProviderID:         uuid.New(),
		ProviderSlug:       "primary-p",
		ProviderType:       "openai_compatible",
		ProviderBaseURL:    failingPrimary.URL,
		ProviderAuthType:   "none",
		RoutePolicy:        "allow",
		FallbackModelAlias: "backup-chat",
	}
	st.RoutesByAlias["backup-chat"] = &store.ModelRoute{
		ModelID:          uuid.New(),
		ModelAlias:       "backup-chat",
		UpstreamModel:    "backup-gpt",
		ProviderID:       uuid.New(),
		ProviderSlug:     "backup-p",
		ProviderType:     "openai_compatible",
		ProviderBaseURL:  healthyBackup.URL,
		ProviderAuthType: "none",
		RoutePolicy:      "allow",
	}

	router := NewRouter(Dependencies{
		Store:         st,
		OPA:           opa.NewClient(opaSrv.URL, time.Second),
		Guardrails:    guardrails.NewClient(guardSrv.URL, testInternalToken, time.Second),
		LiteLLM:       litellm.NewClient("http://127.0.0.1:9", "unused", time.Second),
		Providers:     providers.NewRouter(testPepper, 2*time.Second),
		APIKeyPepper:  testPepper,
		InternalToken: testInternalToken,
	})

	// Request 1: Primary fails once -> trips breaker (threshold=1), automatic failover succeeds on backup
	rec1 := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"primary-chat","messages":[{"role":"user","content":"hello failover"}]}`))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 after failover, got %d (%s)", rec1.Code, rec1.Body.String())
	}
	if primaryCalls.Load() != 1 || backupCalls.Load() != 1 {
		t.Fatalf("expected primary=1 backup=1, got primary=%d backup=%d", primaryCalls.Load(), backupCalls.Load())
	}
	if len(st.Recorded) != 1 || len(st.Recorded[0].Attempts) != 2 {
		t.Fatalf("expected 2 attempts recorded in audit, got %+v", st.Recorded)
	}

	// Request 2: Circuit breaker for primary-p is OPEN -> primary skipped (still 1 call), backup serves directly
	rec2 := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"primary-chat","messages":[{"role":"user","content":"second call"}]}`))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on second failover, got %d (%s)", rec2.Code, rec2.Body.String())
	}
	if primaryCalls.Load() != 1 || backupCalls.Load() != 2 {
		t.Fatalf("expected primary skipped (calls=1) and backup=2, got primary=%d backup=%d", primaryCalls.Load(), backupCalls.Load())
	}

	// Internal CB status endpoint requires internal token & reports primary-p open
	cbReq := httptest.NewRequest(http.MethodGet, "/internal/v1/circuit-breakers", nil)
	cbReq.Header.Set("X-Internal-Token", testInternalToken)
	cbRec := httptest.NewRecorder()
	router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK || !strings.Contains(cbRec.Body.String(), `"provider_slug":"primary-p"`) || !strings.Contains(cbRec.Body.String(), `"state":"open"`) {
		t.Fatalf("expected open primary-p in CB snapshot, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	// Reset CB -> state returns closed
	rstReq := httptest.NewRequest(http.MethodPost, "/internal/v1/circuit-breakers/primary-p/reset", nil)
	rstReq.Header.Set("X-Internal-Token", testInternalToken)
	rstRec := httptest.NewRecorder()
	router.ServeHTTP(rstRec, rstReq)
	if rstRec.Code != http.StatusOK || !strings.Contains(rstRec.Body.String(), `"state":"closed"`) {
		t.Fatalf("expected reset to closed, got %d (%s)", rstRec.Code, rstRec.Body.String())
	}
}

func TestBufferedStreamingSSE(t *testing.T) {
	opaSrv := httptest.NewServer(http.HandlerFunc(defaultOPAOK))
	defer opaSrv.Close()
	guardSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/output") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision":           "MASK",
				"policy_version":     "v1",
				"findings":           []map[string]any{{"segment_id": "c0", "category": "EMAIL", "severity": "medium", "scanner": "pii", "confidence": 0.99}},
				"sanitized_segments": []map[string]string{{"id": "c0", "role": "assistant", "text": "Reach us at [EMAIL_01] safely."}},
				"mandatory_ok":       true,
				"duration_ms":        2,
			})
			return
		}
		defaultGuardrailsOK(w, r)
	}))
	defer guardSrv.Close()

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-sse-1",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "internal-chat",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]string{"role": "assistant", "content": "Reach us at rawleak@example.com safely."},
				"finish_reason": "stop",
			}},
			"usage": map[string]int{"prompt_tokens": 5, "completion_tokens": 8, "total_tokens": 13},
		})
	}))
	defer llmSrv.Close()

	tenantID := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	appID := uuid.MustParse("00000000-0000-4000-8000-000000000011")
	st := store.NewMockStore()
	st.KeysByHash[auth.HashAPIKey(testAPIKey, testPepper)] = &store.APIKeyRecord{
		KeyID:        uuid.New(),
		TenantID:     tenantID,
		AppID:        appID,
		Roles:        []string{"inference"},
		TenantStatus: "active",
		AppStatus:    "active",
		AppSlug:      "internal-chatbot",
	}
	st.RoutesByAlias["internal-chat"] = &store.ModelRoute{
		ModelID:       uuid.New(),
		ModelAlias:    "internal-chat",
		UpstreamModel: "openai/mock-chat",
		ProviderID:    uuid.New(),
		ProviderSlug:  "mock-provider",
	}
	st.Binding = &store.PolicyBinding{PolicyVersion: "v1", ProfileName: "standard", StrictBuffer: true}
	st.Settings = &store.TenantSettings{
		CaptureSanitizedPayloads: true,
		MaxBodyBytes:             262144,
		RequestTimeoutMS:         5000,
		GuardrailsTimeoutMS:      1000,
		OPATimeoutMS:             1000,
		AllowBufferedStreaming:   false,
	}

	router := NewRouter(Dependencies{
		Store:        st,
		OPA:          opa.NewClient(opaSrv.URL, time.Second),
		Guardrails:   guardrails.NewClient(guardSrv.URL, testInternalToken, time.Second),
		LiteLLM:      litellm.NewClient(llmSrv.URL, "master-key", time.Second),
		APIKeyPepper: testPepper,
	})

	streamBody := []byte(`{"model":"internal-chat","stream":true,"messages":[{"role":"user","content":"hello"}]}`)

	// 1. Disabled by default -> 400 invalid_request
	recOff := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, streamBody)
	if recOff.Code != http.StatusBadRequest || decodeErrCode(t, recOff.Body.Bytes()).Error.Code != "invalid_request" {
		t.Fatalf("expected 400 when streaming disabled, got %d (%s)", recOff.Code, recOff.Body.String())
	}

	// 2. Enabled dynamically -> 200 SSE chunks with masked output and [DONE]
	st.Settings.AllowBufferedStreaming = true
	recOn := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, streamBody)
	if recOn.Code != http.StatusOK {
		t.Fatalf("expected 200 when buffered streaming enabled, got %d (%s)", recOn.Code, recOn.Body.String())
	}
	if !strings.HasPrefix(recOn.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream content-type, got %q", recOn.Header().Get("Content-Type"))
	}
	sse := recOn.Body.String()
	if strings.Contains(sse, "rawleak@example.com") {
		t.Fatalf("raw PII leaked into SSE stream: %s", sse)
	}
	if !strings.Contains(sse, "[EMAIL_01]") || !strings.Contains(sse, `"object":"chat.completion.chunk"`) || !strings.Contains(sse, "data: [DONE]") {
		t.Fatalf("unexpected SSE payload: %s", sse)
	}
}

func TestFinOpsCostAndMonthlyBudgetEnforcement(t *testing.T) {
	router, st, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)

	keyHash := auth.HashAPIKey(testAPIKey, testPepper)
	keyRec := st.KeysByHash[keyHash]
	keyRec.MonthlyBudgetUSD = 1.50
	keyRec.BudgetAction = "block"

	route := st.RoutesByAlias["internal-chat"]
	route.InputCostPer1M = 2.00  // $2 / 1M prompt tokens
	route.OutputCostPer1M = 6.00 // $6 / 1M completion tokens

	// 1. Spend is below budget -> 200 OK and exact cost recorded
	st.MonthlySpendByApp[keyRec.AppID] = 0.50
	rec1 := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"hello cost"}]}`))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 below budget, got %d (%s)", rec1.Code, rec1.Body.String())
	}
	if len(st.Recorded) != 1 || st.Recorded[0].ActualCost <= 0 {
		t.Fatalf("expected positive actual_cost recorded, got %+v", st.Recorded)
	}

	// 2. Spend exceeds budget -> 429 budget_exceeded
	st.MonthlySpendByApp[keyRec.AppID] = 1.55
	rec2 := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"blocked over budget"}]}`))
	if rec2.Code != http.StatusTooManyRequests || decodeErrCode(t, rec2.Body.Bytes()).Error.Code != "budget_exceeded" {
		t.Fatalf("expected 429 budget_exceeded, got %d (%s)", rec2.Code, rec2.Body.String())
	}
}

func TestMatureTenantPolicyEnforcement(t *testing.T) {
	router, st, _ := setupTestEnv(t, defaultOPAOK, defaultGuardrailsOK, defaultLLMOK)

	bodyChat := []byte(`{"model":"internal-chat","messages":[{"role":"user","content":"tenant policy test"}]}`)

	// 1. Tenant CIDR allowlist rejects non-matching client IP
	st.Settings = &store.TenantSettings{
		CaptureSanitizedPayloads: true,
		MaxBodyBytes:             262144,
		RequestTimeoutMS:         5000,
		GuardrailsTimeoutMS:      1000,
		OPATimeoutMS:             1000,
		TenantAllowedCIDRs:       []string{"10.10.0.0/16"},
	}
	reqBadIP := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(bodyChat))
	reqBadIP.RemoteAddr = "192.168.1.50:4431"
	reqBadIP.Header.Set("Authorization", "Bearer "+testAPIKey)
	reqBadIP.Header.Set("Content-Type", "application/json")
	recBadIP := httptest.NewRecorder()
	router.ServeHTTP(recBadIP, reqBadIP)
	if recBadIP.Code != http.StatusForbidden || decodeErrCode(t, recBadIP.Body.Bytes()).Error.Code != "ip_not_allowed" {
		t.Fatalf("expected 403 ip_not_allowed for disallowed tenant CIDR, got %d (%s)", recBadIP.Code, recBadIP.Body.String())
	}

	// 2. EnforceHMACAllKeys rejects unsigned request even when key.RequireHMACSignature == false
	st.Settings.TenantAllowedCIDRs = []string{"10.10.0.0/16"}
	st.Settings.EnforceHMACAllKeys = true
	reqNoHMAC := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(bodyChat))
	reqNoHMAC.RemoteAddr = "10.10.1.5:4431"
	reqNoHMAC.Header.Set("Authorization", "Bearer "+testAPIKey)
	reqNoHMAC.Header.Set("Content-Type", "application/json")
	recNoHMAC := httptest.NewRecorder()
	router.ServeHTTP(recNoHMAC, reqNoHMAC)
	if recNoHMAC.Code != http.StatusUnauthorized || decodeErrCode(t, recNoHMAC.Body.Bytes()).Error.Code != "invalid_signature" {
		t.Fatalf("expected 401 invalid_signature when EnforceHMACAllKeys=true, got %d (%s)", recNoHMAC.Code, recNoHMAC.Body.String())
	}

	// 3. Tenant global rate limit RPM = 1 blocks 2nd request with 429 rate_limit_exceeded
	st.Settings.EnforceHMACAllKeys = false
	st.Settings.TenantAllowedCIDRs = nil
	st.Settings.TenantRateLimitRPM = 1
	recOK := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, bodyChat)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on first tenant RPM slot, got %d (%s)", recOK.Code, recOK.Body.String())
	}
	rec429 := doReq(router, http.MethodPost, "/v1/chat/completions", testAPIKey, bodyChat)
	if rec429.Code != http.StatusTooManyRequests || decodeErrCode(t, rec429.Body.Bytes()).Error.Code != "rate_limit_exceeded" {
		t.Fatalf("expected 429 rate_limit_exceeded on 2nd tenant RPM request, got %d (%s)", rec429.Code, rec429.Body.String())
	}
}
