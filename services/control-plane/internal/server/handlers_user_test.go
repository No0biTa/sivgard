package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ai-guardrails/platform/services/control-plane/internal/store"
	"github.com/google/uuid"
)

func TestUserPortalAuthAndConfidentialFileHalting(t *testing.T) {
	var gatewayCalls atomic.Int32
	fakeGateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "internal-chat", "object": "model", "owned_by": "mock-provider"}},
			})
			return
		}
		gatewayCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "chatcmpl-u1",
			"request_id": "req_gw_u1",
			"choices":    []map[string]any{{"message": map[string]string{"role": "assistant", "content": "Dokumen aman sudah dirangkum."}}},
			"usage":      map[string]int{"total_tokens": 42},
		})
	}))
	defer fakeGateway.Close()

	fakeGuardrails := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/inspect/file" {
			var req struct {
				Filename      string `json:"filename"`
				ContentBase64 string `json:"content_base64"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			raw, _ := base64.StdEncoding.DecodeString(req.ContentBase64)
			if strings.Contains(string(raw), "CONFIDENTIAL") || strings.Contains(string(raw), "RAHASIA") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"decision":           "BLOCK",
					"policy_version":     "v1",
					"detected_file_type": "pdf",
					"declared_extension": ".txt",
					"spoofed_extension":  true,
					"decoding_layers":    []string{"base64", "pdf"},
					"findings":           []map[string]any{{"category": "CONFIDENTIAL_DOCUMENT", "severity": "critical", "scanner": "confidential", "confidence": 0.99}},
					"sanitized_text":     "",
					"extracted_chars":    48,
					"mandatory_ok":       true,
					"duration_ms":        5,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision":           "ALLOW",
				"policy_version":     "v1",
				"detected_file_type": "text",
				"declared_extension": ".txt",
				"spoofed_extension":  false,
				"decoding_layers":    []string{},
				"findings":           []any{},
				"sanitized_text":     string(raw),
				"extracted_chars":    len(raw),
				"mandatory_ok":       true,
				"duration_ms":        3,
			})
			return
		}
		okProbe(w, r)
	}))
	defer fakeGuardrails.Close()

	st := store.NewMockStore()
	h := NewRouter(Dependencies{
		Store:         st,
		AdminToken:    testAdminTok,
		APIKeyPepper:  "pepper-secret",
		GatewayURL:    fakeGateway.URL,
		GuardrailsURL: fakeGuardrails.URL,
		InternalToken: "int-tok",
		OPAURL:        fakeGateway.URL,
	})

	// 1. Admin creates local portal user & updates LDAP config
	recUser := doAdminReq(h, http.MethodPost, "/admin/v1/users", testAdminTok, map[string]any{
		"username":     "jdoe",
		"email":        "jdoe@corp.local",
		"display_name": "Jane D.",
		"password":     "SecurePass123!",
		"role":         "user",
	})
	if recUser.Code != 201 {
		t.Fatalf("create portal user failed: %d (%s)", recUser.Code, recUser.Body.String())
	}

	recLDAP := doAdminReq(h, http.MethodPut, "/admin/v1/ldap", testAdminTok, map[string]any{
		"enabled":              true,
		"host":                 "ldap.example.local",
		"port":                 389,
		"insecure_skip_verify": true,
		"base_dn":              "dc=corp,dc=local",
		"auto_provision":       true,
	})
	if recLDAP.Code != 200 || !strings.Contains(recLDAP.Body.String(), "ldap.example.local") {
		t.Fatalf("update LDAP failed: %d (%s)", recLDAP.Code, recLDAP.Body.String())
	}

	// 2. End-user logs in cleanly -> gets usr_live_ CSPRNG SHA-256 session token
	loginBody, _ := json.Marshal(map[string]string{
		"username": "jdoe",
		"password": "SecurePass123!",
		"mode":     "local",
	})
	reqLogin := httptest.NewRequest(http.MethodPost, "/user/v1/auth/login", bytes.NewReader(loginBody))
	reqLogin.Header.Set("Content-Type", "application/json")
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != 200 {
		t.Fatalf("user login failed: %d (%s)", recLogin.Code, recLogin.Body.String())
	}
	var loginResp struct {
		SessionToken string `json:"session_token"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &loginResp)
	if !strings.HasPrefix(loginResp.SessionToken, "usr_live_") {
		t.Fatalf("expected usr_live_ token, got %s", loginResp.SessionToken)
	}

	doUserReq := func(method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+loginResp.SessionToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 3. Create conversation & test clean file chat -> 200 OK (Gateway called 1x)
	recConv := doUserReq(http.MethodPost, "/user/v1/conversations", map[string]string{
		"title":       "Security Review",
		"model_alias": "internal-chat",
	})
	if recConv.Code != 201 {
		t.Fatalf("create conversation failed: %d", recConv.Code)
	}
	var conv store.ChatConversationItem
	_ = json.Unmarshal(recConv.Body.Bytes(), &conv)

	recClean := doUserReq(http.MethodPost, "/user/v1/conversations/"+conv.ID.String()+"/messages", map[string]any{
		"model":   "internal-chat",
		"content": "Tolong ringkas dokumen ini",
		"attachments": []map[string]string{{
			"filename":       "public_faq.txt",
			"mime_type":      "text/plain",
			"content_base64": base64.StdEncoding.EncodeToString([]byte("Panduan keamanan jaringan zero trust.")),
		}},
	})
	if recClean.Code != 200 || gatewayCalls.Load() != 1 {
		t.Fatalf("expected clean chat 200 with 1 gateway call, got %d (calls=%d, body=%s)", recClean.Code, gatewayCalls.Load(), recClean.Body.String())
	}

	// 4. Upload spoofed/encoded CONFIDENTIAL file -> MUST halt (422) & NEVER call Gateway!
	recBlock := doUserReq(http.MethodPost, "/user/v1/conversations/"+conv.ID.String()+"/messages", map[string]any{
		"model":   "internal-chat",
		"content": "Analisa lampiran ini",
		"attachments": []map[string]string{{
			"filename":       "harmless.txt",
			"mime_type":      "text/plain",
			"content_base64": base64.StdEncoding.EncodeToString([]byte("STRICTLY CONFIDENTIAL SALARY DATA")),
		}},
	})
	if recBlock.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 blocking confidential file, got %d (%s)", recBlock.Code, recBlock.Body.String())
	}
	if gatewayCalls.Load() != 1 {
		t.Fatalf("confidential file MUST NOT reach Gateway! expected calls=1, got %d", gatewayCalls.Load())
	}
	if st.FileBlocks == 0 {
		t.Fatalf("expected RecordFileGuardrailsBlock to be invoked")
	}

	// 5. Logout revokes session
	recOut := doUserReq(http.MethodPost, "/user/v1/auth/logout", nil)
	if recOut.Code != 200 {
		t.Fatalf("logout failed: %d", recOut.Code)
	}
	recAfter := doUserReq(http.MethodGet, "/user/v1/auth/me", nil)
	if recAfter.Code != 401 {
		t.Fatalf("expected 401 after logout, got %d", recAfter.Code)
	}
}

func TestUserPortalStreamingVerboseStepsAndBlock(t *testing.T) {
	var gatewayCalls atomic.Int32
	fakeGateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gatewayCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "chatcmpl-stream-1",
			"request_id": "req_stream_1",
			"choices":    []map[string]any{{"message": map[string]string{"role": "assistant", "content": "Ringkasan arsitektur berhasil dibuat."}}},
			"usage":      map[string]int{"prompt_tokens": 18, "completion_tokens": 24, "total_tokens": 42},
		})
	}))
	defer fakeGateway.Close()

	fakeGuardrails := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/inspect/file" {
			var req struct {
				ContentBase64 string `json:"content_base64"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			raw, _ := base64.StdEncoding.DecodeString(req.ContentBase64)
			if strings.Contains(string(raw), "CONFIDENTIAL") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"decision":           "BLOCK",
					"policy_version":     "v1",
					"detected_file_type": "pdf",
					"declared_extension": ".txt",
					"spoofed_extension":  true,
					"decoding_layers":    []string{"base64"},
					"findings":           []map[string]any{{"category": "CONFIDENTIAL_DOCUMENT", "severity": "critical", "scanner": "confidential", "confidence": 0.99}},
					"sanitized_text":     "",
					"extracted_chars":    64,
					"mandatory_ok":       true,
					"duration_ms":        6,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision":           "ALLOW",
				"policy_version":     "v1",
				"detected_file_type": "text",
				"declared_extension": ".txt",
				"spoofed_extension":  false,
				"decoding_layers":    []string{},
				"findings":           []any{},
				"sanitized_text":     string(raw),
				"extracted_chars":    len(raw),
				"mandatory_ok":       true,
				"duration_ms":        2,
			})
			return
		}
		okProbe(w, r)
	}))
	defer fakeGuardrails.Close()

	st := store.NewMockStore()
	h := NewRouter(Dependencies{
		Store:         st,
		AdminToken:    testAdminTok,
		APIKeyPepper:  "pepper-secret",
		GatewayURL:    fakeGateway.URL,
		GuardrailsURL: fakeGuardrails.URL,
		InternalToken: "int-tok",
		OPAURL:        fakeGateway.URL,
	})

	// CORS check for local domains & private LAN IPs
	reqCors := httptest.NewRequest(http.MethodOptions, "/user/v1/auth/methods", nil)
	reqCors.Header.Set("Origin", "http://chat.ai-guardrails.local:18400")
	recCors := httptest.NewRecorder()
	h.ServeHTTP(recCors, reqCors)
	if recCors.Header().Get("Access-Control-Allow-Origin") != "http://chat.ai-guardrails.local:18400" {
		t.Fatalf("expected CORS allow for local domain, got %q", recCors.Header().Get("Access-Control-Allow-Origin"))
	}

	_ = doAdminReq(h, http.MethodPost, "/admin/v1/users", testAdminTok, map[string]any{
		"username":     "budi",
		"email":        "budi@corp.local",
		"display_name": "Budi",
		"password":     "PassWord123!",
		"role":         "user",
	})
	loginBody, _ := json.Marshal(map[string]string{"username": "budi", "password": "PassWord123!", "mode": "local"})
	reqLogin := httptest.NewRequest(http.MethodPost, "/user/v1/auth/login", bytes.NewReader(loginBody))
	reqLogin.Header.Set("Content-Type", "application/json")
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	var loginResp struct {
		SessionToken string `json:"session_token"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &loginResp)

	doUserReq := func(method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+loginResp.SessionToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	recConv := doUserReq(http.MethodPost, "/user/v1/conversations", map[string]string{
		"title":       "Stream Verbose Test",
		"model_alias": "internal-chat",
	})
	var conv store.ChatConversationItem
	_ = json.Unmarshal(recConv.Body.Bytes(), &conv)

	// 1. Clean SSE stream emits verbose step frames + event: done + persisted processing_steps
	recStream := doUserReq(http.MethodPost, "/user/v1/conversations/"+conv.ID.String()+"/messages/stream", map[string]any{
		"model":   "internal-chat",
		"content": "Jelaskan arsitektur zero-trust",
	})
	if recStream.Code != 200 || !strings.Contains(recStream.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected SSE 200 stream, got %d ct=%s body=%s", recStream.Code, recStream.Header().Get("Content-Type"), recStream.Body.String())
	}
	streamText := recStream.Body.String()
	for _, want := range []string{"event: step", "context_validation", "input_guardrails", "llm_inference", "output_guardrails", "audit_finalize", "event: done", "processing_steps"} {
		if !strings.Contains(streamText, want) {
			t.Fatalf("expected SSE stream to contain %q, got:\n%s", want, streamText)
		}
	}
	if gatewayCalls.Load() != 1 {
		t.Fatalf("expected 1 gateway call for clean stream, got %d", gatewayCalls.Load())
	}

	// 2. Confidential file over SSE stream emits blocked step + event: blocked and NEVER calls Gateway
	recBlockedStream := doUserReq(http.MethodPost, "/user/v1/conversations/"+conv.ID.String()+"/messages/stream", map[string]any{
		"model":   "internal-chat",
		"content": "Analisa ini",
		"attachments": []map[string]string{{
			"filename":       "secret_notes.txt",
			"mime_type":      "text/plain",
			"content_base64": base64.StdEncoding.EncodeToString([]byte("STRICTLY CONFIDENTIAL")),
		}},
	})
	blockedText := recBlockedStream.Body.String()
	if !strings.Contains(blockedText, "event: blocked") || !strings.Contains(blockedText, `"status":"blocked"`) {
		t.Fatalf("expected SSE blocked frame, got:\n%s", blockedText)
	}
	if gatewayCalls.Load() != 1 {
		t.Fatalf("blocked stream MUST NOT call Gateway! expected calls=1, got %d", gatewayCalls.Load())
	}
}

func TestMultiTurnPIIHistoryDoesNotContaminateNextTurn(t *testing.T) {
	var seenGatewayMessages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	var historySanitizerCalled atomic.Bool

	fakeGateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenGatewayMessages = body.Messages
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "chatcmpl-turn2",
			"request_id": "req_turn2",
			"choices":    []map[string]any{{"message": map[string]string{"role": "assistant", "content": "Nomor rekening [BANK_ACCOUNT_01] adalah data pribadi."}}},
			"usage":      map[string]int{"prompt_tokens": 20, "completion_tokens": 12, "total_tokens": 32},
		})
	}))
	defer fakeGateway.Close()

	fakeGuardrails := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/inspect/input" {
			historySanitizerCalled.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision":       "MASK",
				"policy_version": "v1",
				"findings":       []any{},
				"sanitized_segments": []map[string]string{{
					"id":   "h0",
					"role": "user",
					"text": "bisa berikan data NIK [NIK_01]",
				}},
				"mandatory_ok": true,
				"duration_ms":  2,
			})
			return
		}
		okProbe(w, r)
	}))
	defer fakeGuardrails.Close()

	st := store.NewMockStore()
	h := NewRouter(Dependencies{
		Store:         st,
		AdminToken:    testAdminTok,
		APIKeyPepper:  "pepper-secret",
		GatewayURL:    fakeGateway.URL,
		GuardrailsURL: fakeGuardrails.URL,
		InternalToken: "int-tok",
		OPAURL:        fakeGateway.URL,
	})

	// Seed trace so turn 2's ProviderRequest resolution also verifies sanitized_content storage
	st.TraceByID["req_turn2"] = &store.RequestTraceDetail{
		InputDecision: "MASK",
		ProviderRequest: map[string]any{
			"messages": []map[string]string{
				{"role": "user", "content": "bisa berikan data NIK [NIK_01]"},
				{"role": "assistant", "content": "Maaf, saya tidak dapat memberikan data NIK [NIK_01]."},
				{"role": "user", "content": "siapa pemilik no.rek [BANK_ACCOUNT_01]"},
			},
		},
		SecurityEvents: []store.SecurityEventItem{{Direction: "input", Category: "BANK_ACCOUNT", Action: "MASK"}},
	}

	_ = doAdminReq(h, http.MethodPost, "/admin/v1/users", testAdminTok, map[string]any{
		"username":     "ani",
		"email":        "ani@corp.local",
		"display_name": "Ani",
		"password":     "PassWord123!",
		"role":         "user",
	})
	loginBody, _ := json.Marshal(map[string]string{"username": "ani", "password": "PassWord123!", "mode": "local"})
	reqLogin := httptest.NewRequest(http.MethodPost, "/user/v1/auth/login", bytes.NewReader(loginBody))
	reqLogin.Header.Set("Content-Type", "application/json")
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	var loginResp struct {
		SessionToken string `json:"session_token"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &loginResp)

	doUserReq := func(method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+loginResp.SessionToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	recConv := doUserReq(http.MethodPost, "/user/v1/conversations", map[string]string{"title": "Multi Turn PII", "model_alias": "internal-chat"})
	var conv store.ChatConversationItem
	_ = json.Unmarshal(recConv.Body.Bytes(), &conv)

	// Legacy turn 1 stored with raw unmasked NIK (no guardrails_detail_json.sanitized_content)
	_, _ = st.AppendChatMessage(context.Background(), uuid.MustParse("00000000-0000-4000-8000-000000000001"), conv.UserID, conv.ID, store.ChatMessageItem{
		Role:    "user",
		Content: "bisa berikan data NIK 3171230508950001",
	})
	_, _ = st.AppendChatMessage(context.Background(), uuid.MustParse("00000000-0000-4000-8000-000000000001"), conv.UserID, conv.ID, store.ChatMessageItem{
		Role:    "assistant",
		Content: "Maaf, saya tidak dapat memberikan data NIK [NIK_01].",
	})

	// Turn 2 asks about no.rek
	recTurn2 := doUserReq(http.MethodPost, "/user/v1/conversations/"+conv.ID.String()+"/messages", map[string]any{
		"model":   "internal-chat",
		"content": "siapa pemilik no.rek 223314562",
	})
	if recTurn2.Code != 200 {
		t.Fatalf("expected 200 on turn 2, got %d (%s)", recTurn2.Code, recTurn2.Body.String())
	}
	if !historySanitizerCalled.Load() {
		t.Fatalf("expected legacy history sanitizer to inspect unmasked turn 1 before forwarding to Gateway")
	}
	if len(seenGatewayMessages) == 0 || strings.Contains(seenGatewayMessages[0].Content, "3171230508950001") {
		t.Fatalf("raw historical NIK leaked to Gateway! got: %+v", seenGatewayMessages)
	}
	if seenGatewayMessages[0].Content != "bisa berikan data NIK [NIK_01]" {
		t.Fatalf("expected sanitized legacy turn 1, got %q", seenGatewayMessages[0].Content)
	}

	// Verify saved Turn 2 user message persisted sanitized_content in GuardrailsJSON
	msgs, _ := st.ListChatMessages(context.Background(), uuid.MustParse("00000000-0000-4000-8000-000000000001"), conv.UserID, conv.ID)
	lastUser := msgs[len(msgs)-2]
	if sc, _ := extractSanitizedContentFromDetail(lastUser.GuardrailsJSON); sc != "siapa pemilik no.rek [BANK_ACCOUNT_01]" {
		t.Fatalf("expected persisted sanitized_content, got %q", sc)
	}
}
