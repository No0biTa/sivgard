package providers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ai-guardrails/platform/services/gateway/internal/litellm"
)

func TestSecretBoxEncryptDecryptRoundTrip(t *testing.T) {
	masterKey := "test-master-key-32bytes-minimum!"
	secret := "sk-proj-super-secret-value-1234"
	sealed, err := Encrypt(secret, masterKey)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if sealed == secret || len(sealed) < len(secretPrefix) {
		t.Fatalf("expected encrypted envelope, got %q", sealed)
	}
	opened, err := Decrypt(sealed, masterKey)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if opened != secret {
		t.Fatalf("expected %q, got %q", secret, opened)
	}
	if _, err := Decrypt(sealed, "wrong-master-key"); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}
}

func TestRouterProtocols(t *testing.T) {
	masterKey := "unit-test-encryption-key"
	sealed, err := Encrypt("sk-test-key-4321", masterKey)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	router := NewRouter(masterKey, 2*time.Second)

	t.Run("openai_compatible strips prefix and sends custom headers", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/chat/completions" {
				t.Fatalf("unexpected path %s", r.URL.Path)
			}
			if r.Header.Get("Authorization") != "Bearer sk-test-key-4321" {
				t.Fatalf("unexpected auth header %q", r.Header.Get("Authorization"))
			}
			if r.Header.Get("HTTP-Referer") != "https://portal.local" {
				t.Fatalf("missing custom header HTTP-Referer")
			}
			var body litellm.ChatCompletionRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Model != "gpt-4o-mini" {
				t.Fatalf("expected stripped model gpt-4o-mini, got %q", body.Model)
			}
			_ = json.NewEncoder(w).Encode(litellm.ChatCompletionResponse{
				ID:      "chatcmpl-1",
				Model:   body.Model,
				Choices: []litellm.ChatCompletionChoice{{Message: litellm.ChatMessage{Role: "assistant", Content: "ok-openai"}, FinishReason: "stop"}},
				Usage:   litellm.Usage{PromptTokens: 4, CompletionTokens: 2, TotalTokens: 6},
			})
		}))
		defer srv.Close()

		res, err := router.ChatCompletions(context.Background(), "req_1", Target{
			ProviderSlug:     "openrouter",
			ProviderType:     "openai_compatible",
			BaseURL:          srv.URL + "/v1",
			UpstreamModel:    "openai/gpt-4o-mini",
			AuthType:         "bearer",
			SecretCiphertext: sealed,
			ExtraHeaders:     map[string]string{"HTTP-Referer": "https://portal.local"},
		}, litellm.ChatCompletionRequest{
			Model:    "router-alias",
			Messages: []litellm.ChatMessage{{Role: "user", Content: "hello"}},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Response.Choices[0].Message.Content != "ok-openai" {
			t.Fatalf("unexpected response content: %+v", res.Response)
		}
	})

	t.Run("anthropic translates system prompt, headers, and response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/messages" {
				t.Fatalf("unexpected path %s", r.URL.Path)
			}
			if r.Header.Get("x-api-key") != "sk-test-key-4321" {
				t.Fatalf("missing x-api-key header")
			}
			if r.Header.Get("anthropic-version") != "2023-06-01" {
				t.Fatalf("missing anthropic-version header")
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["system"] != "Be concise" {
				t.Fatalf("expected system field, got %v", body["system"])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "msg_1",
				"model":       "claude-3-5-sonnet-latest",
				"stop_reason": "end_turn",
				"content":     []map[string]string{{"type": "text", "text": "hello from claude"}},
				"usage":       map[string]int{"input_tokens": 10, "output_tokens": 5},
			})
		}))
		defer srv.Close()

		res, err := router.ChatCompletions(context.Background(), "req_2", Target{
			ProviderSlug:     "anthropic-prod",
			ProviderType:     "anthropic",
			BaseURL:          srv.URL,
			UpstreamModel:    "claude-3-5-sonnet-latest",
			AuthType:         "api_key_header",
			SecretCiphertext: sealed,
		}, litellm.ChatCompletionRequest{
			Model: "claude-chat",
			Messages: []litellm.ChatMessage{
				{Role: "system", Content: "Be concise"},
				{Role: "user", Content: "Hi"},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Response.Choices[0].Message.Content != "hello from claude" || res.Response.Usage.TotalTokens != 15 {
			t.Fatalf("unexpected anthropic conversion: %+v", res.Response)
		}
	})

	t.Run("gemini translates contents and usageMetadata", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1beta/models/gemini-2.0-flash:generateContent" {
				t.Fatalf("unexpected gemini path %s", r.URL.Path)
			}
			if r.Header.Get("x-goog-api-key") != "sk-test-key-4321" {
				t.Fatalf("missing x-goog-api-key header")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{
						"content":      map[string]any{"parts": []map[string]string{{"text": "gemini ok"}}},
						"finishReason": "STOP",
					},
				},
				"usageMetadata": map[string]int{"promptTokenCount": 7, "candidatesTokenCount": 3, "totalTokenCount": 10},
			})
		}))
		defer srv.Close()

		res, err := router.ChatCompletions(context.Background(), "req_3", Target{
			ProviderSlug:     "google-gemini",
			ProviderType:     "gemini",
			BaseURL:          srv.URL + "/v1beta",
			UpstreamModel:    "gemini/gemini-2.0-flash",
			AuthType:         "api_key_header",
			SecretCiphertext: sealed,
		}, litellm.ChatCompletionRequest{
			Model:    "gemini-flash",
			Messages: []litellm.ChatMessage{{Role: "user", Content: "hi"}},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Response.Choices[0].Message.Content != "gemini ok" || res.Response.Usage.TotalTokens != 10 {
			t.Fatalf("unexpected gemini conversion: %+v", res.Response)
		}
	})

	t.Run("azure_openai uses deployment URL and api-key header", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/openai/deployments/gpt4o-dep/chat/completions" {
				t.Fatalf("unexpected azure path %s", r.URL.Path)
			}
			if r.URL.Query().Get("api-version") != "2024-06-01" {
				t.Fatalf("unexpected api-version query %q", r.URL.RawQuery)
			}
			if r.Header.Get("api-key") != "sk-test-key-4321" {
				t.Fatalf("missing api-key header")
			}
			_ = json.NewEncoder(w).Encode(litellm.ChatCompletionResponse{
				ID:      "az-1",
				Choices: []litellm.ChatCompletionChoice{{Message: litellm.ChatMessage{Role: "assistant", Content: "azure ok"}, FinishReason: "stop"}},
			})
		}))
		defer srv.Close()

		res, err := router.ChatCompletions(context.Background(), "req_4", Target{
			ProviderSlug:     "azure-prod",
			ProviderType:     "azure_openai",
			BaseURL:          srv.URL,
			UpstreamModel:    "gpt4o-dep",
			AuthType:         "api_key_header",
			APIVersion:       "2024-06-01",
			SecretCiphertext: sealed,
		}, litellm.ChatCompletionRequest{
			Model:    "azure-chat",
			Messages: []litellm.ChatMessage{{Role: "user", Content: "hi"}},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Response.Choices[0].Message.Content != "azure ok" {
			t.Fatalf("unexpected azure response: %+v", res.Response)
		}
	})

	t.Run("ollama uses /api/chat and none auth", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/chat" {
				t.Fatalf("unexpected ollama path %s", r.URL.Path)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":             "llama3.1",
				"done_reason":       "stop",
				"prompt_eval_count": 8,
				"eval_count":        4,
				"message":           map[string]string{"role": "assistant", "content": "ollama ok"},
			})
		}))
		defer srv.Close()

		res, err := router.ChatCompletions(context.Background(), "req_5", Target{
			ProviderSlug:  "ollama-local",
			ProviderType:  "ollama",
			BaseURL:       srv.URL,
			UpstreamModel: "llama3.1",
			AuthType:      "none",
		}, litellm.ChatCompletionRequest{
			Model:    "local-llama",
			Messages: []litellm.ChatMessage{{Role: "user", Content: "hi"}},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Response.Choices[0].Message.Content != "ollama ok" || res.Response.Usage.TotalTokens != 12 {
			t.Fatalf("unexpected ollama response: %+v", res.Response)
		}
	})

	t.Run("non-2xx returns sanitized error detail", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"Invalid API key"}}`))
		}))
		defer srv.Close()

		res, err := router.ChatCompletions(context.Background(), "req_6", Target{
			ProviderSlug:     "bad-key",
			ProviderType:     "openai_compatible",
			BaseURL:          srv.URL,
			UpstreamModel:    "gpt-4o",
			AuthType:         "bearer",
			SecretCiphertext: sealed,
		}, litellm.ChatCompletionRequest{
			Model:    "alias",
			Messages: []litellm.ChatMessage{{Role: "user", Content: "hi"}},
		})
		if !errors.Is(err, litellm.ErrProviderError) {
			t.Fatalf("expected ErrProviderError, got %v", err)
		}
		if res.HTTPStatus != http.StatusUnauthorized || res.ErrorDetail == "" {
			t.Fatalf("expected HTTP 401 and error detail, got %+v", res)
		}
	})
}
