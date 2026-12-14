package litellm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestChatCompletions(t *testing.T) {
	t.Run("200 ok", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer master-key" {
				t.Fatalf("unexpected auth header %q", r.Header.Get("Authorization"))
			}
			if r.Header.Get("X-Request-ID") != "req_123" {
				t.Fatalf("missing X-Request-ID")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"id":"chatcmpl-1","object":"chat.completion","created":1700000000,"model":"internal-chat",
				"choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],
				"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}
			}`))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, "master-key", time.Second)
		resp, status, err := c.ChatCompletions(context.Background(), "req_123", ChatCompletionRequest{
			Model:    "internal-chat",
			Messages: []ChatMessage{{Role: "user", Content: "hello"}},
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if status != http.StatusOK || resp.Usage.TotalTokens != 5 {
			t.Fatalf("unexpected status=%d resp=%+v", status, resp)
		}
	})

	t.Run("502 upstream error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream fail"}`))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, "master-key", time.Second)
		_, status, err := c.ChatCompletions(context.Background(), "req_123", ChatCompletionRequest{
			Model:    "internal-chat",
			Messages: []ChatMessage{{Role: "user", Content: "hello"}},
		})
		if !errors.Is(err, ErrProviderError) || status != http.StatusBadGateway {
			t.Fatalf("expected ErrProviderError/502, got status=%d err=%v", status, err)
		}
	})

	t.Run("504 deadline exceeded", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := NewClient(srv.URL, "master-key", time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()

		_, status, err := c.ChatCompletions(ctx, "req_123", ChatCompletionRequest{
			Model:    "internal-chat",
			Messages: []ChatMessage{{Role: "user", Content: "hello"}},
		})
		if !errors.Is(err, ErrDeadlineExceeded) || status != http.StatusGatewayTimeout {
			t.Fatalf("expected ErrDeadlineExceeded/504, got status=%d err=%v", status, err)
		}
	})
}
