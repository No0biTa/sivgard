package opa

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEvaluateDecisions(t *testing.T) {
	for _, decision := range []string{"ALLOW", "MASK", "BLOCK"} {
		t.Run(decision, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/data/ai/guardrails/decision" {
					t.Fatalf("unexpected path %s", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"result":"` + decision + `"}`))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, time.Second)
			got, err := c.Evaluate(context.Background(), DecisionInput{RouteAllowed: true, MandatoryOK: true})
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got != decision {
				t.Fatalf("expected %s, got %s", decision, got)
			}
		})
	}
}

func TestEvaluateFailClosed(t *testing.T) {
	t.Run("http 500", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		c := NewClient(srv.URL, time.Second)
		if _, err := c.Evaluate(context.Background(), DecisionInput{}); err == nil {
			t.Fatal("expected error on HTTP 500")
		}
	})

	t.Run("timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte(`{"result":"ALLOW"}`))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, 30*time.Millisecond)
		if _, err := c.Evaluate(context.Background(), DecisionInput{}); err == nil {
			t.Fatal("expected timeout error")
		}
	})

	t.Run("malformed json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`not-json`))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, time.Second)
		if _, err := c.Evaluate(context.Background(), DecisionInput{}); err == nil {
			t.Fatal("expected decode error")
		}
	})

	t.Run("unknown decision", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"result":"PERMIT"}`))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, time.Second)
		if _, err := c.Evaluate(context.Background(), DecisionInput{}); err == nil {
			t.Fatal("expected unknown decision error")
		}
	})
}
