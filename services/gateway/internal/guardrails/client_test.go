package guardrails

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestInspectInputAndOutput(t *testing.T) {
	for _, tc := range []struct {
		name     string
		decision string
		path     string
	}{
		{name: "input ALLOW", decision: "ALLOW", path: "/internal/v1/inspect/input"},
		{name: "input MASK", decision: "MASK", path: "/internal/v1/inspect/input"},
		{name: "output BLOCK", decision: "BLOCK", path: "/internal/v1/inspect/output"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.path {
					t.Fatalf("unexpected path %s", r.URL.Path)
				}
				if r.Header.Get("Authorization") != "Bearer internal-tok" {
					t.Fatalf("missing auth header")
				}
				if r.Header.Get("X-Request-ID") != "req_1" {
					t.Fatalf("missing X-Request-ID")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"decision":"` + tc.decision + `",
					"policy_version":"v1",
					"findings":[],
					"sanitized_segments":[{"id":"m0","role":"user","text":"sanitized"}],
					"mandatory_ok":true,
					"duration_ms":3
				}`))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "internal-tok", time.Second)
			req := InspectRequest{
				RequestID:     "req_1",
				TenantID:      "t1",
				ApplicationID: "a1",
				PolicyVersion: "v1",
				ModelAlias:    "internal-chat",
				Profile:       "standard",
				Segments:      []Segment{{ID: "m0", Role: "user", Text: "hello"}},
			}

			var resp *InspectResponse
			var err error
			if tc.path == "/internal/v1/inspect/input" {
				resp, err = c.InspectInput(context.Background(), req)
			} else {
				resp, err = c.InspectOutput(context.Background(), req)
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if resp.Decision != tc.decision || !resp.MandatoryOK {
				t.Fatalf("unexpected resp: %+v", resp)
			}
		})
	}
}

func TestFailClosedConditions(t *testing.T) {
	req := InspectRequest{
		RequestID:     "req_1",
		TenantID:      "t1",
		ApplicationID: "a1",
		PolicyVersion: "v1",
		ModelAlias:    "internal-chat",
		Profile:       "standard",
		Segments:      []Segment{{ID: "m0", Role: "user", Text: "hello"}},
	}

	t.Run("401 unauthorized", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		c := NewClient(srv.URL, "bad", time.Second)
		if _, err := c.InspectInput(context.Background(), req); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
	})

	t.Run("503 unavailable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		c := NewClient(srv.URL, "tok", time.Second)
		if _, err := c.InspectInput(context.Background(), req); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte(`{"decision":"ALLOW","policy_version":"v1","findings":[],"sanitized_segments":[],"mandatory_ok":true,"duration_ms":1}`))
		}))
		defer srv.Close()
		c := NewClient(srv.URL, "tok", 30*time.Millisecond)
		if _, err := c.InspectInput(context.Background(), req); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
	})

	t.Run("mandatory_ok false", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"decision":"BLOCK","policy_version":"v1","findings":[],"sanitized_segments":[],"mandatory_ok":false,"duration_ms":1}`))
		}))
		defer srv.Close()
		c := NewClient(srv.URL, "tok", time.Second)
		if _, err := c.InspectInput(context.Background(), req); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
	})

	t.Run("readyz ok and down", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/readyz" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		c := NewClient(srv.URL, "tok", time.Second)
		if err := c.Health(context.Background()); err != nil {
			t.Fatalf("expected healthy, got %v", err)
		}
		srv.Close()
		if err := c.Health(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable after close, got %v", err)
		}
	})
}
