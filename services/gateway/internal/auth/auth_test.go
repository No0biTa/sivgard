package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ai-guardrails/platform/services/gateway/internal/store"
	"github.com/google/uuid"
)

func TestHashAPIKeyDeterministic(t *testing.T) {
	got := HashAPIKey("gw_dev_local_test_key_0001", "dev-pepper-change-me-32bytes-min")
	// Matches PostgreSQL: encode(hmac('gw_dev_local_test_key_0001', 'dev-pepper-change-me-32bytes-min', 'sha256'), 'hex')
	if len(got) != 64 {
		t.Fatalf("expected 64-char hex HMAC, got %d (%q)", len(got), got)
	}
	if got != HashAPIKey("gw_dev_local_test_key_0001", "dev-pepper-change-me-32bytes-min") {
		t.Fatal("expected deterministic HMAC output")
	}
	if got == HashAPIKey("gw_dev_local_test_key_0001", "other-pepper") {
		t.Fatal("expected different pepper to yield different HMAC")
	}
}

func TestAuthenticateScenarios(t *testing.T) {
	const pepper = "test-pepper"
	const rawKey = "gw_test_key_123"
	hash := HashAPIKey(rawKey, pepper)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)

	baseRecord := func() *store.APIKeyRecord {
		return &store.APIKeyRecord{
			KeyID:        uuid.New(),
			TenantID:     uuid.New(),
			AppID:        uuid.New(),
			Roles:        []string{"inference"},
			ExpiresAt:    &future,
			TenantStatus: "active",
			AppStatus:    "active",
			AppSlug:      "internal-chatbot",
		}
	}

	t.Run("valid active key", func(t *testing.T) {
		st := store.NewMockStore()
		rec := baseRecord()
		st.KeysByHash[hash] = rec

		id, err := Authenticate(context.Background(), st, pepper, "Bearer "+rawKey, now)
		if err != nil {
			t.Fatalf("expected nil err, got %v", err)
		}
		if id.TenantID != rec.TenantID || id.AppID != rec.AppID || id.AppSlug != "internal-chatbot" {
			t.Fatalf("unexpected identity: %+v", id)
		}
	})

	cases := []struct {
		name   string
		header string
		mutate func(*store.APIKeyRecord)
	}{
		{name: "missing header", header: ""},
		{name: "non-bearer scheme", header: "Basic abc"},
		{name: "empty bearer token", header: "Bearer   "},
		{name: "unknown key", header: "Bearer unknown_key"},
		{name: "revoked key", header: "Bearer " + rawKey, mutate: func(r *store.APIKeyRecord) { r.RevokedAt = &past }},
		{name: "expired key", header: "Bearer " + rawKey, mutate: func(r *store.APIKeyRecord) { r.ExpiresAt = &past }},
		{name: "suspended tenant", header: "Bearer " + rawKey, mutate: func(r *store.APIKeyRecord) { r.TenantStatus = "suspended" }},
		{name: "suspended app", header: "Bearer " + rawKey, mutate: func(r *store.APIKeyRecord) { r.AppStatus = "suspended" }},
		{name: "missing inference role", header: "Bearer " + rawKey, mutate: func(r *store.APIKeyRecord) { r.Roles = []string{"read-only"} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewMockStore()
			rec := baseRecord()
			if tc.mutate != nil {
				tc.mutate(rec)
			}
			st.KeysByHash[hash] = rec

			_, err := Authenticate(context.Background(), st, pepper, tc.header, now)
			if !errors.Is(err, ErrInvalidAPIKey) {
				t.Fatalf("expected ErrInvalidAPIKey, got %v", err)
			}
		})
	}
}

func TestVerifyClientIPAndHMAC(t *testing.T) {
	if !VerifyClientIP("127.0.0.1:54321", "", nil) {
		t.Fatal("empty allowlist should permit all IPs")
	}
	if !VerifyClientIP("10.89.0.5:1234", "", []string{"10.89.0.0/24"}) {
		t.Fatal("expected CIDR match")
	}
	if !VerifyClientIP("172.17.0.1:1234", "203.0.113.10, 172.17.0.1", []string{"203.0.113.10/32"}) {
		t.Fatal("expected X-Forwarded-For first IP match")
	}
	if VerifyClientIP("192.168.1.5:1234", "", []string{"10.0.0.0/8"}) {
		t.Fatal("expected IP outside CIDR to fail")
	}

	now := time.Unix(1797224000, 0).UTC()
	body := []byte(`{"model":"internal-chat"}`)
	secret := "hmac_test_secret_1234"
	sig := ComputeHMACSignature("POST", "/v1/chat/completions", "1797224000", body, secret)

	if err := VerifyHMACSignature("POST", "/v1/chat/completions", "1797224000", "sha256="+sig, body, secret, now); err != nil {
		t.Fatalf("expected valid HMAC signature, got %v", err)
	}
	if err := VerifyHMACSignature("POST", "/v1/chat/completions", "1797223000", sig, body, secret, now); err == nil {
		t.Fatal("expected stale timestamp rejection")
	}
	if err := VerifyHMACSignature("POST", "/v1/chat/completions", "1797224000", sig, []byte(`{"tampered":true}`), secret, now); err == nil {
		t.Fatal("expected tampered body rejection")
	}
	if err := VerifyHMACSignature("POST", "/v1/chat/completions", "1797224000", sig, body, "wrong-secret", now); err == nil {
		t.Fatal("expected wrong secret rejection")
	}
}
