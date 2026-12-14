package auth

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestAuthenticateAdmin(t *testing.T) {
	tid := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	const adminTok = "adm_dev_local_admin_token_0001"

	p, err := AuthenticateAdmin("Bearer "+adminTok, adminTok, tid)
	if err != nil {
		t.Fatalf("expected valid admin token, got %v", err)
	}
	if p.TenantID != tid || p.ActorID != "admin:dev-console" {
		t.Fatalf("unexpected principal: %+v", p)
	}

	for _, bad := range []string{"", "Basic xyz", "Bearer wrong", "Bearer gw_dev_local_test_key_0001"} {
		if _, err := AuthenticateAdmin(bad, adminTok, tid); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized for %q, got %v", bad, err)
		}
	}
}

func TestGenerateAPIKey(t *testing.T) {
	plain, prefix, hash, err := GenerateAPIKey("dev-pepper")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.HasPrefix(plain, "gw_live_") || len(plain) != len("gw_live_")+64 || len(prefix) != 14 || len(hash) != 64 {
		t.Fatalf("unexpected generated key metadata: plain=%s prefix=%s hashLen=%d", plain, prefix, len(hash))
	}
	if hash != HashAPIKey(plain, "dev-pepper") {
		t.Fatal("hash mismatch")
	}

	plain2, _, _, err := GenerateAPIKey("dev-pepper")
	if err != nil || plain2 == plain {
		t.Fatal("expected distinct random SHA-256 keys across calls")
	}

	admPlain, admPrefix, admHash, err := GenerateAdminToken("dev-pepper")
	if err != nil {
		t.Fatalf("unexpected admin token err: %v", err)
	}
	if !strings.HasPrefix(admPlain, "adm_live_") || len(admPlain) != len("adm_live_")+64 || len(admPrefix) != 15 || len(admHash) != 64 {
		t.Fatalf("unexpected admin token: plain=%s prefix=%s hashLen=%d", admPlain, admPrefix, len(admHash))
	}

	hmacSec, err := GenerateHMACSecret()
	if err != nil || !strings.HasPrefix(hmacSec, "hmac_") || len(hmacSec) != len("hmac_")+64 {
		t.Fatalf("unexpected hmac secret: %s %v", hmacSec, err)
	}

	whSec, err := GenerateWebhookSecret()
	if err != nil || !strings.HasPrefix(whSec, "whsec_") || len(whSec) != len("whsec_")+64 {
		t.Fatalf("unexpected webhook secret: %s %v", whSec, err)
	}
	sig := SignWebhookPayload("1700000000", []byte(`{"event":"webhook.test"}`), whSec)
	if !strings.HasPrefix(sig, "sha256=") || len(sig) != len("sha256=")+64 {
		t.Fatalf("unexpected webhook signature: %s", sig)
	}
}
