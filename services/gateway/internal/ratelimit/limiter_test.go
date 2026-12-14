package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterRPMAndTPM(t *testing.T) {
	lim := New()
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	// Unlimited allows freely
	if d := lim.AllowRequest("k0", 0, 0, t0); !d.Allowed {
		t.Fatalf("expected unlimited to allow")
	}

	// RPM=2 blocks on 3rd request until 60s window expires
	d1 := lim.AllowRequest("k1", 2, 0, t0)
	d2 := lim.AllowRequest("k1", 2, 0, t0.Add(10*time.Second))
	d3 := lim.AllowRequest("k1", 2, 0, t0.Add(20*time.Second))
	if !d1.Allowed || d1.RemainingRPM != 1 || !d2.Allowed || d2.RemainingRPM != 0 {
		t.Fatalf("unexpected allow decisions: d1=%+v d2=%+v", d1, d2)
	}
	if d3.Allowed || d3.Reason != "rate_limit_exceeded" || d3.RetryAfterSec < 1 {
		t.Fatalf("expected 3rd request blocked with RetryAfter, got %+v", d3)
	}

	// After 61s old entry expires
	d4 := lim.AllowRequest("k1", 2, 0, t0.Add(61*time.Second))
	if !d4.Allowed {
		t.Fatalf("expected window expiry to allow, got %+v", d4)
	}

	// TPM limit blocks once token sum >= tpmLimit
	lim.RecordTokens("k2", 120, t0)
	dt1 := lim.AllowRequest("k2", 0, 100, t0.Add(5*time.Second))
	if dt1.Allowed || dt1.Reason != "token_rate_limit_exceeded" {
		t.Fatalf("expected TPM block, got %+v", dt1)
	}
	dt2 := lim.AllowRequest("k2", 0, 100, t0.Add(65*time.Second))
	if !dt2.Allowed {
		t.Fatalf("expected TPM reset after 60s, got %+v", dt2)
	}
}
