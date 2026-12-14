package circuitbreaker

import (
	"testing"
	"time"
)

func TestCircuitBreakerLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	m := New()
	m.now = func() time.Time { return now }
	cooldown := 30 * time.Second

	if ok, st := m.Allow("alpha", cooldown); !ok || st != StateClosed {
		t.Fatalf("expected closed/allowed initially, got ok=%v state=%s", ok, st)
	}

	if st := m.RecordFailure("alpha", 2, "connection refused"); st != StateClosed {
		t.Fatalf("expected closed after 1st failure, got %s", st)
	}
	if st := m.RecordFailure("alpha", 2, "http 502"); st != StateOpen {
		t.Fatalf("expected open after 2nd failure, got %s", st)
	}

	if ok, st := m.Allow("alpha", cooldown); ok || st != StateOpen {
		t.Fatalf("expected open/blocked during cooldown, got ok=%v state=%s", ok, st)
	}

	snap := m.Snapshot(cooldown)
	if len(snap) != 1 || snap[0].RetryAfterSeconds != 30 {
		t.Fatalf("unexpected snapshot during cooldown: %+v", snap)
	}

	// Advance past cooldown -> half_open
	now = now.Add(31 * time.Second)
	if ok, st := m.Allow("alpha", cooldown); !ok || st != StateHalfOpen {
		t.Fatalf("expected half_open probe after cooldown, got ok=%v state=%s", ok, st)
	}

	// Failure in half_open immediately re-opens
	if st := m.RecordFailure("alpha", 2, "probe failed"); st != StateOpen {
		t.Fatalf("expected immediate re-open on half_open failure, got %s", st)
	}

	// Manual reset restores closed
	m.Reset("alpha")
	if ok, st := m.Allow("alpha", cooldown); !ok || st != StateClosed {
		t.Fatalf("expected closed after Reset, got ok=%v state=%s", ok, st)
	}

	// Test success closes from open/half_open and Snapshot sorting
	m.RecordSuccess("beta")
	m.RecordSuccess("alpha")
	snap = m.Snapshot(cooldown)
	if len(snap) != 2 || snap[0].ProviderSlug != "alpha" || snap[1].ProviderSlug != "beta" {
		t.Fatalf("expected sorted snapshot [alpha, beta], got %+v", snap)
	}
}
