package circuitbreaker

import (
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	StateClosed   = "closed"
	StateOpen     = "open"
	StateHalfOpen = "half_open"
)

// ProviderStatus is a snapshot of a single provider's circuit breaker state.
type ProviderStatus struct {
	ProviderSlug        string     `json:"provider_slug"`
	State               string     `json:"state"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	TotalFailures       int64      `json:"total_failures"`
	TotalSuccesses      int64      `json:"total_successes"`
	LastError           string     `json:"last_error,omitempty"`
	LastFailureAt       *time.Time `json:"last_failure_at,omitempty"`
	OpenedAt            *time.Time `json:"opened_at,omitempty"`
	RetryAfterSeconds   int        `json:"retry_after_seconds"`
}

type entry struct {
	state               string
	consecutiveFailures int
	totalFailures       int64
	totalSuccesses      int64
	lastError           string
	lastFailureAt       *time.Time
	openedAt            *time.Time
}

// Manager tracks per-provider circuit breaker state safely across goroutines.
type Manager struct {
	mu      sync.Mutex
	entries map[string]*entry
	now     func() time.Time
}

// New creates a Manager backed by UTC wall-clock time.
func New() *Manager {
	return &Manager{
		entries: make(map[string]*entry),
		now:     func() time.Time { return time.Now().UTC() },
	}
}

func (m *Manager) getOrCreateLocked(slug string) *entry {
	key := strings.TrimSpace(slug)
	e, ok := m.entries[key]
	if !ok {
		e = &entry{state: StateClosed}
		m.entries[key] = e
	}
	return e
}

// Allow checks whether requests may be attempted for a provider.
func (m *Manager) Allow(slug string, cooldown time.Duration) (bool, string) {
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	e := m.getOrCreateLocked(slug)
	if e.state == StateOpen {
		if e.openedAt != nil && m.now().Sub(*e.openedAt) >= cooldown {
			e.state = StateHalfOpen
			return true, StateHalfOpen
		}
		return false, StateOpen
	}
	return true, e.state
}

// RecordSuccess resets consecutive failures and closes the breaker.
func (m *Manager) RecordSuccess(slug string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	e := m.getOrCreateLocked(slug)
	e.state = StateClosed
	e.consecutiveFailures = 0
	e.totalSuccesses++
	e.openedAt = nil
	e.lastError = ""
}

// RecordFailure increments failure counters and opens the breaker at threshold.
func (m *Manager) RecordFailure(slug string, threshold int, errMsg string) string {
	if threshold <= 0 {
		threshold = 3
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	e := m.getOrCreateLocked(slug)
	e.consecutiveFailures++
	e.totalFailures++
	e.lastFailureAt = &now
	if len(errMsg) > 200 {
		errMsg = errMsg[:200]
	}
	e.lastError = errMsg

	if e.state == StateHalfOpen || e.consecutiveFailures >= threshold {
		e.state = StateOpen
		e.openedAt = &now
	}
	return e.state
}

// Reset manually returns a provider circuit breaker to closed state.
func (m *Manager) Reset(slug string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	e := m.getOrCreateLocked(slug)
	e.state = StateClosed
	e.consecutiveFailures = 0
	e.openedAt = nil
	e.lastError = ""
}

// Snapshot returns sorted live states for all tracked providers.
func (m *Manager) Snapshot(cooldown time.Duration) []ProviderStatus {
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	out := make([]ProviderStatus, 0, len(m.entries))
	for slug, e := range m.entries {
		effectiveState := e.state
		retryAfter := 0
		if e.state == StateOpen && e.openedAt != nil {
			elapsed := now.Sub(*e.openedAt)
			if elapsed >= cooldown {
				effectiveState = StateHalfOpen
			} else {
				rem := int((cooldown - elapsed).Seconds())
				if rem < 1 {
					rem = 1
				}
				retryAfter = rem
			}
		}
		out = append(out, ProviderStatus{
			ProviderSlug:        slug,
			State:               effectiveState,
			ConsecutiveFailures: e.consecutiveFailures,
			TotalFailures:       e.totalFailures,
			TotalSuccesses:      e.totalSuccesses,
			LastError:           e.lastError,
			LastFailureAt:       e.lastFailureAt,
			OpenedAt:            e.openedAt,
			RetryAfterSeconds:   retryAfter,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ProviderSlug < out[j].ProviderSlug
	})
	return out
}
