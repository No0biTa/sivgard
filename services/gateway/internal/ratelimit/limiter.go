package ratelimit

import (
	"sync"
	"time"
)

type tokenEntry struct {
	at     time.Time
	tokens int
}

type keyBucket struct {
	reqs   []time.Time
	tokens []tokenEntry
}

// Decision holds the outcome of a sliding-window RPM/TPM rate-limit check.
type Decision struct {
	Allowed       bool
	RemainingRPM  int
	RetryAfterSec int
	Reason        string
}

// Limiter tracks per-API-key requests and tokens over a 60-second sliding window.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*keyBucket
}

func New() *Limiter {
	return &Limiter{
		buckets: make(map[string]*keyBucket),
	}
}

// AllowRequest checks RPM and TPM budgets for keyID. A limit <= 0 disables that dimension.
func (l *Limiter) AllowRequest(keyID string, rpmLimit, tpmLimit int, now time.Time) Decision {
	if rpmLimit <= 0 && tpmLimit <= 0 {
		return Decision{Allowed: true}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[keyID]
	if !ok {
		b = &keyBucket{}
		l.buckets[keyID] = b
	}

	cutoff := now.Add(-60 * time.Second)
	pruneReqs(b, cutoff)
	tokenSum := pruneTokensAndSum(b, cutoff)

	if tpmLimit > 0 && tokenSum >= tpmLimit {
		retry := retryAfterFromToken(b, now)
		return Decision{
			Allowed:       false,
			RemainingRPM:  maxZero(rpmLimit - len(b.reqs)),
			RetryAfterSec: retry,
			Reason:        "token_rate_limit_exceeded",
		}
	}

	if rpmLimit > 0 && len(b.reqs) >= rpmLimit {
		retry := retryAfterFromReq(b, now)
		return Decision{
			Allowed:       false,
			RemainingRPM:  0,
			RetryAfterSec: retry,
			Reason:        "rate_limit_exceeded",
		}
	}

	if rpmLimit > 0 {
		b.reqs = append(b.reqs, now)
		return Decision{
			Allowed:      true,
			RemainingRPM: maxZero(rpmLimit - len(b.reqs)),
		}
	}

	return Decision{Allowed: true}
}

// RecordTokens adds consumed tokens for keyID to the 60-second sliding window.
func (l *Limiter) RecordTokens(keyID string, tokens int, now time.Time) {
	if tokens <= 0 || keyID == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[keyID]
	if !ok {
		b = &keyBucket{}
		l.buckets[keyID] = b
	}
	cutoff := now.Add(-60 * time.Second)
	pruneTokensAndSum(b, cutoff)
	b.tokens = append(b.tokens, tokenEntry{at: now, tokens: tokens})
}

func pruneReqs(b *keyBucket, cutoff time.Time) {
	idx := 0
	for idx < len(b.reqs) && !b.reqs[idx].After(cutoff) {
		idx++
	}
	if idx > 0 {
		b.reqs = append([]time.Time(nil), b.reqs[idx:]...)
	}
}

func pruneTokensAndSum(b *keyBucket, cutoff time.Time) int {
	idx := 0
	for idx < len(b.tokens) && !b.tokens[idx].at.After(cutoff) {
		idx++
	}
	if idx > 0 {
		b.tokens = append([]tokenEntry(nil), b.tokens[idx:]...)
	}
	sum := 0
	for _, t := range b.tokens {
		sum += t.tokens
	}
	return sum
}

func retryAfterFromReq(b *keyBucket, now time.Time) int {
	if len(b.reqs) == 0 {
		return 1
	}
	sec := int(b.reqs[0].Add(60*time.Second).Sub(now).Seconds()) + 1
	if sec < 1 {
		return 1
	}
	return sec
}

func retryAfterFromToken(b *keyBucket, now time.Time) int {
	if len(b.tokens) == 0 {
		return 1
	}
	sec := int(b.tokens[0].at.Add(60*time.Second).Sub(now).Seconds()) + 1
	if sec < 1 {
		return 1
	}
	return sec
}

func maxZero(n int) int {
	if n < 0 {
		return 0
	}
	return n
}
