package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ai-guardrails/platform/services/gateway/internal/store"
	"github.com/google/uuid"
)

var ErrInvalidAPIKey = errors.New("invalid or inactive api key")

type Identity struct {
	KeyID                uuid.UUID
	TenantID             uuid.UUID
	AppID                uuid.UUID
	AppSlug              string
	Roles                []string
	KeyName              string
	RateLimitRPM         int
	RateLimitTPM         int
	DailyTokenQuota      int64
	AllowedCIDRs         []string
	AllowedModels        []string
	RequireHMACSignature bool
	HMACSecretCiphertext string
	MonthlyBudgetUSD     float64
	BudgetAction         string
}

type contextKey struct{}

// WithIdentity stores the authenticated application identity in the request context.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

// FromContext retrieves the authenticated identity from context.
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(contextKey{}).(Identity)
	return id, ok
}

// HashAPIKey computes lowercase hex HMAC-SHA256 matching PostgreSQL encode(hmac(key, pepper, 'sha256'), 'hex').
func HashAPIKey(plaintext, pepper string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	mac.Write([]byte(plaintext))
	return hex.EncodeToString(mac.Sum(nil))
}

// Authenticate validates a Bearer API key against the store and returns a trusted tenant/app identity.
func Authenticate(ctx context.Context, st store.Store, pepper, authHeader string, now time.Time) (Identity, error) {
	token, ok := extractBearerToken(authHeader)
	if !ok {
		return Identity{}, ErrInvalidAPIKey
	}

	keyHash := HashAPIKey(token, pepper)
	rec, err := st.ResolveAPIKey(ctx, keyHash)
	if err != nil {
		return Identity{}, ErrInvalidAPIKey
	}

	if rec.RevokedAt != nil {
		return Identity{}, ErrInvalidAPIKey
	}
	if rec.ExpiresAt != nil && !rec.ExpiresAt.After(now) {
		return Identity{}, ErrInvalidAPIKey
	}
	if rec.TenantStatus != "active" || rec.AppStatus != "active" {
		return Identity{}, ErrInvalidAPIKey
	}
	if !slices.Contains(rec.Roles, "inference") {
		return Identity{}, ErrInvalidAPIKey
	}

	return Identity{
		KeyID:                rec.KeyID,
		TenantID:             rec.TenantID,
		AppID:                rec.AppID,
		AppSlug:              rec.AppSlug,
		Roles:                rec.Roles,
		KeyName:              rec.Name,
		RateLimitRPM:         rec.RateLimitRPM,
		RateLimitTPM:         rec.RateLimitTPM,
		DailyTokenQuota:      rec.DailyTokenQuota,
		AllowedCIDRs:         rec.AllowedCIDRs,
		AllowedModels:        rec.AllowedModels,
		RequireHMACSignature: rec.RequireHMACSignature,
		HMACSecretCiphertext: rec.HMACSecretCiphertext,
		MonthlyBudgetUSD:     rec.MonthlyBudgetUSD,
		BudgetAction:         rec.BudgetAction,
	}, nil
}

// VerifyClientIP checks whether the client IP matches at least one allowed IP or CIDR entry.
// An empty allowlist allows all IPs.
func VerifyClientIP(remoteAddr, xForwardedFor string, allowedCIDRs []string) bool {
	if len(allowedCIDRs) == 0 {
		return true
	}
	rawIP := strings.TrimSpace(remoteAddr)
	if xff := strings.TrimSpace(xForwardedFor); xff != "" {
		first := strings.TrimSpace(strings.SplitN(xff, ",", 2)[0])
		if first != "" {
			rawIP = first
		}
	}
	if host, _, err := net.SplitHostPort(rawIP); err == nil {
		rawIP = host
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()

	for _, entry := range allowedCIDRs {
		clean := strings.TrimSpace(entry)
		if clean == "" {
			continue
		}
		if prefix, pErr := netip.ParsePrefix(clean); pErr == nil {
			if prefix.Contains(addr) {
				return true
			}
			continue
		}
		if allowedAddr, aErr := netip.ParseAddr(clean); aErr == nil {
			if allowedAddr.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

// ComputeHMACSignature computes lowercase hex HMAC-SHA256 over "METHOD\nPATH\nTIMESTAMP\nSHA256(BODY)".
func ComputeHMACSignature(method, path, timestamp string, body []byte, secret string) string {
	bodySum := sha256.Sum256(body)
	canonical := strings.ToUpper(strings.TrimSpace(method)) + "\n" +
		path + "\n" +
		strings.TrimSpace(timestamp) + "\n" +
		hex.EncodeToString(bodySum[:])
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMACSignature verifies X-Timestamp (+/-300s skew) and X-Signature against the canonical string.
func VerifyHMACSignature(method, path, timestampHeader, signatureHeader string, body []byte, secret string, now time.Time) error {
	if strings.TrimSpace(secret) == "" {
		return errors.New("missing signing secret")
	}
	tsStr := strings.TrimSpace(timestampHeader)
	sigStr := strings.TrimSpace(signatureHeader)
	if tsStr == "" || sigStr == "" {
		return errors.New("missing X-Timestamp or X-Signature header")
	}
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid X-Timestamp format (expected unix seconds)")
	}
	diff := now.Unix() - tsSec
	if diff < 0 {
		diff = -diff
	}
	if diff > 300 {
		return errors.New("request timestamp expired (replay window exceeded)")
	}
	sigHex := strings.TrimPrefix(strings.ToLower(sigStr), "sha256=")
	expected := ComputeHMACSignature(method, path, tsStr, body, secret)
	if subtle.ConstantTimeCompare([]byte(sigHex), []byte(expected)) != 1 {
		return errors.New("signature mismatch")
	}
	return nil
}

func extractBearerToken(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", false
	}
	return token, true
}
