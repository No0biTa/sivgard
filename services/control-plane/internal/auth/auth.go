package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrUnauthorized = errors.New("unauthorized admin token")

type AdminPrincipal struct {
	TenantID uuid.UUID
	ActorID  string
	Roles    []string
}

type ctxKey struct{}

func WithPrincipal(ctx context.Context, p AdminPrincipal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

func FromContext(ctx context.Context) (AdminPrincipal, bool) {
	p, ok := ctx.Value(ctxKey{}).(AdminPrincipal)
	return p, ok
}

func AuthenticateAdmin(authHeader, expectedToken string, defaultTenantID uuid.UUID) (AdminPrincipal, error) {
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return AdminPrincipal{}, ErrUnauthorized
	}
	token := strings.TrimSpace(parts[1])
	if token == "" || strings.HasPrefix(token, "gw_") {
		return AdminPrincipal{}, ErrUnauthorized
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(expectedToken)) != 1 {
		return AdminPrincipal{}, ErrUnauthorized
	}
	return AdminPrincipal{
		TenantID: defaultTenantID,
		ActorID:  "admin:dev-console",
		Roles:    []string{"tenant-admin", "policy-approver", "auditor", "security-analyst"},
	}, nil
}

func ExtractBearerToken(authHeader string) (string, bool) {
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", false
	}
	return token, true
}

func randomSHA256Hex(domain string) (string, error) {
	entropy := make([]byte, 64)
	if _, err := rand.Read(entropy); err != nil {
		return "", err
	}
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UTC().UnixNano()))
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte(":"))
	h.Write(ts[:])
	h.Write(entropy)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func HashAPIKey(plaintext, pepper string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	mac.Write([]byte(plaintext))
	return hex.EncodeToString(mac.Sum(nil))
}

func GenerateAPIKey(pepper string) (plaintext, prefix, keyHash string, err error) {
	digest, err := randomSHA256Hex("gw-api-key-v1")
	if err != nil {
		return "", "", "", err
	}
	plaintext = "gw_live_" + digest
	prefix = plaintext[:14]
	keyHash = HashAPIKey(plaintext, pepper)
	return plaintext, prefix, keyHash, nil
}

// GenerateAdminToken generates a CSPRNG SHA-256 admin console bearer token (adm_live_<64-hex>).
func GenerateAdminToken(pepper string) (plaintext, prefix, tokenHash string, err error) {
	digest, err := randomSHA256Hex("adm-console-token-v1")
	if err != nil {
		return "", "", "", err
	}
	plaintext = "adm_live_" + digest
	prefix = plaintext[:15]
	tokenHash = HashAPIKey(plaintext, pepper)
	return plaintext, prefix, tokenHash, nil
}

// GenerateHMACSecret generates a CSPRNG SHA-256 secret prefixed with hmac_ for client request signing.
func GenerateHMACSecret() (string, error) {
	digest, err := randomSHA256Hex("hmac-signing-secret-v1")
	if err != nil {
		return "", err
	}
	return "hmac_" + digest, nil
}

// GenerateWebhookSecret generates a CSPRNG SHA-256 secret prefixed with whsec_ for SIEM webhook HMAC signing.
func GenerateWebhookSecret() (string, error) {
	digest, err := randomSHA256Hex("webhook-signing-secret-v1")
	if err != nil {
		return "", err
	}
	return "whsec_" + digest, nil
}

// SignWebhookPayload computes "sha256=" + hex(HMAC-SHA256(secret, timestamp + "." + body)).
func SignWebhookPayload(timestamp string, body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strings.TrimSpace(timestamp)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
