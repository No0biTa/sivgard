package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const secretPrefix = "enc:v1:"

func deriveAESKey(masterKey string) ([32]byte, error) {
	if strings.TrimSpace(masterKey) == "" {
		return [32]byte{}, errors.New("encryption master key is empty")
	}
	return sha256.Sum256([]byte(masterKey)), nil
}

// Encrypt seals a credential with AES-256-GCM matching the gateway's enc:v1: format.
func Encrypt(plaintext, masterKey string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, err := deriveAESKey(masterKey)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return secretPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens an enc:v1: ciphertext.
func Decrypt(encoded, masterKey string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, secretPrefix) {
		return "", errors.New("unsupported secret ciphertext format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, secretPrefix))
	if err != nil {
		return "", errors.New("invalid secret ciphertext encoding")
	}
	key, err := deriveAESKey(masterKey)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("secret ciphertext too short")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("failed decrypting provider credential")
	}
	return string(plain), nil
}

// ResolveSecret resolves runtime credentials without ever returning them via API.
func ResolveSecret(authType, secretCiphertext, secretRef, masterKey string) (string, error) {
	if strings.EqualFold(strings.TrimSpace(authType), "none") {
		return "", nil
	}
	if strings.TrimSpace(secretCiphertext) != "" {
		return Decrypt(secretCiphertext, masterKey)
	}
	ref := strings.TrimSpace(secretRef)
	if strings.HasPrefix(ref, "env://") {
		envName := strings.TrimPrefix(ref, "env://")
		if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
			return val, nil
		}
		return "", fmt.Errorf("environment variable %s is not set", envName)
	}
	return "", errors.New("provider credential is not configured")
}

// Last4 returns up to the last 4 characters safely for display masking.
func Last4(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) <= 4 {
		return s
	}
	return s[len(s)-4:]
}
