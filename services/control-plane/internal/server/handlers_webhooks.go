package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ai-guardrails/platform/services/control-plane/internal/auth"
	"github.com/ai-guardrails/platform/services/control-plane/internal/secretbox"
	"github.com/ai-guardrails/platform/services/control-plane/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func validWebhookURL(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	return u.String(), true
}

func normalizeEventTypes(in []string) []string {
	allowed := map[string]bool{
		"security.block":  true,
		"security.mask":   true,
		"budget.exceeded": true,
		"circuit.open":    true,
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool)
	for _, e := range in {
		clean := strings.TrimSpace(strings.ToLower(e))
		if allowed[clean] && !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	if len(out) == 0 {
		return []string{"security.block", "security.mask", "budget.exceeded", "circuit.open"}
	}
	return out
}

func (cp *ControlPlane) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	items, err := cp.store.ListWebhooks(r.Context(), p.TenantID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to list webhooks", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (cp *ControlPlane) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	var body struct {
		Name       string   `json:"name"`
		URL        string   `json:"url"`
		Secret     string   `json:"secret"`
		EventTypes []string `json:"event_types"`
		Enabled    *bool    `json:"enabled"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	name := strings.TrimSpace(body.Name)
	targetURL, ok := validWebhookURL(body.URL)
	if name == "" || !ok {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "name and valid http/https url are required", reqID)
		return
	}
	plainSecret := strings.TrimSpace(body.Secret)
	if plainSecret == "" {
		var err error
		plainSecret, err = auth.GenerateWebhookSecret()
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed generating webhook signing secret", reqID)
			return
		}
	}
	cipher, err := secretbox.Encrypt(plainSecret, cp.providerSecretKey)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Failed encrypting webhook secret", reqID)
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	item, err := cp.store.CreateWebhook(r.Context(), p.TenantID, store.WebhookUpsertInput{
		Name:             name,
		URL:              targetURL,
		SecretCiphertext: cipher,
		SecretLast4:      secretbox.Last4(plainSecret),
		EventTypes:       normalizeEventTypes(body.EventTypes),
		Enabled:          enabled,
	}, p.ActorID)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to create webhook endpoint", reqID)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"webhook":          item,
		"plaintext_secret": plainSecret,
		"algorithm":        "CSPRNG-SHA256",
	})
}

func (cp *ControlPlane) handleUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	whID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid webhook UUID", reqID)
		return
	}
	var body struct {
		Name       string   `json:"name"`
		URL        string   `json:"url"`
		EventTypes []string `json:"event_types"`
		Enabled    bool     `json:"enabled"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", err.Error(), reqID)
		return
	}
	name := strings.TrimSpace(body.Name)
	targetURL, ok := validWebhookURL(body.URL)
	if name == "" || !ok {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "name and valid http/https url are required", reqID)
		return
	}
	item, err := cp.store.UpdateWebhook(r.Context(), p.TenantID, whID, store.WebhookUpsertInput{
		Name:       name,
		URL:        targetURL,
		EventTypes: normalizeEventTypes(body.EventTypes),
		Enabled:    body.Enabled,
	}, p.ActorID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Webhook endpoint not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to update webhook endpoint", reqID)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (cp *ControlPlane) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	whID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid webhook UUID", reqID)
		return
	}
	if err := cp.store.DeleteWebhook(r.Context(), p.TenantID, whID, p.ActorID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Webhook endpoint not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to delete webhook endpoint", reqID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func deliverSignedWebhook(ctx context.Context, client *http.Client, targetURL, eventName string, payload []byte, secret string) (int, int, string) {
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return 0, 0, "Invalid webhook URL"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AI-Guardrails-SIEM-Dispatcher/1.0")
	req.Header.Set("X-AI-Gateway-Event", eventName)
	req.Header.Set("X-AI-Gateway-Timestamp", ts)
	if secret != "" {
		req.Header.Set("X-AI-Gateway-Signature", auth.SignWebhookPayload(ts, payload, secret))
	}
	started := time.Now()
	resp, err := client.Do(req)
	latency := int(time.Since(started).Milliseconds())
	if err != nil {
		return 0, latency, err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, latency, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, latency, ""
}

func (cp *ControlPlane) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	reqID := reqIDFromCtx(r.Context())
	p, _ := auth.FromContext(r.Context())
	whID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid webhook UUID", reqID)
		return
	}
	rec, err := cp.store.GetWebhookWithSecret(r.Context(), p.TenantID, whID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "not_found", "Webhook endpoint not found", reqID)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "internal_error", "Unable to load webhook endpoint", reqID)
		return
	}
	secret := ""
	if rec.SecretCiphertext != "" {
		secret, _ = secretbox.Decrypt(rec.SecretCiphertext, cp.providerSecretKey)
	}
	testPayload, _ := json.Marshal(map[string]any{
		"event":      "webhook.test",
		"request_id": reqID,
		"webhook":    rec.Endpoint.Name,
		"timestamp":  time.Now().UTC().Format(time.RFC3339),
	})
	dCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	status, latency, errMsg := deliverSignedWebhook(dCtx, &http.Client{Timeout: 5 * time.Second}, rec.Endpoint.URL, "webhook.test", testPayload, secret)
	_ = cp.store.RecordWebhookDelivery(r.Context(), p.TenantID, whID, status, errMsg)
	ok := status >= 200 && status < 300 && errMsg == ""
	msg := "Delivered signed test event"
	if !ok {
		msg = errMsg
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          ok,
		"http_status": status,
		"latency_ms":  latency,
		"message":     msg,
	})
}

// StartOutboxDispatcher polls pending redacted outbox events and delivers signed HMAC-SHA256 SIEM webhooks.
func StartOutboxDispatcher(ctx context.Context, st store.Store, secretKey string, logger *slog.Logger) {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	client := &http.Client{Timeout: 5 * time.Second}
	ticker := time.NewTicker(5 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				dispatchPendingOutboxBatch(ctx, st, client, secretKey, logger)
			}
		}
	}()
}

func dispatchPendingOutboxBatch(ctx context.Context, st store.Store, client *http.Client, secretKey string, logger *slog.Logger) {
	tenants, err := st.ListActiveTenantIDs(ctx)
	if err != nil || len(tenants) == 0 {
		return
	}
	for _, tid := range tenants {
		events, err := st.ClaimPendingOutbox(ctx, tid, 20)
		if err != nil || len(events) == 0 {
			continue
		}
		hooks, err := st.ListWebhooks(ctx, tid)
		if err != nil {
			continue
		}
		for _, ev := range events {
			var matched int
			var deliveredAny bool
			for _, h := range hooks {
				if !h.Enabled || !slices.Contains(h.EventTypes, ev.Topic) {
					continue
				}
				matched++
				rec, gErr := st.GetWebhookWithSecret(ctx, tid, h.ID)
				if gErr != nil {
					continue
				}
				secret := ""
				if rec.SecretCiphertext != "" {
					secret, _ = secretbox.Decrypt(rec.SecretCiphertext, secretKey)
				}
				dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				status, _, errMsg := deliverSignedWebhook(dCtx, client, rec.Endpoint.URL, ev.Topic, ev.PayloadJSON, secret)
				cancel()
				_ = st.RecordWebhookDelivery(ctx, tid, h.ID, status, errMsg)
				if status >= 200 && status < 300 && errMsg == "" {
					deliveredAny = true
				}
			}
			attempts := ev.Attempts + 1
			if matched == 0 || deliveredAny {
				_ = st.MarkOutboxStatus(ctx, tid, ev.ID, "dispatched", attempts)
			} else if attempts >= 3 {
				_ = st.MarkOutboxStatus(ctx, tid, ev.ID, "failed", attempts)
				logger.Warn("outbox webhook delivery failed after retries", "tenant_id", tid, "event_id", ev.ID, "topic", ev.Topic)
			} else {
				_ = st.MarkOutboxStatus(ctx, tid, ev.ID, "pending", attempts)
			}
		}
	}
}
