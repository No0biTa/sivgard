package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (s *PostgresStore) ListWebhooks(ctx context.Context, tenantID uuid.UUID) ([]WebhookEndpointItem, error) {
	items := []WebhookEndpointItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT
				id, name, url, (secret_ciphertext <> ''), secret_last4,
				event_types, enabled, last_status, last_error, last_triggered_at, created_at
			FROM webhook_endpoints
			WHERE tenant_id = $1
			ORDER BY created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w WebhookEndpointItem
			if err := rows.Scan(
				&w.ID, &w.Name, &w.URL, &w.HasSecret, &w.SecretLast4,
				&w.EventTypes, &w.Enabled, &w.LastStatus, &w.LastError, &w.LastTriggeredAt, &w.CreatedAt,
			); err != nil {
				return err
			}
			w.EventTypes = nonNilSlice(w.EventTypes)
			items = append(items, w)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) CreateWebhook(ctx context.Context, tenantID uuid.UUID, in WebhookUpsertInput, actorID string) (*WebhookEndpointItem, error) {
	var item WebhookEndpointItem
	events := nonNilSlice(in.EventTypes)
	if len(events) == 0 {
		events = []string{"security.block", "security.mask", "budget.exceeded", "circuit.open"}
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO webhook_endpoints (
				tenant_id, name, url, secret_ciphertext, secret_last4, event_types, enabled
			) VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id, name, url, (secret_ciphertext <> ''), secret_last4, event_types, enabled, last_status, last_error, last_triggered_at, created_at
		`, tenantID, in.Name, in.URL, in.SecretCiphertext, in.SecretLast4, events, in.Enabled).Scan(
			&item.ID, &item.Name, &item.URL, &item.HasSecret, &item.SecretLast4,
			&item.EventTypes, &item.Enabled, &item.LastStatus, &item.LastError, &item.LastTriggeredAt, &item.CreatedAt,
		); err != nil {
			return err
		}
		item.EventTypes = nonNilSlice(item.EventTypes)
		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'webhook.created', $4, 'recorded')
		`, tenantID, "evt_whc_"+uuid.NewString(), actorID, "webhook:"+item.Name)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *PostgresStore) UpdateWebhook(ctx context.Context, tenantID, webhookID uuid.UUID, in WebhookUpsertInput, actorID string) (*WebhookEndpointItem, error) {
	var item WebhookEndpointItem
	events := nonNilSlice(in.EventTypes)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE webhook_endpoints
			SET name = $3,
			    url = $4,
			    event_types = $5,
			    enabled = $6,
			    secret_ciphertext = CASE WHEN $7 <> '' THEN $7 ELSE secret_ciphertext END,
			    secret_last4 = CASE WHEN $8 <> '' THEN $8 ELSE secret_last4 END
			WHERE tenant_id = $1 AND id = $2
			RETURNING id, name, url, (secret_ciphertext <> ''), secret_last4, event_types, enabled, last_status, last_error, last_triggered_at, created_at
		`, tenantID, webhookID, in.Name, in.URL, events, in.Enabled, in.SecretCiphertext, in.SecretLast4).Scan(
			&item.ID, &item.Name, &item.URL, &item.HasSecret, &item.SecretLast4,
			&item.EventTypes, &item.Enabled, &item.LastStatus, &item.LastError, &item.LastTriggeredAt, &item.CreatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		item.EventTypes = nonNilSlice(item.EventTypes)
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'webhook.updated', $4, 'recorded')
		`, tenantID, "evt_whu_"+uuid.NewString(), actorID, "webhook:"+item.Name)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *PostgresStore) DeleteWebhook(ctx context.Context, tenantID, webhookID uuid.UUID, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `
			DELETE FROM webhook_endpoints
			WHERE tenant_id = $1 AND id = $2
			RETURNING name
		`, tenantID, webhookID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'webhook.deleted', $4, 'recorded')
		`, tenantID, "evt_whd_"+uuid.NewString(), actorID, "webhook:"+name)
		return err
	})
}

func (s *PostgresStore) GetWebhookWithSecret(ctx context.Context, tenantID, webhookID uuid.UUID) (*WebhookSecretRecord, error) {
	var rec WebhookSecretRecord
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT
				id, name, url, (secret_ciphertext <> ''), secret_last4,
				event_types, enabled, last_status, last_error, last_triggered_at, created_at,
				secret_ciphertext
			FROM webhook_endpoints
			WHERE tenant_id = $1 AND id = $2
		`, tenantID, webhookID).Scan(
			&rec.Endpoint.ID, &rec.Endpoint.Name, &rec.Endpoint.URL, &rec.Endpoint.HasSecret, &rec.Endpoint.SecretLast4,
			&rec.Endpoint.EventTypes, &rec.Endpoint.Enabled, &rec.Endpoint.LastStatus, &rec.Endpoint.LastError, &rec.Endpoint.LastTriggeredAt, &rec.Endpoint.CreatedAt,
			&rec.SecretCiphertext,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	rec.Endpoint.EventTypes = nonNilSlice(rec.Endpoint.EventTypes)
	return &rec, nil
}

func (s *PostgresStore) RecordWebhookDelivery(ctx context.Context, tenantID, webhookID uuid.UUID, status int, errMsg string) error {
	if len(errMsg) > 220 {
		errMsg = errMsg[:220]
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE webhook_endpoints
			SET last_status = $3, last_error = $4, last_triggered_at = NOW()
			WHERE tenant_id = $1 AND id = $2
		`, tenantID, webhookID, status, errMsg)
		return err
	})
}

func (s *PostgresStore) ListActiveTenantIDs(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM tenants WHERE status = 'active'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *PostgresStore) ClaimPendingOutbox(ctx context.Context, tenantID uuid.UUID, limit int) ([]OutboxEvent, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var events []OutboxEvent
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, topic, payload_json, attempts
			FROM outbox
			WHERE tenant_id = $1 AND status = 'pending' AND attempts < 3
			ORDER BY created_at ASC
			LIMIT $2
		`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ev OutboxEvent
			if err := rows.Scan(&ev.ID, &ev.TenantID, &ev.Topic, &ev.PayloadJSON, &ev.Attempts); err != nil {
				return err
			}
			events = append(events, ev)
		}
		return rows.Err()
	})
	return events, err
}

func (s *PostgresStore) MarkOutboxStatus(ctx context.Context, tenantID, eventID uuid.UUID, status string, attempts int) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var dispatchedAt any
		if status == "dispatched" {
			dispatchedAt = time.Now().UTC()
		}
		_, err := tx.Exec(ctx, `
			UPDATE outbox
			SET status = $3, attempts = $4, dispatched_at = COALESCE($5, dispatched_at)
			WHERE tenant_id = $1 AND id = $2
		`, tenantID, eventID, status, attempts, dispatchedAt)
		return err
	})
}
