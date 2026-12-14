package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (s *PostgresStore) RotateAPIKey(ctx context.Context, tenantID, keyID uuid.UUID, newHash, newPrefix, actorID string) (*APIKeyItem, error) {
	var item APIKeyItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE api_keys k
			SET key_hash = $3, key_prefix = $4
			FROM applications a
			WHERE k.tenant_id = $1 AND k.id = $2
			  AND a.tenant_id = k.tenant_id AND a.id = k.app_id
			  AND k.revoked_at IS NULL
			RETURNING
				k.id, k.app_id, a.slug, k.name, k.key_prefix, k.roles,
				k.expires_at, k.revoked_at,
				k.rate_limit_rpm, k.rate_limit_tpm, k.daily_token_quota,
				k.allowed_cidrs, k.allowed_models,
				k.require_hmac_signature, (k.hmac_secret_ciphertext <> ''), k.hmac_secret_last4,
				k.created_at
		`, tenantID, keyID, newHash, newPrefix).Scan(
			&item.ID, &item.AppID, &item.AppSlug, &item.Name, &item.KeyPrefix, &item.Roles,
			&item.ExpiresAt, &item.RevokedAt,
			&item.RateLimitRPM, &item.RateLimitTPM, &item.DailyTokenQuota,
			&item.AllowedCIDRs, &item.AllowedModels,
			&item.RequireHMACSignature, &item.HasHMACSecret, &item.HMACSecretLast4,
			&item.CreatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		item.AllowedCIDRs = nonNilSlice(item.AllowedCIDRs)
		item.AllowedModels = nonNilSlice(item.AllowedModels)

		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'api_key.rotated', $4, 'recorded')
		`, tenantID, "evt_keyrot_"+uuid.NewString(), actorID, "key_prefix:"+newPrefix)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *PostgresStore) ListAdminTokens(ctx context.Context, tenantID uuid.UUID) ([]AdminTokenItem, error) {
	items := []AdminTokenItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, name, token_prefix, roles, expires_at, revoked_at, last_used_at, created_at
			FROM admin_tokens
			WHERE tenant_id = $1
			ORDER BY created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t AdminTokenItem
			if err := rows.Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.Roles, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.CreatedAt); err != nil {
				return err
			}
			items = append(items, t)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) CreateAdminToken(ctx context.Context, tenantID uuid.UUID, name, tokenHash, tokenPrefix string, roles []string, expiresAt *time.Time, actorID string) (*AdminTokenItem, error) {
	var item AdminTokenItem
	if len(roles) == 0 {
		roles = []string{"tenant-admin", "policy-approver", "auditor", "security-analyst"}
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO admin_tokens (tenant_id, name, token_hash, token_prefix, roles, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, name, token_prefix, roles, expires_at, revoked_at, last_used_at, created_at
		`, tenantID, name, tokenHash, tokenPrefix, roles, expiresAt).Scan(
			&item.ID, &item.Name, &item.TokenPrefix, &item.Roles, &item.ExpiresAt, &item.RevokedAt, &item.LastUsedAt, &item.CreatedAt,
		); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'admin_token.created', $4, 'recorded')
		`, tenantID, "evt_admtok_"+uuid.NewString(), actorID, "token_prefix:"+tokenPrefix)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *PostgresStore) RevokeAdminToken(ctx context.Context, tenantID, tokenID uuid.UUID, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var prefix string
		err := tx.QueryRow(ctx, `
			UPDATE admin_tokens
			SET revoked_at = NOW()
			WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL
			RETURNING token_prefix
		`, tenantID, tokenID).Scan(&prefix)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'admin_token.revoked', $4, 'recorded')
		`, tenantID, "evt_admrev_"+uuid.NewString(), actorID, "token_prefix:"+prefix)
		return err
	})
}

func (s *PostgresStore) ResolveAdminToken(ctx context.Context, tokenHash string) (*AdminTokenAuthRecord, error) {
	var rec AdminTokenAuthRecord
	err := s.pool.QueryRow(ctx, `
		SELECT id, tenant_id, name, roles, expires_at, revoked_at, tenant_status
		FROM resolve_admin_token_by_hash($1)
	`, tokenHash).Scan(
		&rec.ID, &rec.TenantID, &rec.Name, &rec.Roles, &rec.ExpiresAt, &rec.RevokedAt, &rec.TenantStatus,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = s.withTenantTx(ctx, rec.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE admin_tokens SET last_used_at = NOW() WHERE tenant_id = $1 AND id = $2`, rec.TenantID, rec.ID)
		return err
	})
	return &rec, nil
}

func (s *PostgresStore) GetAnalytics(ctx context.Context, tenantID uuid.UUID) (*AnalyticsResponse, error) {
	out := &AnalyticsResponse{
		ByModel: []AnalyticsByModel{},
		ByApp:   []AnalyticsByApp{},
		Daily:   []AnalyticsDailyPoint{},
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT
				COUNT(*)::bigint,
				COUNT(*) FILTER (WHERE http_status = 422 OR status IN ('policy_blocked', 'output_policy_blocked'))::bigint
			FROM ai_requests
			WHERE tenant_id = $1
		`, tenantID).Scan(&out.TotalRequests, &out.BlockedRequests); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `
			SELECT COUNT(DISTINCT ai_request_id)::bigint
			FROM policy_decisions
			WHERE tenant_id = $1 AND decision = 'MASK'
		`, tenantID).Scan(&out.MaskedRequests); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `
			SELECT
				COALESCE(SUM(total_tokens), 0)::bigint,
				COALESCE(SUM(actual_cost), 0)::float8,
				COALESCE(SUM(actual_cost) FILTER (WHERE created_at >= date_trunc('month', NOW() AT TIME ZONE 'UTC')), 0)::float8
			FROM usage_records
			WHERE tenant_id = $1
		`, tenantID).Scan(&out.TotalTokens, &out.TotalSpendUSD, &out.MonthSpendUSD); err != nil {
			return err
		}

		mRows, err := tx.Query(ctx, `
			SELECT
				ar.model_alias,
				COUNT(DISTINCT ar.id)::bigint AS requests,
				COALESCE(SUM(ur.prompt_tokens), 0)::bigint AS prompt_tokens,
				COALESCE(SUM(ur.completion_tokens), 0)::bigint AS completion_tokens,
				COALESCE(SUM(ur.total_tokens), 0)::bigint AS total_tokens,
				COALESCE(SUM(ur.actual_cost), 0)::float8 AS spend_usd
			FROM ai_requests ar
			LEFT JOIN request_attempts ra ON ra.tenant_id = ar.tenant_id AND ra.ai_request_id = ar.id AND ra.status = 'ok'
			LEFT JOIN usage_records ur ON ur.tenant_id = ra.tenant_id AND ur.attempt_id = ra.id
			WHERE ar.tenant_id = $1
			GROUP BY ar.model_alias
			ORDER BY spend_usd DESC, total_tokens DESC, requests DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer mRows.Close()
		for mRows.Next() {
			var bm AnalyticsByModel
			if err := mRows.Scan(&bm.ModelAlias, &bm.Requests, &bm.PromptTokens, &bm.CompletionTokens, &bm.TotalTokens, &bm.SpendUSD); err != nil {
				return err
			}
			out.ByModel = append(out.ByModel, bm)
		}
		if err := mRows.Err(); err != nil {
			return err
		}

		aRows, err := tx.Query(ctx, `
			SELECT
				a.id,
				a.slug,
				a.name,
				a.monthly_budget_usd::float8,
				a.budget_action,
				COALESCE((
					SELECT SUM(ur.actual_cost)::float8
					FROM usage_records ur
					WHERE ur.tenant_id = a.tenant_id
					  AND ur.app_id = a.id
					  AND ur.created_at >= date_trunc('month', NOW() AT TIME ZONE 'UTC')
				), 0)::float8 AS month_spend_usd,
				COALESCE((SELECT COUNT(*)::bigint FROM ai_requests ar WHERE ar.tenant_id = a.tenant_id AND ar.app_id = a.id), 0)::bigint AS requests,
				COALESCE((SELECT SUM(ur.total_tokens)::bigint FROM usage_records ur WHERE ur.tenant_id = a.tenant_id AND ur.app_id = a.id), 0)::bigint AS total_tokens
			FROM applications a
			WHERE a.tenant_id = $1
			ORDER BY month_spend_usd DESC, requests DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer aRows.Close()
		for aRows.Next() {
			var ba AnalyticsByApp
			if err := aRows.Scan(&ba.AppID, &ba.AppSlug, &ba.AppName, &ba.MonthlyBudgetUSD, &ba.BudgetAction, &ba.MonthSpendUSD, &ba.Requests, &ba.TotalTokens); err != nil {
				return err
			}
			out.ByApp = append(out.ByApp, ba)
		}
		if err := aRows.Err(); err != nil {
			return err
		}

		dRows, err := tx.Query(ctx, `
			SELECT
				to_char(ar.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
				COUNT(DISTINCT ar.id)::bigint AS requests,
				COALESCE(SUM(ur.total_tokens), 0)::bigint AS total_tokens,
				COALESCE(SUM(ur.actual_cost), 0)::float8 AS spend_usd
			FROM ai_requests ar
			LEFT JOIN request_attempts ra ON ra.tenant_id = ar.tenant_id AND ra.ai_request_id = ar.id AND ra.status = 'ok'
			LEFT JOIN usage_records ur ON ur.tenant_id = ra.tenant_id AND ur.attempt_id = ra.id
			WHERE ar.tenant_id = $1
			  AND ar.created_at >= NOW() - INTERVAL '14 days'
			GROUP BY 1
			ORDER BY 1 DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer dRows.Close()
		for dRows.Next() {
			var dp AnalyticsDailyPoint
			if err := dRows.Scan(&dp.Day, &dp.Requests, &dp.TotalTokens, &dp.SpendUSD); err != nil {
				return err
			}
			out.Daily = append(out.Daily, dp)
		}
		return dRows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
