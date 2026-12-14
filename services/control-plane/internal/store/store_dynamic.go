package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (s *PostgresStore) ListRequests(ctx context.Context, tenantID uuid.UUID, filter RequestFilter) ([]RequestSummaryItem, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	items := []RequestSummaryItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT
				ar.request_id,
				a.slug,
				ar.model_alias,
				ar.policy_version,
				ar.status,
				ar.http_status,
				ar.duration_ms,
				COALESCE(rt.input_decision, ''),
				COALESCE(rt.output_decision, ''),
				COALESCE(rt.provider_slug, ''),
				COALESCE(rt.provider_ms, 0),
				COALESCE((
					SELECT SUM(ur.total_tokens)::int
					FROM request_attempts ra
					JOIN usage_records ur ON ur.tenant_id = ra.tenant_id AND ur.attempt_id = ra.id
					WHERE ra.tenant_id = ar.tenant_id AND ra.ai_request_id = ar.id
				), 0) AS total_tokens,
				(rt.id IS NOT NULL) AS has_trace,
				ar.created_at
			FROM ai_requests ar
			JOIN applications a ON a.tenant_id = ar.tenant_id AND a.id = ar.app_id
			LEFT JOIN request_traces rt ON rt.tenant_id = ar.tenant_id AND rt.ai_request_id = ar.id
			WHERE ar.tenant_id = $1
			  AND ($2 = '' OR ar.status = $2)
			  AND ($3 = '' OR ar.model_alias = $3)
			  AND ($4 = 0 OR ar.http_status = $4)
			ORDER BY ar.created_at DESC
			LIMIT $5
		`, tenantID, filter.Status, filter.ModelAlias, filter.HTTPStatus, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item RequestSummaryItem
			if err := rows.Scan(
				&item.RequestID, &item.AppSlug, &item.ModelAlias, &item.PolicyVersion,
				&item.Status, &item.HTTPStatus, &item.DurationMS,
				&item.InputDecision, &item.OutputDecision, &item.ProviderSlug,
				&item.ProviderMS, &item.TotalTokens, &item.HasTrace, &item.CreatedAt,
			); err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) GetRequestTraceDetail(ctx context.Context, tenantID uuid.UUID, requestID string) (*RequestTraceDetail, error) {
	detail := &RequestTraceDetail{
		Timeline:       []TraceStep{},
		SecurityEvents: []SecurityEventItem{},
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var aiReqUUID uuid.UUID
		var reqJSONRaw, respJSONRaw, timelineRaw []byte
		err := tx.QueryRow(ctx, `
			SELECT
				ar.id, ar.request_id, a.slug, ar.model_alias, ar.policy_version,
				ar.status, ar.http_status, ar.duration_ms, ar.created_at,
				COALESCE(rt.input_guardrails_ms, 0),
				COALESCE(rt.opa_input_ms, 0),
				COALESCE(rt.provider_ms, 0),
				COALESCE(rt.output_guardrails_ms, 0),
				COALESCE(rt.opa_output_ms, 0),
				COALESCE(rt.input_decision, ''),
				COALESCE(rt.output_decision, ''),
				COALESCE(rt.provider_slug, ''),
				COALESCE(rt.upstream_model, ''),
				COALESCE(rt.provider_http_status, 0),
				rt.provider_request_json,
				rt.provider_response_json,
				COALESCE(rt.error_code, ''),
				COALESCE(rt.error_message, ''),
				COALESCE(rt.timeline_json, '[]'::jsonb),
				(rt.id IS NOT NULL)
			FROM ai_requests ar
			JOIN applications a ON a.tenant_id = ar.tenant_id AND a.id = ar.app_id
			LEFT JOIN request_traces rt ON rt.tenant_id = ar.tenant_id AND rt.ai_request_id = ar.id
			WHERE ar.tenant_id = $1 AND ar.request_id = $2
			LIMIT 1
		`, tenantID, requestID).Scan(
			&aiReqUUID, &detail.Request.RequestID, &detail.Request.AppSlug, &detail.Request.ModelAlias,
			&detail.Request.PolicyVersion, &detail.Request.Status, &detail.Request.HTTPStatus,
			&detail.Request.DurationMS, &detail.Request.CreatedAt,
			&detail.InputGuardrailsMS, &detail.OPAInputMS, &detail.ProviderMS,
			&detail.OutputGuardrailsMS, &detail.OPAOutputMS,
			&detail.InputDecision, &detail.OutputDecision, &detail.ProviderSlug,
			&detail.UpstreamModel, &detail.ProviderHTTPStatus,
			&reqJSONRaw, &respJSONRaw, &detail.ErrorCode, &detail.ErrorMessage,
			&timelineRaw, &detail.Request.HasTrace,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		detail.Request.InputDecision = detail.InputDecision
		detail.Request.OutputDecision = detail.OutputDecision
		detail.Request.ProviderSlug = detail.ProviderSlug
		detail.Request.ProviderMS = detail.ProviderMS

		if len(reqJSONRaw) > 0 {
			var v any
			if json.Unmarshal(reqJSONRaw, &v) == nil {
				detail.ProviderRequest = v
			}
		}
		if len(respJSONRaw) > 0 {
			var v any
			if json.Unmarshal(respJSONRaw, &v) == nil {
				detail.ProviderResponse = v
			}
		}
		if len(timelineRaw) > 0 {
			_ = json.Unmarshal(timelineRaw, &detail.Timeline)
		}

		_ = tx.QueryRow(ctx, `
			SELECT
				COALESCE(SUM(ur.prompt_tokens), 0)::int,
				COALESCE(SUM(ur.completion_tokens), 0)::int,
				COALESCE(SUM(ur.total_tokens), 0)::int
			FROM request_attempts ra
			JOIN usage_records ur ON ur.tenant_id = ra.tenant_id AND ur.attempt_id = ra.id
			WHERE ra.tenant_id = $1 AND ra.ai_request_id = $2
		`, tenantID, aiReqUUID).Scan(&detail.PromptTokens, &detail.CompletionTokens, &detail.TotalTokens)
		detail.Request.TotalTokens = detail.TotalTokens

		evRows, err := tx.Query(ctx, `
			SELECT id, tenant_id, $3, direction, category, severity, action, scanner_id, scanner_version, decision_id, created_at
			FROM security_events
			WHERE tenant_id = $1 AND ai_request_id = $2
			ORDER BY created_at ASC
		`, tenantID, aiReqUUID, requestID)
		if err != nil {
			return err
		}
		defer evRows.Close()
		for evRows.Next() {
			var ev SecurityEventItem
			if err := evRows.Scan(
				&ev.ID, &ev.TenantID, &ev.RequestID, &ev.Direction, &ev.Category,
				&ev.Severity, &ev.Action, &ev.ScannerID, &ev.ScannerVersion, &ev.DecisionID, &ev.CreatedAt,
			); err != nil {
				return err
			}
			detail.SecurityEvents = append(detail.SecurityEvents, ev)
		}
		return evRows.Err()
	})
	if err != nil {
		return nil, err
	}
	return detail, nil
}

func (s *PostgresStore) GetTenantSettings(ctx context.Context, tenantID uuid.UUID) (*TenantSettingsItem, error) {
	item := &TenantSettingsItem{
		TenantID:                 tenantID,
		TenantName:               "Default Enterprise Tenant",
		TenantSlug:               "default-enterprise",
		TenantStatus:             "active",
		Environment:              "production",
		DefaultProfile:           "standard",
		AllowedResidencies:       []string{"id-local", "global", "ap-southeast-1"},
		AuditRetentionDays:       90,
		DefaultKeyExpiryDays:     90,
		RequireKeyExpiry:         false,
		EnforceHMACAllKeys:       false,
		TenantAllowedCIDRs:       []string{},
		TenantRateLimitRPM:       0,
		CaptureSanitizedPayloads: true,
		MaxBodyBytes:             262144,
		RequestTimeoutMS:         30000,
		GuardrailsTimeoutMS:      2500,
		OPATimeoutMS:             2000,
		AllowBufferedStreaming:   false,
		CBFailureThreshold:       3,
		CBCooldownSeconds:        30,
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT
				t.name, t.slug, t.status,
				COALESCE(ts.environment, 'production'),
				COALESCE(ts.default_profile, 'standard'),
				COALESCE(ts.allowed_residencies, ARRAY['id-local', 'global', 'ap-southeast-1']),
				COALESCE(ts.audit_retention_days, 90),
				COALESCE(ts.default_key_expiry_days, 90),
				COALESCE(ts.require_key_expiry, FALSE),
				COALESCE(ts.enforce_hmac_all_keys, FALSE),
				COALESCE(ts.tenant_allowed_cidrs, '{}'),
				COALESCE(ts.tenant_rate_limit_rpm, 0),
				COALESCE(ts.capture_sanitized_payloads, TRUE),
				COALESCE(ts.max_body_bytes, 262144),
				COALESCE(ts.request_timeout_ms, 30000),
				COALESCE(ts.guardrails_timeout_ms, 2500),
				COALESCE(ts.opa_timeout_ms, 2000),
				COALESCE(ts.allow_buffered_streaming, FALSE),
				COALESCE(ts.cb_failure_threshold, 3),
				COALESCE(ts.cb_cooldown_seconds, 30),
				COALESCE(ts.updated_at, NOW())
			FROM tenants t
			LEFT JOIN tenant_settings ts ON ts.tenant_id = t.id
			WHERE t.id = $1
		`, tenantID).Scan(
			&item.TenantName, &item.TenantSlug, &item.TenantStatus,
			&item.Environment, &item.DefaultProfile, &item.AllowedResidencies,
			&item.AuditRetentionDays, &item.DefaultKeyExpiryDays, &item.RequireKeyExpiry,
			&item.EnforceHMACAllKeys, &item.TenantAllowedCIDRs, &item.TenantRateLimitRPM,
			&item.CaptureSanitizedPayloads, &item.MaxBodyBytes, &item.RequestTimeoutMS,
			&item.GuardrailsTimeoutMS, &item.OPATimeoutMS,
			&item.AllowBufferedStreaming, &item.CBFailureThreshold, &item.CBCooldownSeconds,
			&item.UpdatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	item.AllowedResidencies = nonNilSlice(item.AllowedResidencies)
	item.TenantAllowedCIDRs = nonNilSlice(item.TenantAllowedCIDRs)
	return item, err
}

func (s *PostgresStore) UpdateTenantSettings(ctx context.Context, tenantID uuid.UUID, settings TenantSettingsItem, actorID string) (*TenantSettingsItem, error) {
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if name := strings.TrimSpace(settings.TenantName); name != "" {
			if _, err := tx.Exec(ctx, `UPDATE tenants SET name = $2 WHERE id = $1`, tenantID, name); err != nil {
				return err
			}
		}
		residencies := nonNilSlice(settings.AllowedResidencies)
		cidrs := nonNilSlice(settings.TenantAllowedCIDRs)
		if _, err := tx.Exec(ctx, `
			INSERT INTO tenant_settings (
				tenant_id, environment, default_profile, allowed_residencies,
				audit_retention_days, default_key_expiry_days, require_key_expiry,
				enforce_hmac_all_keys, tenant_allowed_cidrs, tenant_rate_limit_rpm,
				capture_sanitized_payloads, max_body_bytes, request_timeout_ms, guardrails_timeout_ms, opa_timeout_ms,
				allow_buffered_streaming, cb_failure_threshold, cb_cooldown_seconds, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, NOW())
			ON CONFLICT (tenant_id) DO UPDATE SET
				environment = EXCLUDED.environment,
				default_profile = EXCLUDED.default_profile,
				allowed_residencies = EXCLUDED.allowed_residencies,
				audit_retention_days = EXCLUDED.audit_retention_days,
				default_key_expiry_days = EXCLUDED.default_key_expiry_days,
				require_key_expiry = EXCLUDED.require_key_expiry,
				enforce_hmac_all_keys = EXCLUDED.enforce_hmac_all_keys,
				tenant_allowed_cidrs = EXCLUDED.tenant_allowed_cidrs,
				tenant_rate_limit_rpm = EXCLUDED.tenant_rate_limit_rpm,
				capture_sanitized_payloads = EXCLUDED.capture_sanitized_payloads,
				max_body_bytes = EXCLUDED.max_body_bytes,
				request_timeout_ms = EXCLUDED.request_timeout_ms,
				guardrails_timeout_ms = EXCLUDED.guardrails_timeout_ms,
				opa_timeout_ms = EXCLUDED.opa_timeout_ms,
				allow_buffered_streaming = EXCLUDED.allow_buffered_streaming,
				cb_failure_threshold = EXCLUDED.cb_failure_threshold,
				cb_cooldown_seconds = EXCLUDED.cb_cooldown_seconds,
				updated_at = NOW()
		`, tenantID,
			settings.Environment, settings.DefaultProfile, residencies,
			settings.AuditRetentionDays, settings.DefaultKeyExpiryDays, settings.RequireKeyExpiry,
			settings.EnforceHMACAllKeys, cidrs, settings.TenantRateLimitRPM,
			settings.CaptureSanitizedPayloads, settings.MaxBodyBytes, settings.RequestTimeoutMS,
			settings.GuardrailsTimeoutMS, settings.OPATimeoutMS,
			settings.AllowBufferedStreaming, settings.CBFailureThreshold, settings.CBCooldownSeconds,
		); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'tenant.settings.update', $4, 'recorded')
		`, tenantID, "evt_set_"+uuid.NewString(), actorID, fmt.Sprintf("env=%s,profile=%s,hmac_all=%t,rpm=%d,stream=%t", settings.Environment, settings.DefaultProfile, settings.EnforceHMACAllKeys, settings.TenantRateLimitRPM, settings.AllowBufferedStreaming))
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetTenantSettings(ctx, tenantID)
}

func (s *PostgresStore) UpdateApplication(ctx context.Context, tenantID, appID uuid.UUID, name, status, profileName string, monthlyBudgetUSD float64, budgetAction, actorID string) (*Application, error) {
	if budgetAction != "block" {
		budgetAction = "warn"
	}
	var app Application
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE applications
			SET name = $3, status = $4, monthly_budget_usd = $5, budget_action = $6, updated_at = NOW()
			WHERE tenant_id = $1 AND id = $2
			RETURNING id, tenant_id, slug, name, status, monthly_budget_usd::float8, budget_action, created_at
		`, tenantID, appID, name, status, monthlyBudgetUSD, budgetAction).Scan(
			&app.ID, &app.TenantID, &app.Slug, &app.Name, &app.Status, &app.MonthlyBudgetUSD, &app.BudgetAction, &app.CreatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if profileName != "" {
			var profileID uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT id FROM security_profiles WHERE tenant_id = $1 AND name = $2`, tenantID, profileName).Scan(&profileID); err != nil {
				return ErrNotFound
			}
			if _, err := tx.Exec(ctx, `
				UPDATE policy_bindings SET profile_id = $3
				WHERE tenant_id = $1 AND app_id = $2 AND status = 'active'
			`, tenantID, appID, profileID); err != nil {
				return err
			}
			app.ProfileName = profileName
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'application.updated', $4, 'recorded')
		`, tenantID, "evt_appu_"+uuid.NewString(), actorID, fmt.Sprintf("app:%s(%s)", app.Slug, status))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &app, nil
}

func (s *PostgresStore) ListProviders(ctx context.Context, tenantID uuid.UUID) ([]ProviderItem, error) {
	items := []ProviderItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT
				id, slug, provider_type, base_url, secret_ref,
				auth_type, auth_header, api_version, extra_headers_json,
				(secret_ciphertext <> ''), secret_last4, residency, status, created_at
			FROM providers
			WHERE tenant_id = $1
			ORDER BY slug ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p ProviderItem
			var extraRaw []byte
			if err := rows.Scan(
				&p.ID, &p.Slug, &p.ProviderType, &p.BaseURL, &p.SecretRef,
				&p.AuthType, &p.AuthHeader, &p.APIVersion, &extraRaw,
				&p.HasStoredSecret, &p.SecretLast4, &p.Residency, &p.Status, &p.CreatedAt,
			); err != nil {
				return err
			}
			p.ExtraHeaders = map[string]string{}
			if len(extraRaw) > 0 {
				_ = json.Unmarshal(extraRaw, &p.ExtraHeaders)
			}
			items = append(items, p)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) CreateProvider(ctx context.Context, tenantID uuid.UUID, in ProviderUpsertInput, actorID string) (*ProviderItem, error) {
	var p ProviderItem
	extraBytes, _ := json.Marshal(nonNilHeaders(in.ExtraHeaders))
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var extraRaw []byte
		if err := tx.QueryRow(ctx, `
			INSERT INTO providers (
				tenant_id, slug, provider_type, base_url, secret_ref,
				auth_type, auth_header, api_version, extra_headers_json,
				secret_ciphertext, secret_last4, residency, status
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12, 'active')
			RETURNING
				id, slug, provider_type, base_url, secret_ref,
				auth_type, auth_header, api_version, extra_headers_json,
				(secret_ciphertext <> ''), secret_last4, residency, status, created_at
		`,
			tenantID, in.Slug, in.ProviderType, in.BaseURL, in.SecretRef,
			in.AuthType, in.AuthHeader, in.APIVersion, string(extraBytes),
			in.SecretCiphertext, in.SecretLast4, in.Residency,
		).Scan(
			&p.ID, &p.Slug, &p.ProviderType, &p.BaseURL, &p.SecretRef,
			&p.AuthType, &p.AuthHeader, &p.APIVersion, &extraRaw,
			&p.HasStoredSecret, &p.SecretLast4, &p.Residency, &p.Status, &p.CreatedAt,
		); err != nil {
			return err
		}
		p.ExtraHeaders = map[string]string{}
		if len(extraRaw) > 0 {
			_ = json.Unmarshal(extraRaw, &p.ExtraHeaders)
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'provider.created', $4, 'recorded')
		`, tenantID, "evt_prv_"+uuid.NewString(), actorID, "provider:"+in.Slug)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *PostgresStore) UpdateProvider(ctx context.Context, tenantID, providerID uuid.UUID, in ProviderUpsertInput, actorID string) error {
	extraBytes, _ := json.Marshal(nonNilHeaders(in.ExtraHeaders))
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var slug string
		err := tx.QueryRow(ctx, `
			UPDATE providers
			SET
				provider_type = COALESCE(NULLIF($3, ''), provider_type),
				base_url = $4,
				secret_ref = $5,
				auth_type = COALESCE(NULLIF($6, ''), auth_type),
				auth_header = $7,
				api_version = $8,
				extra_headers_json = $9::jsonb,
				secret_ciphertext = CASE
					WHEN $10 THEN ''
					WHEN $11 <> '' THEN $11
					ELSE secret_ciphertext
				END,
				secret_last4 = CASE
					WHEN $10 THEN ''
					WHEN $11 <> '' THEN $12
					ELSE secret_last4
				END,
				residency = $13,
				status = $14
			WHERE tenant_id = $1 AND id = $2
			RETURNING slug
		`,
			tenantID, providerID, in.ProviderType, in.BaseURL, in.SecretRef,
			in.AuthType, in.AuthHeader, in.APIVersion, string(extraBytes),
			in.ClearSecret, in.SecretCiphertext, in.SecretLast4,
			in.Residency, in.Status,
		).Scan(&slug)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'provider.updated', $4, 'recorded')
		`, tenantID, "evt_prvu_"+uuid.NewString(), actorID, fmt.Sprintf("provider:%s(%s)", slug, in.Status))
		return err
	})
}

func (s *PostgresStore) GetProviderForTest(ctx context.Context, tenantID, providerID uuid.UUID) (*ProviderSecretRecord, error) {
	var rec ProviderSecretRecord
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var extraRaw []byte
		err := tx.QueryRow(ctx, `
			SELECT
				id, slug, provider_type, base_url, secret_ref,
				auth_type, auth_header, api_version, extra_headers_json,
				secret_ciphertext, secret_last4, residency, status, created_at
			FROM providers
			WHERE tenant_id = $1 AND id = $2
		`, tenantID, providerID).Scan(
			&rec.Provider.ID, &rec.Provider.Slug, &rec.Provider.ProviderType, &rec.Provider.BaseURL, &rec.Provider.SecretRef,
			&rec.Provider.AuthType, &rec.Provider.AuthHeader, &rec.Provider.APIVersion, &extraRaw,
			&rec.SecretCiphertext, &rec.Provider.SecretLast4, &rec.Provider.Residency, &rec.Provider.Status, &rec.Provider.CreatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rec.Provider.HasStoredSecret = rec.SecretCiphertext != ""
		rec.Provider.ExtraHeaders = map[string]string{}
		if len(extraRaw) > 0 {
			_ = json.Unmarshal(extraRaw, &rec.Provider.ExtraHeaders)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func nonNilHeaders(h map[string]string) map[string]string {
	if h == nil {
		return map[string]string{}
	}
	return h
}

func (s *PostgresStore) CreateModel(ctx context.Context, tenantID, providerID uuid.UUID, modelAlias, upstreamModel, residency, fallbackModelAlias string, inputCostPer1M, outputCostPer1M float64, actorID string) (*ModelRouteItem, error) {
	var item ModelRouteItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT slug, provider_type, secret_ref FROM providers WHERE tenant_id = $1 AND id = $2
		`, tenantID, providerID).Scan(&item.ProviderSlug, &item.ProviderType, &item.SecretRef); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO models (tenant_id, provider_id, model_alias, upstream_model, residency, fallback_model_alias, input_cost_per_1m, output_cost_per_1m, status)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active')
			RETURNING id, model_alias, upstream_model, residency, fallback_model_alias, input_cost_per_1m::float8, output_cost_per_1m::float8, status
		`, tenantID, providerID, modelAlias, upstreamModel, residency, fallbackModelAlias, inputCostPer1M, outputCostPer1M).Scan(
			&item.ModelID, &item.ModelAlias, &item.UpstreamModel, &item.Residency, &item.FallbackModelAlias, &item.InputCostPer1M, &item.OutputCostPer1M, &item.ModelStatus,
		); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'model.created', $4, 'recorded')
		`, tenantID, "evt_mdl_"+uuid.NewString(), actorID, "model:"+modelAlias)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *PostgresStore) UpdateModel(ctx context.Context, tenantID, modelID uuid.UUID, upstreamModel, residency, status, fallbackModelAlias string, inputCostPer1M, outputCostPer1M float64, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var alias string
		err := tx.QueryRow(ctx, `
			UPDATE models
			SET upstream_model = $3, residency = $4, status = $5, fallback_model_alias = $6,
			    input_cost_per_1m = $7, output_cost_per_1m = $8
			WHERE tenant_id = $1 AND id = $2
			RETURNING model_alias
		`, tenantID, modelID, upstreamModel, residency, status, fallbackModelAlias, inputCostPer1M, outputCostPer1M).Scan(&alias)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'model.updated', $4, 'recorded')
		`, tenantID, "evt_mdlu_"+uuid.NewString(), actorID, fmt.Sprintf("model:%s(%s)", alias, status))
		return err
	})
}

func (s *PostgresStore) ListModelRoutes(ctx context.Context, tenantID uuid.UUID) ([]AppRouteItem, error) {
	items := []AppRouteItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT mr.id, mr.app_id, a.slug, mr.model_id, m.model_alias, mr.route_policy, mr.priority, mr.residency, mr.status
			FROM model_routes mr
			JOIN applications a ON a.tenant_id = mr.tenant_id AND a.id = mr.app_id
			JOIN models m ON m.tenant_id = mr.tenant_id AND m.id = mr.model_id
			WHERE mr.tenant_id = $1
			ORDER BY a.slug ASC, mr.priority ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AppRouteItem
			if err := rows.Scan(&r.ID, &r.AppID, &r.AppSlug, &r.ModelID, &r.ModelAlias, &r.RoutePolicy, &r.Priority, &r.Residency, &r.Status); err != nil {
				return err
			}
			items = append(items, r)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) UpsertModelRoute(ctx context.Context, tenantID, appID, modelID uuid.UUID, routePolicy string, priority int, status, actorID string) (*AppRouteItem, error) {
	var r AppRouteItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var appSlug, modelAlias, residency string
		if err := tx.QueryRow(ctx, `SELECT slug FROM applications WHERE tenant_id = $1 AND id = $2`, tenantID, appID).Scan(&appSlug); err != nil {
			return ErrNotFound
		}
		if err := tx.QueryRow(ctx, `SELECT model_alias, residency FROM models WHERE tenant_id = $1 AND id = $2`, tenantID, modelID).Scan(&modelAlias, &residency); err != nil {
			return ErrNotFound
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO model_routes (tenant_id, app_id, model_id, route_policy, priority, residency, price_version, status)
			VALUES ($1, $2, $3, $4, $5, $6, 'v1', $7)
			ON CONFLICT (tenant_id, app_id, model_id) DO UPDATE SET
				route_policy = EXCLUDED.route_policy,
				priority = EXCLUDED.priority,
				status = EXCLUDED.status
			RETURNING id, app_id, model_id, route_policy, priority, residency, status
		`, tenantID, appID, modelID, routePolicy, priority, residency, status).Scan(
			&r.ID, &r.AppID, &r.ModelID, &r.RoutePolicy, &r.Priority, &r.Residency, &r.Status,
		); err != nil {
			return err
		}
		r.AppSlug = appSlug
		r.ModelAlias = modelAlias

		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'route.upserted', $4, 'recorded')
		`, tenantID, "evt_rte_"+uuid.NewString(), actorID, fmt.Sprintf("%s->%s(%s)", appSlug, modelAlias, status))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *PostgresStore) UpdateModelRoute(ctx context.Context, tenantID, routeID uuid.UUID, routePolicy string, priority int, status, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			UPDATE model_routes
			SET route_policy = $3, priority = $4, status = $5
			WHERE tenant_id = $1 AND id = $2
			RETURNING id
		`, tenantID, routeID, routePolicy, priority, status).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'route.updated', $4, 'recorded')
		`, tenantID, "evt_rteu_"+uuid.NewString(), actorID, fmt.Sprintf("route:%s(%s)", routeID.String(), status))
		return err
	})
}

func (s *PostgresStore) UpdateSecurityProfile(ctx context.Context, tenantID, profileID uuid.UUID, strictBuffer bool, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `
			UPDATE security_profiles SET strict_buffer = $3 WHERE tenant_id = $1 AND id = $2 RETURNING name
		`, tenantID, profileID, strictBuffer).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'security_profile.updated', $4, 'recorded')
		`, tenantID, "evt_prof_"+uuid.NewString(), actorID, fmt.Sprintf("profile:%s(strict=%t)", name, strictBuffer))
		return err
	})
}

func (s *PostgresStore) UpdateScanner(ctx context.Context, tenantID, scannerRowID uuid.UUID, threshold float64, required bool, timeoutMS int, enabled bool, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var scannerID string
		err := tx.QueryRow(ctx, `
			UPDATE scanners
			SET threshold = $3, required = $4, timeout_ms = $5, enabled = $6
			WHERE tenant_id = $1 AND id = $2
			RETURNING scanner_id
		`, tenantID, scannerRowID, threshold, required, timeoutMS, enabled).Scan(&scannerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'scanner.updated', $4, 'recorded')
		`, tenantID, "evt_scn_"+uuid.NewString(), actorID, fmt.Sprintf("scanner:%s(enabled=%t,required=%t)", scannerID, enabled, required))
		return err
	})
}

func (s *PostgresStore) ActivatePolicyVersion(ctx context.Context, tenantID, versionID uuid.UUID, actorID string) (*PolicyVersionItem, error) {
	var out PolicyVersionItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var policyID uuid.UUID
		if err := tx.QueryRow(ctx, `
			SELECT policy_id FROM policy_versions WHERE tenant_id = $1 AND id = $2
		`, tenantID, versionID).Scan(&policyID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		if _, err := tx.Exec(ctx, `
			UPDATE policy_versions SET status = 'rolled_back'
			WHERE tenant_id = $1 AND policy_id = $2 AND status = 'active' AND id <> $3
		`, tenantID, policyID, versionID); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `
			UPDATE policy_versions SET status = 'active'
			WHERE tenant_id = $1 AND id = $2
			RETURNING id, policy_id, version, digest, status, author_sub, approver_sub, effective_at, expires_at, created_at
		`, tenantID, versionID).Scan(
			&out.ID, &out.PolicyID, &out.Version, &out.Digest, &out.Status,
			&out.AuthorSub, &out.ApproverSub, &out.EffectiveAt, &out.ExpiresAt, &out.CreatedAt,
		); err != nil {
			return err
		}

		_ = tx.QueryRow(ctx, `SELECT slug, name FROM policies WHERE tenant_id = $1 AND id = $2`, tenantID, policyID).Scan(&out.PolicySlug, &out.PolicyName)

		if _, err := tx.Exec(ctx, `
			INSERT INTO policy_bindings (tenant_id, app_id, policy_version_id, profile_id, status)
			SELECT $1, a.id, $2, sp.id, 'active'
			FROM applications a
			CROSS JOIN LATERAL (
				SELECT id FROM security_profiles WHERE tenant_id = $1 AND name = 'standard' LIMIT 1
			) sp
			WHERE a.tenant_id = $1
			ON CONFLICT (tenant_id, app_id, policy_version_id) DO UPDATE SET status = 'active'
		`, tenantID, versionID); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'policy.activated', $4, 'recorded')
		`, tenantID, "evt_pola_"+uuid.NewString(), actorID, fmt.Sprintf("%s@%s", out.PolicySlug, out.Version))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) ListCustomRules(ctx context.Context, tenantID uuid.UUID) ([]CustomGuardrailRuleItem, error) {
	items := []CustomGuardrailRuleItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, profile_name, name, direction, match_type, pattern, category, action, severity, enabled, created_at
			FROM custom_guardrail_rules
			WHERE tenant_id = $1
			ORDER BY created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r CustomGuardrailRuleItem
			if err := rows.Scan(
				&r.ID, &r.ProfileName, &r.Name, &r.Direction, &r.MatchType,
				&r.Pattern, &r.Category, &r.Action, &r.Severity, &r.Enabled, &r.CreatedAt,
			); err != nil {
				return err
			}
			items = append(items, r)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) CreateCustomRule(ctx context.Context, tenantID uuid.UUID, rule CustomGuardrailRuleItem, actorID string) (*CustomGuardrailRuleItem, error) {
	var out CustomGuardrailRuleItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO custom_guardrail_rules (
				tenant_id, profile_name, name, direction, match_type, pattern, category, action, severity, enabled
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id, profile_name, name, direction, match_type, pattern, category, action, severity, enabled, created_at
		`,
			tenantID, rule.ProfileName, rule.Name, rule.Direction, rule.MatchType,
			rule.Pattern, rule.Category, rule.Action, rule.Severity, rule.Enabled,
		).Scan(
			&out.ID, &out.ProfileName, &out.Name, &out.Direction, &out.MatchType,
			&out.Pattern, &out.Category, &out.Action, &out.Severity, &out.Enabled, &out.CreatedAt,
		); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'custom_rule.created', $4, 'recorded')
		`, tenantID, "evt_cru_"+uuid.NewString(), actorID, "rule:"+out.Name)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) UpdateCustomRule(ctx context.Context, tenantID, ruleID uuid.UUID, rule CustomGuardrailRuleItem, actorID string) (*CustomGuardrailRuleItem, error) {
	var out CustomGuardrailRuleItem
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE custom_guardrail_rules
			SET
				profile_name = $3,
				name = $4,
				direction = $5,
				match_type = $6,
				pattern = $7,
				category = $8,
				action = $9,
				severity = $10,
				enabled = $11
			WHERE tenant_id = $1 AND id = $2
			RETURNING id, profile_name, name, direction, match_type, pattern, category, action, severity, enabled, created_at
		`,
			tenantID, ruleID, rule.ProfileName, rule.Name, rule.Direction, rule.MatchType,
			rule.Pattern, rule.Category, rule.Action, rule.Severity, rule.Enabled,
		).Scan(
			&out.ID, &out.ProfileName, &out.Name, &out.Direction, &out.MatchType,
			&out.Pattern, &out.Category, &out.Action, &out.Severity, &out.Enabled, &out.CreatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'custom_rule.updated', $4, 'recorded')
		`, tenantID, "evt_cruu_"+uuid.NewString(), actorID, fmt.Sprintf("rule:%s(enabled=%t)", out.Name, out.Enabled))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) DeleteCustomRule(ctx context.Context, tenantID, ruleID uuid.UUID, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `
			DELETE FROM custom_guardrail_rules
			WHERE tenant_id = $1 AND id = $2
			RETURNING name
		`, tenantID, ruleID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'custom_rule.deleted', $4, 'recorded')
		`, tenantID, "evt_crud_"+uuid.NewString(), actorID, "rule:"+name)
		return err
	})
}
