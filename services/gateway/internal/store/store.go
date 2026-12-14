package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrNotFound = errors.New("record not found")

type APIKeyRecord struct {
	KeyID                uuid.UUID
	TenantID             uuid.UUID
	AppID                uuid.UUID
	Roles                []string
	ExpiresAt            *time.Time
	RevokedAt            *time.Time
	TenantStatus         string
	AppStatus            string
	AppSlug              string
	Name                 string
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

type AuthorizedModel struct {
	ModelID       uuid.UUID
	ModelAlias    string
	UpstreamModel string
	Residency     string
	ProviderSlug  string
	RoutePolicy   string
	Priority      int
}

type ModelRoute struct {
	ModelID                  uuid.UUID
	ModelAlias               string
	UpstreamModel            string
	Residency                string
	ProviderID               uuid.UUID
	ProviderSlug             string
	ProviderType             string
	ProviderBaseURL          string
	ProviderAuthType         string
	ProviderAuthHeader       string
	ProviderAPIVersion       string
	ProviderExtraHeaders     map[string]string
	ProviderSecretCiphertext string
	ProviderSecretRef        string
	RoutePolicy              string
	PriceVersion             string
	FallbackModelAlias       string
	InputCostPer1M           float64
	OutputCostPer1M          float64
}

type PolicyBinding struct {
	PolicyVersion string
	ProfileName   string
	StrictBuffer  bool
}

type SecurityEventRecord struct {
	Direction      string
	Category       string
	Severity       string
	Action         string
	ScannerID      string
	ScannerVersion string
	DecisionID     string
}

type TenantSettings struct {
	CaptureSanitizedPayloads bool
	MaxBodyBytes             int64
	RequestTimeoutMS         int
	GuardrailsTimeoutMS      int
	OPATimeoutMS             int
	AllowBufferedStreaming   bool
	CBFailureThreshold       int
	CBCooldownSeconds        int
	EnforceHMACAllKeys       bool
	TenantAllowedCIDRs       []string
	TenantRateLimitRPM       int
}

type ScannerConfig struct {
	ScannerID string
	Version   string
	Threshold float64
	Required  bool
	TimeoutMS int
	Enabled   bool
}

type CustomGuardrailRule struct {
	ID        string
	Name      string
	Direction string
	MatchType string
	Pattern   string
	Category  string
	Action    string
	Severity  string
}

type TraceStep struct {
	Step       string `json:"step"`
	Status     string `json:"status"`
	DurationMS int    `json:"duration_ms"`
	Detail     string `json:"detail"`
}

type RequestTraceRecord struct {
	InputGuardrailsMS    int
	OPAInputMS           int
	ProviderMS           int
	OutputGuardrailsMS   int
	OPAOutputMS          int
	InputDecision        string
	OutputDecision       string
	ProviderSlug         string
	UpstreamModel        string
	ProviderHTTPStatus   int
	ProviderRequestJSON  []byte
	ProviderResponseJSON []byte
	ErrorCode            string
	ErrorMessage         string
	Timeline             []TraceStep
}

type ProviderAttemptRecord struct {
	ProviderID uuid.UUID
	AttemptNo  int
	Status     string
	LatencyMS  int
}

type InferenceAuditRecord struct {
	TenantID         uuid.UUID
	AppID            uuid.UUID
	APIKeyID         *uuid.UUID
	AppSlug          string
	RequestID        string
	ModelAlias       string
	PolicyVersion    string
	Status           string
	HTTPStatus       int
	DurationMS       int
	DecisionID       string
	Decision         string
	MandatoryOK      bool
	ProviderCalled   bool
	ProviderID       uuid.UUID
	AttemptStatus    string
	ProviderLatency  int
	Attempts         []ProviderAttemptRecord
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
	EstimatedCost    float64
	ActualCost       float64
	SecurityEvents   []SecurityEventRecord
	Trace            *RequestTraceRecord
}

// Store abstracts persistence operations with strict tenant RLS isolation.
type Store interface {
	Ping(ctx context.Context) error
	ResolveAPIKey(ctx context.Context, keyHash string) (*APIKeyRecord, error)
	ListAuthorizedModels(ctx context.Context, tenantID, appID uuid.UUID) ([]AuthorizedModel, error)
	ResolveModelRoute(ctx context.Context, tenantID, appID uuid.UUID, modelAlias string) (*ModelRoute, error)
	GetActivePolicyBinding(ctx context.Context, tenantID, appID uuid.UUID) (*PolicyBinding, error)
	GetTenantSettings(ctx context.Context, tenantID uuid.UUID) (*TenantSettings, error)
	GetProfileScanners(ctx context.Context, tenantID uuid.UUID, profileName string) ([]ScannerConfig, error)
	GetActiveCustomRules(ctx context.Context, tenantID uuid.UUID, profileName string) ([]CustomGuardrailRule, error)
	GetKeyDailyTokens(ctx context.Context, tenantID, keyID uuid.UUID) (int64, error)
	GetAppMonthlySpendUSD(ctx context.Context, tenantID, appID uuid.UUID) (float64, error)
	EnqueueOutboxEvent(ctx context.Context, tenantID uuid.UUID, topic string, payload map[string]any) error
	RecordInferenceAudit(ctx context.Context, rec InferenceAuditRecord) error
}

type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *PostgresStore) ResolveAPIKey(ctx context.Context, keyHash string) (*APIKeyRecord, error) {
	const q = `
		SELECT
			key_id, tenant_id, app_id, roles, expires_at, revoked_at,
			tenant_status, app_status, app_slug,
			key_name, rate_limit_rpm, rate_limit_tpm, daily_token_quota,
			allowed_cidrs, allowed_models, require_hmac_signature, hmac_secret_ciphertext,
			monthly_budget_usd, budget_action
		FROM resolve_api_key_by_hash($1)
	`
	var rec APIKeyRecord
	err := s.pool.QueryRow(ctx, q, keyHash).Scan(
		&rec.KeyID,
		&rec.TenantID,
		&rec.AppID,
		&rec.Roles,
		&rec.ExpiresAt,
		&rec.RevokedAt,
		&rec.TenantStatus,
		&rec.AppStatus,
		&rec.AppSlug,
		&rec.Name,
		&rec.RateLimitRPM,
		&rec.RateLimitTPM,
		&rec.DailyTokenQuota,
		&rec.AllowedCIDRs,
		&rec.AllowedModels,
		&rec.RequireHMACSignature,
		&rec.HMACSecretCiphertext,
		&rec.MonthlyBudgetUSD,
		&rec.BudgetAction,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("resolve api key: %w", err)
	}
	return &rec, nil
}

func (s *PostgresStore) withTenantTx(ctx context.Context, tenantID uuid.UUID, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant_id', $1, true)`, tenantID.String()); err != nil {
		return fmt.Errorf("set tenant rls context: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

func (s *PostgresStore) ListAuthorizedModels(ctx context.Context, tenantID, appID uuid.UUID) ([]AuthorizedModel, error) {
	const q = `
		SELECT
			m.id, m.model_alias, m.upstream_model, m.residency,
			p.slug, mr.route_policy, mr.priority
		FROM model_routes mr
		JOIN models m ON m.tenant_id = mr.tenant_id AND m.id = mr.model_id
		JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
		WHERE mr.tenant_id = $1
		  AND mr.app_id = $2
		  AND mr.status = 'active'
		  AND m.status = 'active'
		  AND p.status = 'active'
		ORDER BY mr.priority ASC, m.model_alias ASC
	`
	var models []AuthorizedModel
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, q, tenantID, appID)
		if err != nil {
			return fmt.Errorf("query authorized models: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			var m AuthorizedModel
			if err := rows.Scan(
				&m.ModelID,
				&m.ModelAlias,
				&m.UpstreamModel,
				&m.Residency,
				&m.ProviderSlug,
				&m.RoutePolicy,
				&m.Priority,
			); err != nil {
				return fmt.Errorf("scan authorized model: %w", err)
			}
			models = append(models, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return models, nil
}

func (s *PostgresStore) ResolveModelRoute(ctx context.Context, tenantID, appID uuid.UUID, modelAlias string) (*ModelRoute, error) {
	const q = `
		SELECT
			m.id, m.model_alias, m.upstream_model, m.residency,
			p.id, p.slug, p.provider_type, p.base_url,
			p.auth_type, p.auth_header, p.api_version, p.extra_headers_json,
			p.secret_ciphertext, p.secret_ref,
			mr.route_policy, mr.price_version, COALESCE(m.fallback_model_alias, ''),
			m.input_cost_per_1m::float8, m.output_cost_per_1m::float8
		FROM model_routes mr
		JOIN models m ON m.tenant_id = mr.tenant_id AND m.id = mr.model_id
		JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
		WHERE mr.tenant_id = $1
		  AND mr.app_id = $2
		  AND m.model_alias = $3
		  AND mr.status = 'active'
		  AND m.status = 'active'
		  AND p.status = 'active'
		LIMIT 1
	`
	var route ModelRoute
	var extraHeadersRaw []byte
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, q, tenantID, appID, modelAlias).Scan(
			&route.ModelID,
			&route.ModelAlias,
			&route.UpstreamModel,
			&route.Residency,
			&route.ProviderID,
			&route.ProviderSlug,
			&route.ProviderType,
			&route.ProviderBaseURL,
			&route.ProviderAuthType,
			&route.ProviderAuthHeader,
			&route.ProviderAPIVersion,
			&extraHeadersRaw,
			&route.ProviderSecretCiphertext,
			&route.ProviderSecretRef,
			&route.RoutePolicy,
			&route.PriceVersion,
			&route.FallbackModelAlias,
			&route.InputCostPer1M,
			&route.OutputCostPer1M,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("resolve model route: %w", err)
		}
		if len(extraHeadersRaw) > 0 {
			_ = json.Unmarshal(extraHeadersRaw, &route.ProviderExtraHeaders)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &route, nil
}

func (s *PostgresStore) GetActivePolicyBinding(ctx context.Context, tenantID, appID uuid.UUID) (*PolicyBinding, error) {
	const q = `
		SELECT pv.version, sp.name, sp.strict_buffer
		FROM policy_bindings pb
		JOIN policy_versions pv ON pv.tenant_id = pb.tenant_id AND pv.id = pb.policy_version_id
		JOIN security_profiles sp ON sp.tenant_id = pb.tenant_id AND sp.id = pb.profile_id
		WHERE pb.tenant_id = $1
		  AND pb.app_id = $2
		  AND pb.status = 'active'
		  AND pv.status = 'active'
		  AND pv.effective_at <= NOW()
		  AND (pv.expires_at IS NULL OR pv.expires_at > NOW())
		ORDER BY pv.effective_at DESC
		LIMIT 1
	`
	var binding PolicyBinding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, q, tenantID, appID).Scan(
			&binding.PolicyVersion,
			&binding.ProfileName,
			&binding.StrictBuffer,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("get active policy binding: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &binding, nil
}

func (s *PostgresStore) GetTenantSettings(ctx context.Context, tenantID uuid.UUID) (*TenantSettings, error) {
	settings := &TenantSettings{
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
		var maxBytes int
		err := tx.QueryRow(ctx, `
			SELECT capture_sanitized_payloads, max_body_bytes, request_timeout_ms, guardrails_timeout_ms, opa_timeout_ms,
			       allow_buffered_streaming, cb_failure_threshold, cb_cooldown_seconds,
			       COALESCE(enforce_hmac_all_keys, FALSE), COALESCE(tenant_allowed_cidrs, '{}'), COALESCE(tenant_rate_limit_rpm, 0)
			FROM tenant_settings
			WHERE tenant_id = $1
		`, tenantID).Scan(
			&settings.CaptureSanitizedPayloads,
			&maxBytes,
			&settings.RequestTimeoutMS,
			&settings.GuardrailsTimeoutMS,
			&settings.OPATimeoutMS,
			&settings.AllowBufferedStreaming,
			&settings.CBFailureThreshold,
			&settings.CBCooldownSeconds,
			&settings.EnforceHMACAllKeys,
			&settings.TenantAllowedCIDRs,
			&settings.TenantRateLimitRPM,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get tenant settings: %w", err)
		}
		settings.MaxBodyBytes = int64(maxBytes)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return settings, nil
}

func (s *PostgresStore) GetProfileScanners(ctx context.Context, tenantID uuid.UUID, profileName string) ([]ScannerConfig, error) {
	var scanners []ScannerConfig
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT sc.scanner_id, sc.version, sc.threshold::float8, sc.required, sc.timeout_ms, sc.enabled
			FROM scanners sc
			JOIN security_profiles sp ON sp.tenant_id = sc.tenant_id AND sp.id = sc.profile_id
			WHERE sc.tenant_id = $1 AND sp.name = $2
			ORDER BY sc.scanner_id ASC
		`, tenantID, profileName)
		if err != nil {
			return fmt.Errorf("query profile scanners: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var sc ScannerConfig
			if err := rows.Scan(&sc.ScannerID, &sc.Version, &sc.Threshold, &sc.Required, &sc.TimeoutMS, &sc.Enabled); err != nil {
				return fmt.Errorf("scan scanner config: %w", err)
			}
			scanners = append(scanners, sc)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return scanners, nil
}

func (s *PostgresStore) GetActiveCustomRules(ctx context.Context, tenantID uuid.UUID, profileName string) ([]CustomGuardrailRule, error) {
	var rules []CustomGuardrailRule
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, name, direction, match_type, pattern, category, action, severity
			FROM custom_guardrail_rules
			WHERE tenant_id = $1
			  AND enabled = TRUE
			  AND profile_name IN ($2, 'all')
			ORDER BY created_at ASC
		`, tenantID, profileName)
		if err != nil {
			return fmt.Errorf("query custom guardrail rules: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var r CustomGuardrailRule
			if err := rows.Scan(&r.ID, &r.Name, &r.Direction, &r.MatchType, &r.Pattern, &r.Category, &r.Action, &r.Severity); err != nil {
				return fmt.Errorf("scan custom rule: %w", err)
			}
			rules = append(rules, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return rules, nil
}

func (s *PostgresStore) GetKeyDailyTokens(ctx context.Context, tenantID, keyID uuid.UUID) (int64, error) {
	var used int64
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COALESCE(SUM(ur.total_tokens), 0)::bigint
			FROM usage_records ur
			JOIN request_attempts ra ON ra.tenant_id = ur.tenant_id AND ra.id = ur.attempt_id
			JOIN ai_requests ar ON ar.tenant_id = ra.tenant_id AND ar.id = ra.ai_request_id
			WHERE ar.tenant_id = $1
			  AND ar.api_key_id = $2
			  AND ar.created_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC')
		`, tenantID, keyID).Scan(&used)
	})
	return used, err
}

func (s *PostgresStore) GetAppMonthlySpendUSD(ctx context.Context, tenantID, appID uuid.UUID) (float64, error) {
	var spent float64
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COALESCE(SUM(actual_cost), 0)::float8
			FROM usage_records
			WHERE tenant_id = $1
			  AND app_id = $2
			  AND created_at >= date_trunc('month', NOW() AT TIME ZONE 'UTC')
		`, tenantID, appID).Scan(&spent)
	})
	return spent, err
}

func (s *PostgresStore) EnqueueOutboxEvent(ctx context.Context, tenantID uuid.UUID, topic string, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO outbox (tenant_id, topic, payload_json, status)
			VALUES ($1, $2, $3::jsonb, 'pending')
		`, tenantID, topic, string(raw))
		return err
	})
}

func (s *PostgresStore) RecordInferenceAudit(ctx context.Context, rec InferenceAuditRecord) error {
	return s.withTenantTx(ctx, rec.TenantID, func(tx pgx.Tx) error {
		var aiRequestID uuid.UUID
		err := tx.QueryRow(ctx, `
			INSERT INTO ai_requests (
				tenant_id, app_id, api_key_id, request_id, model_alias, policy_version, status, http_status, duration_ms
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id
		`,
			rec.TenantID, rec.AppID, rec.APIKeyID, rec.RequestID, rec.ModelAlias, rec.PolicyVersion,
			rec.Status, rec.HTTPStatus, rec.DurationMS,
		).Scan(&aiRequestID)
		if err != nil {
			return fmt.Errorf("insert ai_requests: %w", err)
		}

		if rec.Decision != "" {
			if _, err := tx.Exec(ctx, `
				INSERT INTO policy_decisions (
					tenant_id, ai_request_id, decision_id, policy_version, decision, mandatory_ok
				) VALUES ($1, $2, $3, $4, $5, $6)
			`,
				rec.TenantID, aiRequestID, rec.DecisionID, rec.PolicyVersion, rec.Decision, rec.MandatoryOK,
			); err != nil {
				return fmt.Errorf("insert policy_decisions: %w", err)
			}
		}

		for _, ev := range rec.SecurityEvents {
			if _, err := tx.Exec(ctx, `
				INSERT INTO security_events (
					tenant_id, ai_request_id, direction, category, severity, action, scanner_id, scanner_version, decision_id
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			`,
				rec.TenantID, aiRequestID, ev.Direction, ev.Category, ev.Severity, ev.Action, ev.ScannerID, ev.ScannerVersion, ev.DecisionID,
			); err != nil {
				return fmt.Errorf("insert security_events: %w", err)
			}
		}

		if len(rec.Attempts) > 0 {
			var usageAttemptID uuid.UUID
			for idx, att := range rec.Attempts {
				if att.ProviderID == uuid.Nil {
					continue
				}
				attNo := att.AttemptNo
				if attNo <= 0 {
					attNo = idx + 1
				}
				var attemptID uuid.UUID
				err := tx.QueryRow(ctx, `
					INSERT INTO request_attempts (
						tenant_id, ai_request_id, provider_id, attempt_no, status, latency_ms
					) VALUES ($1, $2, $3, $4, $5, $6)
					RETURNING id
				`,
					rec.TenantID, aiRequestID, att.ProviderID, attNo, att.Status, att.LatencyMS,
				).Scan(&attemptID)
				if err != nil {
					return fmt.Errorf("insert request_attempts: %w", err)
				}
				if att.Status == "ok" || usageAttemptID == uuid.Nil {
					usageAttemptID = attemptID
				}
			}
			if usageAttemptID != uuid.Nil {
				if _, err := tx.Exec(ctx, `
					INSERT INTO usage_records (
						tenant_id, app_id, attempt_id, prompt_tokens, completion_tokens, total_tokens, currency, estimated_cost, actual_cost
					) VALUES ($1, $2, $3, $4, $5, $6, 'USD', $7, $8)
				`,
					rec.TenantID, rec.AppID, usageAttemptID, rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens, rec.EstimatedCost, rec.ActualCost,
				); err != nil {
					return fmt.Errorf("insert usage_records: %w", err)
				}
			}
		} else if rec.ProviderCalled && rec.ProviderID != uuid.Nil {
			var attemptID uuid.UUID
			err := tx.QueryRow(ctx, `
				INSERT INTO request_attempts (
					tenant_id, ai_request_id, provider_id, attempt_no, status, latency_ms
				) VALUES ($1, $2, $3, 1, $4, $5)
				RETURNING id
			`,
				rec.TenantID, aiRequestID, rec.ProviderID, rec.AttemptStatus, rec.ProviderLatency,
			).Scan(&attemptID)
			if err != nil {
				return fmt.Errorf("insert request_attempts: %w", err)
			}

			if _, err := tx.Exec(ctx, `
				INSERT INTO usage_records (
					tenant_id, app_id, attempt_id, prompt_tokens, completion_tokens, total_tokens, currency, estimated_cost, actual_cost
				) VALUES ($1, $2, $3, $4, $5, $6, 'USD', $7, $8)
			`,
				rec.TenantID, rec.AppID, attemptID, rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens, rec.EstimatedCost, rec.ActualCost,
			); err != nil {
				return fmt.Errorf("insert usage_records: %w", err)
			}
		}

		if rec.Trace != nil {
			timelineBytes, err := json.Marshal(rec.Trace.Timeline)
			if err != nil {
				timelineBytes = []byte("[]")
			}
			var reqJSON, respJSON any
			if len(rec.Trace.ProviderRequestJSON) > 0 {
				reqJSON = string(rec.Trace.ProviderRequestJSON)
			}
			if len(rec.Trace.ProviderResponseJSON) > 0 {
				respJSON = string(rec.Trace.ProviderResponseJSON)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO request_traces (
					tenant_id, ai_request_id,
					input_guardrails_ms, opa_input_ms, provider_ms, output_guardrails_ms, opa_output_ms,
					input_decision, output_decision, provider_slug, upstream_model, provider_http_status,
					provider_request_json, provider_response_json, error_code, error_message, timeline_json
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14::jsonb, $15, $16, $17::jsonb)
			`,
				rec.TenantID, aiRequestID,
				rec.Trace.InputGuardrailsMS, rec.Trace.OPAInputMS, rec.Trace.ProviderMS, rec.Trace.OutputGuardrailsMS, rec.Trace.OPAOutputMS,
				rec.Trace.InputDecision, rec.Trace.OutputDecision, rec.Trace.ProviderSlug, rec.Trace.UpstreamModel, rec.Trace.ProviderHTTPStatus,
				reqJSON, respJSON, rec.Trace.ErrorCode, rec.Trace.ErrorMessage, string(timelineBytes),
			); err != nil {
				return fmt.Errorf("insert request_traces: %w", err)
			}
		}

		eventID := "evt_" + rec.RequestID
		target := fmt.Sprintf("model:%s", rec.ModelAlias)
		if _, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (
				tenant_id, event_id, actor_id, action, target, delivery_status
			) VALUES ($1, $2, $3, $4, $5, 'recorded')
		`,
			rec.TenantID, eventID, "app:"+rec.AppSlug, "chat.completion."+rec.Status, target,
		); err != nil {
			return fmt.Errorf("insert audit_logs: %w", err)
		}

		// Enqueue redacted security/SIEM outbox event when blocked, masked, or circuit open (ADR-004 metadata only)
		var outboxTopic string
		switch {
		case rec.Status == "circuit_open":
			outboxTopic = "circuit.open"
		case rec.Decision == "BLOCK":
			outboxTopic = "security.block"
		case rec.Decision == "MASK":
			outboxTopic = "security.mask"
		}
		if outboxTopic != "" {
			cats := make([]string, 0, len(rec.SecurityEvents))
			seenCat := make(map[string]struct{})
			for _, ev := range rec.SecurityEvents {
				if _, dup := seenCat[ev.Category]; !dup {
					seenCat[ev.Category] = struct{}{}
					cats = append(cats, ev.Category)
				}
			}
			outPayload, _ := json.Marshal(map[string]any{
				"event":       outboxTopic,
				"request_id":  rec.RequestID,
				"app_slug":    rec.AppSlug,
				"model_alias": rec.ModelAlias,
				"decision":    rec.Decision,
				"status":      rec.Status,
				"http_status": rec.HTTPStatus,
				"categories":  cats,
				"timestamp":   time.Now().UTC().Format(time.RFC3339),
			})
			_, _ = tx.Exec(ctx, `
				INSERT INTO outbox (tenant_id, topic, payload_json, status)
				VALUES ($1, $2, $3::jsonb, 'pending')
			`, rec.TenantID, outboxTopic, string(outPayload))
		}

		return nil
	})
}
