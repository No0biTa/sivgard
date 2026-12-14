-- name: InsertAIRequest :one
INSERT INTO ai_requests (
    tenant_id, app_id, request_id, model_alias, policy_version, status, http_status, duration_ms
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id, created_at;

-- name: InsertRequestAttempt :one
INSERT INTO request_attempts (
    tenant_id, ai_request_id, provider_id, attempt_no, status, latency_ms
)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, created_at;

-- name: InsertSecurityEvent :exec
INSERT INTO security_events (
    tenant_id, ai_request_id, direction, category, severity, action, scanner_id, scanner_version, decision_id
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: InsertPolicyDecision :exec
INSERT INTO policy_decisions (
    tenant_id, ai_request_id, decision_id, policy_version, decision, mandatory_ok
)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: InsertUsageRecord :exec
INSERT INTO usage_records (
    tenant_id, app_id, attempt_id, price_version_id, prompt_tokens, completion_tokens, total_tokens, currency, estimated_cost, actual_cost
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: InsertAuditLog :exec
INSERT INTO audit_logs (
    tenant_id, event_id, actor_id, action, target, delivery_status
)
VALUES ($1, $2, $3, $4, $5, $6);
