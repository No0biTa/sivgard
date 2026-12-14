-- name: ListAuthorizedModelsByApp :many
SELECT
    m.id AS model_id,
    m.model_alias,
    m.upstream_model,
    m.residency,
    p.slug AS provider_slug,
    mr.route_policy,
    mr.priority
FROM model_routes mr
JOIN models m ON m.tenant_id = mr.tenant_id AND m.id = mr.model_id
JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
WHERE mr.tenant_id = $1
  AND mr.app_id = $2
  AND mr.status = 'active'
  AND m.status = 'active'
  AND p.status = 'active'
ORDER BY mr.priority ASC, m.model_alias ASC;

-- name: ResolveModelRoute :one
SELECT
    m.id AS model_id,
    m.model_alias,
    m.upstream_model,
    m.residency,
    p.id AS provider_id,
    p.slug AS provider_slug,
    p.base_url AS provider_base_url,
    mr.route_policy,
    mr.price_version
FROM model_routes mr
JOIN models m ON m.tenant_id = mr.tenant_id AND m.id = mr.model_id
JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
WHERE mr.tenant_id = $1
  AND mr.app_id = $2
  AND m.model_alias = $3
  AND mr.status = 'active'
  AND m.status = 'active'
  AND p.status = 'active'
LIMIT 1;
