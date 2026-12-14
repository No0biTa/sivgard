-- name: GetAPIKeyByHash :one
SELECT
    k.id AS key_id,
    k.tenant_id,
    k.app_id,
    k.roles,
    k.expires_at,
    k.revoked_at,
    t.status AS tenant_status,
    a.status AS app_status,
    a.slug AS app_slug
FROM api_keys k
JOIN tenants t ON t.id = k.tenant_id
JOIN applications a ON a.tenant_id = k.tenant_id AND a.id = k.app_id
WHERE k.key_hash = $1
LIMIT 1;

-- name: GetActivePolicyBinding :one
SELECT
    pv.version AS policy_version,
    sp.name AS profile_name,
    sp.strict_buffer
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
LIMIT 1;
