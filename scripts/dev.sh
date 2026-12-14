#!/usr/bin/env bash
# ==============================================================================
# Sivgard — Cross-Platform Stack Lifecycle & Verification Helper (Linux / macOS)
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${REPO_ROOT}/deploy/compose/docker-compose.yml"
ENV_FILE="${REPO_ROOT}/.env"
ENV_EXAMPLE="${REPO_ROOT}/.env.example"

# --- Container Runtime Detection ----------------------------------------------
detect_runtime() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    RUNTIME="docker"
  elif command -v podman >/dev/null 2>&1; then
    RUNTIME="podman"
  elif command -v docker >/dev/null 2>&1; then
    RUNTIME="docker"
  else
    echo "[ERROR] Neither 'docker' (with Compose v2) nor 'podman' was found in PATH." >&2
    exit 1
  fi
}

compose_cmd() {
  local env_args=()
  if [[ -f "${ENV_FILE}" ]]; then
    env_args=(--env-file "${ENV_FILE}")
  fi
  if [[ "${RUNTIME}" == "docker" ]]; then
    docker compose "${env_args[@]}" -f "${COMPOSE_FILE}" "$@"
  else
    podman compose "${env_args[@]}" -f "${COMPOSE_FILE}" "$@"
  fi
}

get_env() {
  local key="$1"
  local default_val="$2"
  if [[ -f "${ENV_FILE}" ]]; then
    local line
    line="$(grep -E "^[[:space:]]*${key}=" "${ENV_FILE}" | head -n 1 || true)"
    if [[ -n "${line}" ]]; then
      echo "${line#*=}" | tr -d '\r' | xargs
      return 0
    fi
  fi
  echo "${default_val}"
}

rand_hex() {
  local bytes="${1:-32}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "${bytes}"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex(${bytes}))"
  else
    echo "[ERROR] Neither openssl nor python3 available to generate random secrets." >&2
    exit 1
  fi
}

ensure_env_file() {
  if [[ ! -f "${ENV_FILE}" ]]; then
    cp "${ENV_EXAMPLE}" "${ENV_FILE}"
    echo "[Sivgard] Created .env from .env.example"
  fi
}

cmd_gen_secrets() {
  ensure_env_file
  local pg_pass gw_db_pass pepper internal_tok enc_key admin_tok litellm_key
  pg_pass="$(rand_hex 24)"
  gw_db_pass="$(rand_hex 24)"
  pepper="$(rand_hex 32)"
  internal_tok="$(rand_hex 32)"
  enc_key="$(rand_hex 32)"
  admin_tok="adm_live_$(rand_hex 32)"
  litellm_key="sk-litellm-$(rand_hex 24)"

  python3 - "${ENV_FILE}" "${pg_pass}" "${gw_db_pass}" "${pepper}" "${internal_tok}" "${enc_key}" "${admin_tok}" "${litellm_key}" <<'PY'
import sys, pathlib

env_path = pathlib.Path(sys.argv[1])
updates = {
    "POSTGRES_PASSWORD": sys.argv[2],
    "GATEWAY_DB_PASSWORD": sys.argv[3],
    "GATEWAY_API_KEY_PEPPER": sys.argv[4],
    "GATEWAY_INTERNAL_TOKEN": sys.argv[5],
    "PROVIDER_SECRET_ENCRYPTION_KEY": sys.argv[6],
    "CONTROL_PLANE_ADMIN_TOKEN": sys.argv[7],
    "LITELLM_MASTER_KEY": sys.argv[8],
}

lines = env_path.read_text(encoding="utf-8").splitlines()
out = []
seen = set()
for line in lines:
    stripped = line.strip()
    if stripped and not stripped.startswith("#") and "=" in line:
        k = line.split("=", 1)[0].strip()
        if k in updates:
            out.append(f"{k}={updates[k]}")
            seen.add(k)
            continue
    out.append(line)

for k, v in updates.items():
    if k not in seen:
        out.append(f"{k}={v}")

env_path.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
  echo "[Sivgard] Rotated cryptographic secrets in .env (PostgreSQL, Pepper, Internal Token, AES-256-GCM Key, Admin Token, LiteLLM Key)."
  echo "[Sivgard] Note: If PostgreSQL volume already exists, re-run 'down -v' or update DB role passwords manually."
}

cmd_up() {
  detect_runtime
  ensure_env_file
  echo "[Sivgard] Starting 10-container stack using ${RUNTIME} compose..."
  compose_cmd up -d --build
  echo "[Sivgard] Stack started. Run './scripts/dev.sh migrate' if this is a fresh database."
}

cmd_down() {
  detect_runtime
  compose_cmd down "$@"
}

cmd_ps() {
  detect_runtime
  compose_cmd ps
}

cmd_logs() {
  detect_runtime
  compose_cmd logs -f --tail=100 "$@"
}

cmd_migrate() {
  detect_runtime
  local pg_user pg_db
  pg_user="$(get_env POSTGRES_USER postgres)"
  pg_db="$(get_env POSTGRES_DB ai_guardrails)"

  echo "[Sivgard] Waiting for PostgreSQL on 127.0.0.1:18432..."
  for _ in $(seq 1 30); do
    if "${RUNTIME}" exec ai-guardrails-postgres pg_isready -h 127.0.0.1 -p 18432 -U "${pg_user}" -d "${pg_db}" >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done

  "${RUNTIME}" exec -i ai-guardrails-postgres psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 18432 -U "${pg_user}" -d "${pg_db}" <<'SQL'
CREATE TABLE IF NOT EXISTS schema_migrations (
    filename TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'tenants')
       AND NOT EXISTS (SELECT 1 FROM schema_migrations) THEN
        INSERT INTO schema_migrations (filename) VALUES ('00001_initial_schema.sql'), ('00002_rls_policies.sql') ON CONFLICT DO NOTHING;
    END IF;
END
$$;
SQL

  for mf in "${REPO_ROOT}"/database/migrations/*.sql; do
    local fname already
    fname="$(basename "${mf}")"
    already="$("${RUNTIME}" exec ai-guardrails-postgres psql -h 127.0.0.1 -p 18432 -tAc "SELECT 1 FROM schema_migrations WHERE filename = '${fname}'" -U "${pg_user}" -d "${pg_db}" | tr -d '[:space:]')"
    if [[ "${already}" == "1" ]]; then
      echo "Skipping ${fname} (already applied)"
      continue
    fi
    echo "Applying /migrations/${fname} ..."
    "${RUNTIME}" exec ai-guardrails-postgres sh -c "sed '/^-- +goose Down/q' /migrations/${fname} | grep -v '^-- +goose' | psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 18432 -U '${pg_user}' -d '${pg_db}'"
    "${RUNTIME}" exec ai-guardrails-postgres psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 18432 -U "${pg_user}" -d "${pg_db}" -c "INSERT INTO schema_migrations (filename) VALUES ('${fname}') ON CONFLICT DO NOTHING;"
  done

  echo "Applying /seeds/dev_seed.sql ..."
  "${RUNTIME}" exec ai-guardrails-postgres psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 18432 -U "${pg_user}" -d "${pg_db}" -f /seeds/dev_seed.sql
  echo "[Sivgard] Migrations and dev seed applied cleanly."
}

cmd_smoke() {
  local api_key admin_tok internal_tok
  api_key="$(get_env GATEWAY_CHAT_APP_KEY gw_dev_local_test_key_0001)"
  admin_tok="$(get_env CONTROL_PLANE_ADMIN_TOKEN adm_dev_local_admin_token_0001)"
  internal_tok="$(get_env GATEWAY_INTERNAL_TOKEN dev-internal-token-change-me)"

  echo "[1/6] Checking service health endpoints..."
  curl -sfS http://127.0.0.1:18481/health >/dev/null
  curl -sfS http://127.0.0.1:18409/healthz >/dev/null
  curl -sfS http://127.0.0.1:18401/healthz >/dev/null
  curl -sfS http://127.0.0.1:18480/healthz >/dev/null
  curl -sfS http://127.0.0.1:18480/readyz >/dev/null
  curl -sfS http://127.0.0.1:18488/healthz >/dev/null
  curl -sfS http://127.0.0.1:18430/healthz >/dev/null
  curl -sfS http://127.0.0.1:18431/healthz >/dev/null
  curl -sfS http://127.0.0.1:18400/healthz >/dev/null
  echo "  All 9 HTTP health probes returned 200 OK."

  echo "[2/6] Checking Gateway /v1/chat/completions (ALLOW)..."
  local resp
  resp="$(curl -sfS -X POST http://127.0.0.1:18480/v1/chat/completions \
    -H "Authorization: Bearer ${api_key}" \
    -H "Content-Type: application/json" \
    -d '{"model":"internal-chat","messages":[{"role":"user","content":"Hello Sivgard smoke check"}]}')"
  echo "${resp}" | grep -q "request_id"
  echo "  Gateway inference ALLOW OK."

  echo "[3/6] Checking Guardrails PII masking..."
  local mask_resp
  mask_resp="$(curl -sfS -X POST http://127.0.0.1:18401/internal/v1/inspect/input \
    -H "Authorization: Bearer ${internal_tok}" \
    -H "Content-Type: application/json" \
    -d '{"request_id":"smoke_pii","tenant_id":"t01","application_id":"a01","policy_version":"v1","model_alias":"internal-chat","segments":[{"id":"m1","role":"user","text":"Email: demo@example.com, NIK: 3171230508950001"}]}')"
  echo "${mask_resp}" | grep -q '"decision":"MASK"'
  echo "  Guardrails PII -> MASK OK."

  echo "[4/6] Checking Gateway secret blocking (HTTP 422)..."
  local code
  code="$(curl -s -o /dev/null -w "%{http_code}" -X POST http://127.0.0.1:18480/v1/chat/completions \
    -H "Authorization: Bearer ${api_key}" \
    -H "Content-Type: application/json" \
    -d '{"model":"internal-chat","messages":[{"role":"user","content":"Deploy using AKIAIOSFODNN7EXAMPLE"}]}')"
  if [[ "${code}" != "422" ]]; then
    echo "Expected 422 for secret leak, got ${code}" >&2
    exit 1
  fi
  echo "  Gateway secret exfiltration -> 422 BLOCK OK."

  echo "[5/6] Checking Control Plane /admin/v1/overview..."
  curl -sfS -H "Authorization: Bearer ${admin_tok}" http://127.0.0.1:18488/admin/v1/overview >/dev/null
  echo "  Control Plane Admin API OK."

  echo "[6/6] Checking Edge Host routing (*.sivgard.local)..."
  curl -sfS -H "Host: api.sivgard.local:18400" http://127.0.0.1:18400/healthz >/dev/null
  echo "  Edge Host router OK."
  echo "[Sivgard] All smoke checks passed!"
}

cmd_test() {
  echo "[Sivgard] Running Go gateway tests..."
  (cd "${REPO_ROOT}/services/gateway" && go test -v ./...)

  echo "[Sivgard] Running Go control-plane tests..."
  (cd "${REPO_ROOT}/services/control-plane" && go test -v ./...)

  echo "[Sivgard] Running mock-provider unit tests..."
  python3 -m unittest discover -s "${REPO_ROOT}/integrations/mock-provider" -v

  if command -v opa >/dev/null 2>&1; then
    echo "[Sivgard] Running OPA Rego unit tests..."
    opa test "${REPO_ROOT}/policies" -v
  else
    detect_runtime
    echo "[Sivgard] Running OPA Rego unit tests via container..."
    "${RUNTIME}" run --rm -v "${REPO_ROOT}/policies:/policies:ro" docker.io/openpolicyagent/opa:1.4.2-static test /policies -v
  fi
}

cmd_e2e() {
  echo "[Sivgard] Running E2E acceptance tests..."
  python3 -m unittest "${REPO_ROOT}/tests/integration/test_e2e.py" -v
  echo "[Sivgard] Running security regression tests..."
  python3 -m unittest "${REPO_ROOT}/tests/security/test_security_regression.py" -v
}

cmd_bench() {
  local summary_path="${REPO_ROOT}/tmp/k6-summary.json"
  mkdir -p "${REPO_ROOT}/tmp"
  if command -v k6 >/dev/null 2>&1; then
    echo "[Sivgard] Running k6 load test..."
    GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1:18480}" \
      k6 run --summary-export "${summary_path}" "${REPO_ROOT}/tests/performance/gateway_load_test.js"
    python3 "${REPO_ROOT}/scripts/benchmark.py" --k6-summary "${summary_path}" --out-dir "${REPO_ROOT}/docs/assets"
  else
    echo "[Sivgard] k6 not found; running scenario benchmark only..."
    python3 "${REPO_ROOT}/scripts/benchmark.py" --out-dir "${REPO_ROOT}/docs/assets"
  fi
}

usage() {
  cat <<EOF
Sivgard CLI helper

Usage: ./scripts/dev.sh <command> [args]

Commands:
  up           Create .env (if missing), build images, and start the full stack
  down         Stop and remove containers
  ps           List container status
  logs         Tail container logs
  migrate      Apply PostgreSQL migrations and dev seeds
  smoke        Run live health, inference, DLP masking, and blocking smoke checks
  test         Run Go, mock-provider, and OPA Rego unit tests
  e2e          Run live E2E acceptance and security regression suites
  bench        Run performance benchmarks (k6 + scenario latency) and update SVG charts
  gen-secrets  Generate strong random secrets in .env for staging/production
EOF
}

case "${1:-help}" in
  up)          shift; cmd_up "$@" ;;
  down)        shift; cmd_down "$@" ;;
  ps)          shift; cmd_ps "$@" ;;
  logs)        shift; cmd_logs "$@" ;;
  migrate)     shift; cmd_migrate "$@" ;;
  smoke)       shift; cmd_smoke "$@" ;;
  test)        shift; cmd_test "$@" ;;
  e2e)         shift; cmd_e2e "$@" ;;
  bench)       shift; cmd_bench "$@" ;;
  gen-secrets) shift; cmd_gen_secrets "$@" ;;
  *)           usage ;;
esac
