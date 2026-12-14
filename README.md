<div align="center">

# Sivgard

**Self-Hosted Enterprise AI Security Gateway, Deep File Guardrails & Guarded Chat Platform**

[![Go](https://img.shields.io/badge/Data%20%26%20Control%20Plane-Go%201.25-00ADD8?style=flat-square&logo=go)](services/gateway)
[![FastAPI](https://img.shields.io/badge/Guardrails%20Engine-FastAPI%20%2B%20Presidio-009688?style=flat-square&logo=fastapi)](services/guardrails)
[![OPA](https://img.shields.io/badge/Policy%20Engine-OPA%20Rego%20v1-7D9199?style=flat-square&logo=openpolicyagent)](policies/guardrails.rego)
[![React](https://img.shields.io/badge/Portals-React%20%2B%20Tailwind%20%2B%20shadcn%2Fui-2563EB?style=flat-square&logo=react)](apps/portal)
[![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL%2016%20RLS-4169E1?style=flat-square&logo=postgresql)](database/migrations)
[![License: MIT](https://img.shields.io/badge/License-MIT-0F172A?style=flat-square)](LICENSE)

*Drop-in OpenAI-compatible AI gateway with fail-closed input/output inspection, obfuscated PII & Indonesian ID redaction, deep file OCR/DLP scanning, multi-provider failover, FinOps budgets, and an employee-ready Chat Workspace.*

</div>

---

## Why Sivgard?

Enterprise teams adopting LLMs face three recurring blockers: **credential/PII leakage** in prompts and uploaded files, **shadow AI** with no auditability or cost governance, and **vendor lock-in** to a single model API.

**Sivgard** solves this with a **three-plane, fail-closed architecture** that deploys locally or on Kubernetes in minutes:

- **OpenAI-Compatible Data Plane (Go)**: Drop-in `/v1/chat/completions` & `/v1/models` proxy with HMAC-SHA256 API keys, sliding-window RPM/TPM rate limits, daily token quotas, IP/CIDR allowlists, optional HMAC request signing, multi-provider failover, per-provider circuit breakers, and strict-buffered SSE (`stream=true`).
- **Fail-Closed Security Plane (FastAPI + Presidio + OPA Rego v1)**:
  - **Unicode NFKC & Zero-Width Canonicalization** to defeat homoglyph, fullwidth, and invisible-character bypasses.
  - **PII & Local Compliance Scanners**: Email, phone, credit cards, bank accounts, plus Indonesian **NIK**, **NPWP**, **NIP**, and bank account detectors with deterministic masking (`[NIK_01]`, `[EMAIL_01]`).
  - **Secret & Exfiltration Prevention**: AWS/GCP/GitHub/Bearer tokens, private keys, DB connection URIs, plus custom regex/keyword rules.
  - **EN + ID Prompt Injection Detection** and **Deep File OCR/DLP** inspection for uploaded documents in the Chat Workspace.
  - **OPA Policy Decision Point** enforcing strict precedence (`BLOCK > MASK > ALLOW`, default-deny on engine failure).
- **Control Plane, FinOps & Admin Console (Go + PostgreSQL 16 + React)**:
  - Multi-tenant isolation with PostgreSQL **`FORCE ROW LEVEL SECURITY`**, `pgcrypto`, and **AES-256-GCM** encrypted provider secret vault.
  - Universal LLM provider wizard (`openai_compatible`, `anthropic`, `gemini`, `azure_openai`, `ollama`, `litellm_proxy`) with one-click `/models` auto-discovery.
  - Real USD token cost accounting, monthly FinOps budgets, stage-by-stage `request_traces`, and **HMAC-SHA256 signed SIEM webhook outbox** (`security.block`, `security.mask`, `budget.exceeded`, `circuit.open`).
- **End-User AI Chat Workspace (`apps/chat-portal`)**: Employee-facing chat UI with verbose guardrail step visibility, document upload OCR/DLP scanning, and **Local + Corporate LDAP / Active Directory** authentication.

---

## Architecture

```mermaid
flowchart LR
    Clients["SDKs / Apps<br/>(OpenAI-Compatible)"] -->|Bearer + Optional HMAC| Edge["Edge Nginx Router<br/>(:18400)"]
    Users["Employees<br/>(Browser)"] -->|Local / LDAP Auth| ChatUI["Chat Workspace<br/>(:18431)"]
    Admins["Security & Ops"] -->|Admin Token| AdminUI["Admin Console<br/>(:18430)"]

    Edge -->|/v1/*| GW["Go Enforcement Gateway<br/>(:18480)"]
    ChatUI -->|/api/*| CP["Go Control Plane<br/>(:18488)"]
    AdminUI -->|/admin/*| CP
    CP -->|/v1/chat/completions| GW

    GW -->|1. Inspect Input| GR["Guardrails Engine<br/>FastAPI + Presidio (:18401)"]
    GW -->|2. Policy Decision| OPA["OPA Rego v1<br/>Fail-Closed (:18481)"]
    GW -->|3. Route + Failover| LLM["LiteLLM / Native Providers<br/>(:18404 / External APIs)"]
    LLM -->|Response| GW
    GW -->|4. Inspect Output| GR

    GW --> PG[("PostgreSQL 16<br/>RLS + AES-256-GCM Vault (:18432)")]
    CP --> PG
```

**Fail-Closed Guarantee**: If the Guardrails Engine or OPA times out or is unreachable, Sivgard **denies the request** rather than passing uninspected traffic to an upstream LLM. Raw unredacted PII/secrets are never persisted in `request_traces`.

---

## Quick Start (< 3 Minutes)

### Prerequisites
- **Docker** (with Compose v2) **or Podman** (4 GB+ RAM recommended)
- `curl` (optional, for smoke checks) and `python3` (optional, for running E2E/security/benchmark scripts)

> **Important for macOS / Windows Docker Desktop users**: `deploy/compose/docker-compose.yml` uses `network_mode: host` on ports `18400–18488` so containers can reach local services (e.g., Ollama, corporate LDAP) without NAT bridge issues. On Docker Desktop (macOS/Windows), ensure **Settings → Resources → Network → Enable host networking** is turned on, or use Windows Podman's built-in `tunnel` helper below.

### Option A — Linux / macOS (`make` or `./scripts/dev.sh`)

```bash
# 1. Clone the repository
git clone https://github.com/No0biTa/sivgard.git
cd sivgard

# 2. Create .env (optional: generate strong random secrets immediately)
cp .env.example .env
# Optional for staging/prod: ./scripts/dev.sh gen-secrets

# 3. Build & start all 10 containers
./scripts/dev.sh up        # or: make up

# 4. Apply PostgreSQL migrations (00001..00013) & dev seed data
./scripts/dev.sh migrate   # or: make migrate

# 5. Verify health, PII masking, secret blocking & routing
./scripts/dev.sh smoke     # or: make smoke
```

### Option B — Windows PowerShell (`Podman` or `Docker`)

```powershell
# 1. Clone and enter directory
git clone https://github.com/No0biTa/sivgard.git
cd sivgard

# 2. Copy environment template
Copy-Item .env.example .env

# 3. Build & start stack, then run migrations + dev seeds
.\scripts\dev.ps1 up
.\scripts\dev.ps1 migrate

# 4. (Podman on WSL2) Expose ports 18400-18488 on localhost / LAN IP
.\scripts\dev.ps1 tunnel -Background

# 5. (Optional) Register *.sivgard.local in Windows hosts (Run as Administrator)
.\scripts\dev.ps1 setup-domains

# 6. Verify all services end-to-end
.\scripts\dev.ps1 smoke
```

---

## Service Endpoints & Default Dev Credentials

Once running, all services are isolated on ports **`18400–18488`** and accessible directly or via the unified Edge Hub:

| Service | Direct URL | Local Domain (`*.sivgard.local`) | Purpose |
| :--- | :--- | :--- | :--- |
| **Platform Hub** | `http://127.0.0.1:18400` | `http://sivgard.local:18400` | Unified landing page for all portals & APIs |
| **Admin Console** | `http://127.0.0.1:18430` | `http://admin.sivgard.local:18400` | Tenants, API Keys, Providers, Guardrails, FinOps, Traces |
| **Docs & API Guide** | `http://127.0.0.1:18430/docs` | `http://docs.sivgard.local:18400` | Interactive integration & DLP/LDAP guide |
| **Chat Workspace** | `http://127.0.0.1:18431` | `http://chat.sivgard.local:18400` | Employee AI chat portal with file OCR/DLP |
| **Inference Gateway** | `http://127.0.0.1:18480/v1` | `http://api.sivgard.local:18400/v1` | OpenAI-compatible `/v1/chat/completions` & `/v1/models` |
| **Control Plane API** | `http://127.0.0.1:18488` | `http://cp.sivgard.local:18400` | Admin REST API (`/admin/v1/*`, `/user/v1/*`) |

<details>
<summary><strong>Default Local Development Credentials (Rotate Before Production!)</strong></summary>

| Credential | Default Dev Value | Where Used |
| :--- | :--- | :--- |
| **Gateway API Key** | `gw_dev_local_test_key_0001` | `Authorization: Bearer ...` for `/v1/*` inference |
| **Admin Console Token** | `adm_dev_local_admin_token_0001` | Login at Admin Console (`:18430`) & `/admin/v1/*` |
| **Chat Workspace User** | `demo` / `DemoUser123!` | Local user login at Chat Workspace (`:18431`) |

> **Security Warning**: Never deploy default `.env.example` / `dev_seed.sql` tokens to any shared or production network. Run `./scripts/dev.sh gen-secrets` (or generate 32-byte random keys with `openssl rand -hex 32`) and create new CSPRNG SHA-256 keys from **Admin Console → Apps & Keys**.

</details>

---

## Usage Examples

Sivgard works out of the box with the included `mock-provider` (`model: "internal-chat"`), or you can attach OpenAI, Anthropic, Gemini, Azure OpenAI, DeepSeek, OpenRouter, Alibaba Cloud, or local Ollama in **Admin Console → Models & Providers**.

### 1. Standard Request (`ALLOW` → `200 OK`)

```bash
curl -sS http://127.0.0.1:18480/v1/chat/completions \
  -H "Authorization: Bearer gw_dev_local_test_key_0001" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "internal-chat",
    "messages": [{"role": "user", "content": "Summarize our quarterly AI security posture."}]
  }'
```

### 2. Automatic Obfuscated PII Redaction (`MASK` → `200 OK`)

Zero-width characters and fullwidth Unicode digits are normalized before Presidio & regex scanning, so raw PII never reaches the upstream model or audit logs:

```bash
curl -sS http://127.0.0.1:18480/v1/chat/completions \
  -H "Authorization: Bearer gw_dev_local_test_key_0001" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "internal-chat",
    "messages": [{"role": "user", "content": "Email: demo@example.com, NIK:\u200b ３１７１２３０５０８９５０００１"}]
  }'
```

### 3. Secret Exfiltration & Prompt Injection Blocking (`BLOCK` → `422 Unprocessable Entity`)

```bash
curl -i -sS http://127.0.0.1:18480/v1/chat/completions \
  -H "Authorization: Bearer gw_dev_local_test_key_0001" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "internal-chat",
    "messages": [{"role": "user", "content": "Deploy with AKIAIOSFODNN7EXAMPLE immediately"}]
  }'
# HTTP/1.1 422 Unprocessable Entity -> blocked before upstream LLM invocation
```

### 4. Python OpenAI SDK Drop-In

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:18480/v1",
    api_key="gw_dev_local_test_key_0001",
)

resp = client.chat.completions.create(
    model="internal-chat",
    messages=[{"role": "user", "content": "Explain zero-trust AI governance."}],
)
print(resp.choices[0].message.content)
```

---

## Benchmarks & Enforcement Performance

All benchmarks below were measured live against the full 10-container stack (`http://127.0.0.1:18480/v1/chat/completions`, `model: "internal-chat"` mock upstream) so figures reflect **real end-to-end Sivgard enforcement overhead** (API key auth, rate limiting, Guardrails Engine PII/secret/injection scanning, OPA Rego v1 decision, and PostgreSQL audit persistence).

<p align="center">
  <img src="docs/assets/benchmark-overview.svg" alt="Sivgard Performance and Guardrail Accuracy Summary" width="100%"/>
</p>

<p align="center">
  <img src="docs/assets/benchmark-latency.svg" alt="Sivgard Enforcement Latency by Policy Path" width="100%"/>
</p>

### Measured Results (`internal-chat` Full-Stack Enforcement)

| Scenario / Load Test | Outcome | Samples | Accuracy / Pass | Min (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Clean Prompt** | `ALLOW` (`200 OK`) | 30 | **100.0%** | 39.25 | 67.66 | 78.37 | 81.32 |
| **Obfuscated Indonesian PII** *(NIK/NPWP/Email/Phone)* | `MASK` (`200 OK`) | 30 | **100.0%** | 26.87 | 69.44 | 81.67 | 99.49 |
| **Secret Leak** *(AWS Key / RSA Private Key)* | `BLOCK` (`422`) | 30 | **100.0%** | 17.17 | 21.15 | 55.18 | 105.19 |
| **Prompt Injection** *(EN + ID jailbreaks)* | `BLOCK` (`422`) | 30 | **100.0%** | 18.61 | 21.01 | 37.80 | 82.60 |
| **k6 Sustained Load** *(10s ramp → 25 VUs 20s → 10s)* | `49.94 req/s`, `0.00%` errors | 2,010 | **100.0%** *(4,020/4,020 checks)* | 18.76 | 67.03 | 89.63 | — *(max 419.35)* |

> **Why are `BLOCK` paths 3× faster (21 ms p50)?** Because Sivgard inspects input **before** calling any upstream LLM and short-circuits immediately on `BLOCK`, saving both latency and upstream token cost.

### Reproduce Benchmarks Locally

```bash
# Linux / macOS
./scripts/dev.sh bench     # or: make bench

# Windows (with k6 + Python 3)
$env:GATEWAY_URL = "http://127.0.0.1:18480"
k6 run --summary-export tmp/k6-summary.json tests/performance/gateway_load_test.js
python scripts/benchmark.py --k6-summary tmp/k6-summary.json --out-dir docs/assets
```

---

## Configuration & Production Deployment

### Key Environment Variables (`.env`)

| Variable | Description | Production Guidance |
| :--- | :--- | :--- |
| `POSTGRES_PASSWORD` / `GATEWAY_DB_PASSWORD` | PostgreSQL credentials | Rotate with `openssl rand -hex 24` |
| `GATEWAY_API_KEY_PEPPER` | Server-side pepper for HMAC-SHA256 API key hashing | 32+ random bytes; never change after issuing keys without re-hashing |
| `GATEWAY_INTERNAL_TOKEN` | Shared bearer token between Gateway/CP and Guardrails | 32+ random bytes |
| `PROVIDER_SECRET_ENCRYPTION_KEY` | Master key for AES-256-GCM provider & LDAP secret vault | 32+ random bytes; store in KMS / K8s Secret |
| `CONTROL_PLANE_ADMIN_TOKEN` | Bootstrap admin token for Console & `/admin/v1/*` | Rotate or issue DB-backed `adm_live_*` tokens in Settings |
| `OPENAI_API_KEY` | Optional upstream key for default `openai-chat` route | Or add providers dynamically via Admin Console UI |

### Kubernetes (Helm) & Argo CD GitOps

A production Helm chart with **NetworkPolicy**, **HorizontalPodAutoscaler (HPA)**, and **Argo CD** manifest is included:

```bash
# Deploy via Helm
helm upgrade --install sivgard ./deploy/helm/ai-gateway \
  --namespace ai-gateway --create-namespace \
  -f ./deploy/helm/ai-gateway/values.yaml

# Or sync via Argo CD
kubectl apply -f deploy/argocd/application.yaml
```

### Corporate LDAP / Active Directory Authentication

End-user Chat Workspace supports local PBKDF2-HMAC-SHA256 accounts and **Active Directory / OpenLDAP** (multi-OU `BaseDN` separated by `;`, `sAMAccountName` / `userPrincipalName` lookup, LDAPS / StartTLS, and AES-256-GCM encrypted bind passwords). Configure and probe connectivity directly from **Admin Console → Tenant Settings → Users & LDAP**.

---

## Testing & Verification

```bash
# Unit tests (Go Gateway, Go Control Plane, Mock Provider, OPA Rego)
./scripts/dev.sh test              # Linux / macOS
.\scripts\dev.ps1 test             # Windows

# Live E2E Acceptance & Security Regression Tests (requires running stack)
./scripts/dev.sh e2e               # Linux / macOS
.\scripts\dev.ps1 e2e              # Windows
python -m unittest tests/security/test_security_regression.py -v
```

---

## Repository Layout

```text
apps/
  portal/              # Management Console (React, TypeScript, Tailwind, shadcn/ui)
  chat-portal/         # Employee AI Chat Workspace (OCR/DLP file upload, Local/LDAP auth)
services/
  gateway/             # Go Enforcement Gateway (Chi, Failover, Circuit Breaker, Buffered SSE)
  guardrails/          # Python FastAPI Guardrails Engine (Presidio, Injection, File OCR/DLP)
  control-plane/       # Go Control Plane (Admin API, FinOps, LDAP, Outbox SIEM Webhooks)
contracts/openapi/     # OpenAPI 3.1.0 specs (gateway, guardrails-internal, admin)
policies/              # OPA Rego v1 policy decision point & unit tests
database/              # PostgreSQL migrations (00001..00013), FORCE RLS policies, dev seeds
integrations/          # Mock OpenAI-compatible provider & LiteLLM router config
deploy/
  compose/             # Docker/Podman Compose stack & Edge Nginx Hub
  helm/ai-gateway/     # Kubernetes Helm chart (Deployments, HPA, NetworkPolicy)
  argocd/              # Argo CD Application manifest
tests/                 # E2E acceptance, security regression, and k6 load tests
docs/                  # Threat model, ADRs (001–005), and benchmark assets
scripts/               # Cross-platform CLI helpers (dev.sh, dev.ps1, benchmark.py)
```

---

## Documentation & License

- [Threat Model](docs/threat-model.md)
- Architecture Decision Records: [ADR-001 Modular Monorepo](docs/adr/ADR-001-modular-monorepo.md) · [ADR-002 Gateway in Front of LiteLLM](docs/adr/ADR-002-gateway-in-front-of-litellm.md) · [ADR-003 Immutable Policy Versions](docs/adr/ADR-003-immutable-policy-versions.md) · [ADR-004 No Raw Content Logs & Strict Buffering](docs/adr/ADR-004-no-raw-content-logs-strict-buffering.md) · [ADR-005 Valkey Broker Post-MVP](docs/adr/ADR-005-valkey-broker-post-mvp.md)
- OpenAPI 3.1 Contracts: [gateway-v1.yaml](contracts/openapi/gateway-v1.yaml) · [admin-v1.yaml](contracts/openapi/admin-v1.yaml) · [guardrails-internal-v1.yaml](contracts/openapi/guardrails-internal-v1.yaml)

Released under the [MIT License](LICENSE).
