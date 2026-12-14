# Threat Model & Trust Boundaries

Baseline rancangan keamanan platform AI Gateway & Guardrails (mengacu pada Blueprint Bagian 03 & 10).

## 1. Trust Boundaries (Tiga Plane + Provider Boundary)

```text
[CLIENTS / UNTRUSTED]
  Internal Apps • Chatbots • RAG • AI Agents
        │  (HTTPS / Bearer API Key — untrusted input)
        ▼
[DATA PLANE / ENFORCEMENT]
  Go Gateway -> validate identity / quota / schema -> LiteLLM Router
        │  ▲  (internal mTLS / service token — security checks both directions)
        ▼  │
[SECURITY PLANE / PRIVATE]
  FastAPI Guardrails <-> OPA (PDP) • Presidio • classifiers • secret rules
        │  (egress allowlist — sanitized payload only; credentials isolated)
        ▼
[PROVIDER BOUNDARY]
  Approved external provider (OpenAI-compatible) / internal vLLM / mock-provider

[CONTROL PLANE / ADMIN — Off the inference hot path]
  React Portal -> Go Control Plane API -> PostgreSQL -> signed policy/config snapshots
```

### Aturan Aliran & Isolasi Jaringan
1. Client hanya boleh mengakses ingress Go Gateway. Tidak ada akses langsung ke LiteLLM, Security Plane, DB, atau provider eksternal.
2. Gateway memanggil Security Service dan OPA secara internal; LiteLLM hanya menerima payload yang telah disanitasi. Respons provider selalu kembali ke Gateway untuk output inspection sebelum dilepas ke client.
3. Control Plane mendistribusikan konfigurasi dan policy bertanda tangan; Data Plane tidak bergantung pada portal per request. Snapshot kedaluwarsa atau revoked wajib ditolak.
4. Provider credentials hanya dapat diakses oleh router/secret boundary yang berwenang. Egress ke provider menggunakan allowlist ketat.
5. Telemetry dan audit hanya menyimpan metadata teredaksi. Database, secret store, dan runtime model berada pada jaringan privat.

---

## 2. Identity & RBAC Separation

- **Admin Portal**: Menggunakan Keycloak OIDC (JWT tervalidasi audience, issuer, signature, expiry).
- **Client Apps**: Menggunakan API key entropi tinggi (disimpan sebagai hash/HMAC dengan pepper terproteksi) — terpisah total dari login admin.
- **Roles**:
  - `platform-admin`: manajemen tenant, infrastruktur global, global mandatory constraints.
  - `tenant-admin`: manajemen aplikasi, API key, dan route di dalam satu tenant.
  - `policy-author`: membuat dan mengedit draft policy/guardrails.
  - `policy-approver`: meninjau dan mempublikasikan versi policy (separation of duties dari `policy-author`).
  - `security-analyst`: meninjau `security_events` dan insiden tanpa hak ubah konfigurasi produksi.
  - `auditor`: akses baca-saja terhadap `audit_logs` dan `security_events` per tenant.
  - `app-owner`: mengelola aplikasi dan API key miliknya.
  - `read-only`: inspeksi konfigurasi dan metrik terbatas.
- Akses darurat (*break-glass*) bersifat time-bound dan selalu tercatat di `audit_logs`.

---

## 3. Threat & Control Matrix

| # | Threat | Kontrol Utama | Target Verifikasi |
|---|--------|---------------|-------------------|
| 1 | **Cross-tenant data access** | `tenant_id` diturunkan dari auth terpercaya (tidak pernah dari body/query untrusted); query selalu tenant-scoped; PostgreSQL **RLS** (`FORCE ROW LEVEL SECURITY`) + composite FK `(tenant_id, id)`; role DB non-superuser & non-`BYPASSRLS`. | Test IDOR & cross-tenant access (`401`/`403`) |
| 2 | **Gateway bypass** | LiteLLM & provider berada di private network; default-deny network policy; akses provider hanya melalui service identity gateway/router. | Network isolation & port binding `127.0.0.1` (dev) / CNI (prod) |
| 3 | **Credential leakage** | API key client di-hash/HMAC dengan pepper terproteksi; rahasia provider disimpan di OpenBao/secret ref (tidak pernah di DB plaintext/Git/log/telemetry); rotasi & revokasi didukung. | Secret scan, zero credential in error body/logs |
| 4 | **Prompt / log leakage** | Input & output DLP; tidak ada raw prompt/response logging secara default; scrub traces, error body, dan OPA decision logs; strict access control pada metadata. | E2E test verify zero raw text in DB/logs |
| 5 | **Policy tampering** | Snapshot bertanda tangan; pemisahan author vs approver; versi policy immutable; expiry check; audit trail setiap publish & rollback. | Rejected expired/tampered snapshot test |
| 6 | **SSRF / arbitrary URL** | Server-side provider URL allowlist saja; disable HTTP redirect atau revalidate target; blokir IP metadata cloud (`169.254.169.254`) dan jaringan privat internal yang tidak disetujui. | Invalid/arbitrary route URL rejected |
| 7 | **DoS / resource exhaustion** | Batas body size (`413`), token/segment limits, concurrency & in-flight queue bounds, per-tenant rate limit & quota (`429`), request deadline & cancellation propagation (`504`). | Oversized payload (`413`), burst quota (`429`), timeout (`504`) |
| 8 | **Supply chain** | Pinned image digests/tags, SBOM, image signing, CVE scan, verifikasi lisensi & hash model sebelum dipakai. | CI image/dependency verification |
| 9 | **Unsafe LLM output** | Validasi schema output ketat, output DLP/safety inspection sebelum release, escaping di consumer, pemisahan otorisasi tool execution (model bukan authorization authority). | Output PII masked/blocked before release |
