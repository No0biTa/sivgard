# ADR-002: Go Enforcement Gateway di Depan LiteLLM

- **Status**: Accepted
- **Date**: 2026-12-14

## Context
LiteLLM unggul dalam provider mapping, routing, dan normalisasi format OpenAI-compatible ke berbagai penyedia LLM, tetapi platform membutuhkan kontrol keamanan terpusat: autentikasi tenant/app, validasi schema ketat, orkestrasi guardrails input/output, OPA policy enforcement, dan atomic budget reservation.

## Decision
- Menempatkan **Go Enforcement Gateway** sebagai Policy Enforcement Point (PEP) tunggal di depan **LiteLLM**.
- Client hanya mengakses Go Gateway (`POST /v1/chat/completions`, `GET /v1/models`). LiteLLM berada pada jaringan privat (`ai-internal`) dan hanya menerima request yang telah disanitasi.
- **Hindari double policy hooks**: semua keputusan guardrails, masking, blocking, retry, dan fallback dievaluasi dan dikendalikan di Go Gateway + Security Plane, bukan di-duplikasi di LiteLLM callbacks.
- `num_retries: 0` di LiteLLM agar bounded retry & idempotency tetap berada di bawah kendali Gateway.

## Consequences
- Tidak ada jalur bypass menuju provider dari client maupun control plane.
- Tanggung jawab terpisah jelas: Gateway = security enforcement & audit; LiteLLM = provider abstraction & inference transport.
