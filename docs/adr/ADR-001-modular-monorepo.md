# ADR-001: Modular Monorepo; Go dan Python Terpisah; REST Dahulu

- **Status**: Accepted
- **Date**: 2026-12-14

## Context
Platform ini menggabungkan dua kebutuhan berbeda:
1. High-concurrency, low-latency enforcement gateway dan control plane (Go).
2. Ekosistem NLP/ML guardrails, Presidio, secret rules, dan classifier (Python).

## Decision
- Menggunakan **modular monorepo** (`services/gateway`, `services/guardrails`, `services/control-plane`, `apps/portal`, `contracts/`, `policies/`, `database/`).
- Memisahkan runtime **Go** dan **Python** sebagai service terpisah dengan boundary kontrak eksplisit (`contracts/openapi/`).
- Menggunakan **REST/JSON** terlebih dahulu untuk komunikasi antar-service (internal REST + OpenAPI) sebelum mempertimbangkan gRPC bila benchmark membuktikan kebutuhan tersebut.

## Consequences
- Kontrak API antar-service terdokumentasi dan dapat diuji secara independen.
- Tim dapat mengembangkan komponen Go dan Python secara paralel tanpa menggabungkan runtime dependencies.
- Setiap perubahan kontrak lintas-service wajib memperbarui spesifikasi OpenAPI terlebih dahulu.
