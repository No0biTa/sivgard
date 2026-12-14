# ADR-005: Valkey dan Broker Bukan Dependency MVP

- **Status**: Accepted
- **Date**: 2026-12-14

## Context
Menambahkan Valkey (ephemeral rate/cache) dan message broker (Kafka/NATS/RabbitMQ) sejak hari pertama menambah kompleksitas operasional, deployment, dan failure modes sebelum traffic nyata terukur.

## Decision
- **Valkey dan message broker tidak menjadi dependency MVP (P0)**.
- PostgreSQL berperan sebagai single source of truth untuk konfigurasi, auth, audit, outbox, dan quota reservation di tahap awal.
- Valkey akan ditambahkan pada fase Pilot/Production (P1/P2) hanya untuk ephemeral rate state/reservation cache setelah kebutuhan beban terukur (tetap bukan ledger tunggal).

## Consequences
- Stack lokal (Compose) dan vertical slice Sprint 1 tetap ringan, cepat dijalankan, dan mudah diuji.
- Pola transactional `outbox` tetap disiapkan di skema database agar integrasi broker/consumer di masa depan tetap bersih.
