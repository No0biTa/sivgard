# ADR-003: Policy Version Immutable; Default Deny dan Rollback

- **Status**: Accepted
- **Date**: 2026-12-14

## Context
Perubahan policy keamanan yang langsung menimpa konfigurasi aktif berisiko menyebabkan silent bypass, sulit diaudit, dan memperlambat pemulihan saat terjadi kesalahan konfigurasi.

## Decision
- Setiap versi policy (`policy_versions`) bersifat **immutable** setelah dipublish, dilengkapi digest, actor, `effective_at`, dan `expiry`.
- Evaluasi policy di OPA (`package ai.guardrails`) menerapkan prinsip **default deny (`default decision := "BLOCK"`)** dan prioritas deterministik **`BLOCK > MASK > ALLOW`**.
- Kegagalan pada OPA atau scanner wajib menghasilkan **fail-closed (`503 security_unavailable`)**, tidak pernah silent allow.
- Snapshot policy/config yang kedaluwarsa atau revoked wajib ditolak; rollback dilakukan dengan mengaktifkan kembali versi valid sebelumnya dan mencatat decision/audit log.

## Consequences
- Audit trail jelas terhadap versi policy mana yang berlaku pada setiap `ai_requests`.
- Perubahan policy mengikuti alur `draft -> lint/test -> review/approval -> sign bundle -> canary -> activate -> monitor -> rollback`.
