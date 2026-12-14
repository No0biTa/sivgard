# ADR-004: Tidak Log Raw Content; Strict Profile Buffer Output

- **Status**: Accepted
- **Date**: 2026-12-14

## Context
Prompt dan respons LLM sering mengandung PII, rahasia perusahaan, atau kredensial. Menyimpan payload mentah di log aplikasi, database, atau telemetry berisiko kebocoran data masif dan melanggar prinsip minimisasi data.

## Decision
- **Tidak menyimpan raw prompt atau raw response** secara default di log, PostgreSQL (`ai_requests`, `security_events`, `audit_logs`), LiteLLM (`turn_off_message_logging: true`, `disable_spend_logs: true`), maupun telemetry.
- Hanya menyimpan metadata teredaksi (request ID, tenant/app ID, model alias, decision, kategori temuan, skor/severity, token count, latency).
- Untuk **strict / restricted profile**, seluruh output (termasuk reasoning dan tool arguments) harus di-buffer dan diinspeksi sebelum dilepas ke client. Di MVP, `stream=true` ditolak pada jalur non-streaming / strict profile.

## Consequences
- Mengurangi blast radius jika terjadi kompromi log atau telemetry.
- Strict profile menukar TTFT streaming demi jaminan nol kebocoran output sebelum release.
