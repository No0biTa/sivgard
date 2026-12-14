# Guardrails Engine Service (Tahap 3)

Planned stack: Python + FastAPI + Pydantic + Microsoft Presidio + custom secret/PII recognizers.

Responsibilities:
- `POST /internal/v1/inspect/input`
- `POST /internal/v1/inspect/output`
- Unicode canonicalization with deterministic offset mapping
- PII detection & masking (email, phone, NIK, NPWP, bank account, employee ID)
- Secret detection (entropy + known prefixes)
- No raw prompt/response logging
