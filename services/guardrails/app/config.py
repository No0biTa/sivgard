"""Configuration for the Guardrails Security Plane service."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    port: int
    internal_token: str
    max_total_chars: int
    max_segments: int
    default_deadline_ms: int

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            port=int(os.environ.get("GUARDRAILS_PORT", "8001")),
            internal_token=os.environ.get("GATEWAY_INTERNAL_TOKEN", "dev-internal-token-change-me"),
            max_total_chars=int(os.environ.get("GUARDRAILS_MAX_TOTAL_CHARS", "200000")),
            max_segments=int(os.environ.get("GUARDRAILS_MAX_SEGMENTS", "128")),
            default_deadline_ms=int(os.environ.get("GUARDRAILS_DEFAULT_DEADLINE_MS", "2000")),
        )
