"""Strict Pydantic v2 schemas matching contracts/openapi/guardrails-internal-v1.yaml."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Segment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    role: Literal["system", "user", "assistant", "tool"]
    text: str


class ToolCallSegment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    arguments_json: str


class ScannerOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scanner_id: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    required: bool = True
    threshold: float = Field(default=0.70, ge=0.0, le=1.0)
    timeout_ms: int = Field(default=1500, ge=50, le=30000)


class CustomRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default="", max_length=64)
    name: str = Field(default="", max_length=128)
    direction: Literal["input", "output", "both"] = "both"
    match_type: Literal["keyword", "regex"] = "keyword"
    pattern: str = Field(min_length=1, max_length=512)
    category: str = Field(default="CUSTOM_POLICY", min_length=1, max_length=64)
    action: Literal["BLOCK", "MASK"] = "BLOCK"
    severity: Literal["low", "medium", "high", "critical"] = "high"


class InspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    application_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(min_length=1, max_length=64)
    model_alias: str = Field(min_length=1, max_length=128)
    profile: Literal["standard", "restricted", "monitor"] = "standard"
    segments: list[Segment] = Field(min_length=1)
    tool_calls: list[ToolCallSegment] | None = None
    deadline_ms: int = Field(default=2000, ge=50, le=30000)
    scanner_overrides: list[ScannerOverride] | None = None
    custom_rules: list[CustomRule] | None = None


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    segment_id: str
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    category: str
    severity: Literal["low", "medium", "high", "critical"]
    scanner: str
    confidence: float = Field(ge=0.0, le=1.0)


class InspectResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["ALLOW", "MASK", "BLOCK"]
    policy_version: str
    findings: list[Finding]
    sanitized_segments: list[Segment]
    mandatory_ok: bool
    duration_ms: int = Field(ge=0)


class FileInspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    application_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(min_length=1, max_length=64)
    profile: Literal["standard", "restricted", "monitor"] = "standard"
    filename: str = Field(min_length=1, max_length=512)
    declared_mime: str = Field(default="application/octet-stream", max_length=256)
    content_base64: str = Field(min_length=1)
    deadline_ms: int = Field(default=8000, ge=100, le=30000)
    custom_rules: list[CustomRule] | None = None


class FileInspectResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["ALLOW", "MASK", "BLOCK"]
    policy_version: str
    detected_file_type: str
    declared_extension: str
    spoofed_extension: bool
    decoding_layers: list[str]
    findings: list[Finding]
    sanitized_text: str
    extracted_chars: int = Field(ge=0)
    mandatory_ok: bool
    duration_ms: int = Field(ge=0)


class ErrorDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str
    code: str


class InternalError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error: ErrorDetail
    request_id: str


class HealthStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded", "unavailable"]
