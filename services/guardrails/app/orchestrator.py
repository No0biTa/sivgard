"""Guardrails inspection orchestrator enforcing parallelism, masking, and re-inspection."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from app.canonicalize import CanonicalText, canonicalize
from app.masking import apply_masking, resolve_overlaps
from app.scanners.base import RawFinding, Scanner, ScanResult, ScanStatus
from app.schemas import Finding, InspectRequest, InspectResponse, ScannerOverride, Segment


class PayloadTooLargeError(Exception):
    """Raised when input exceeds configured character or segment limits."""


class GuardrailsOrchestrator:
    def __init__(
        self,
        scanners: list[Scanner],
        max_total_chars: int = 200_000,
        max_segments: int = 128,
    ) -> None:
        self._scanners = scanners
        self._max_total_chars = max_total_chars
        self._max_segments = max_segments

    async def _run_scanners(
        self,
        context: dict[str, Any],
        canonical_segments: list[tuple[str, CanonicalText]],
        deadline_s: float,
        overrides: dict[str, ScannerOverride] | None = None,
    ) -> tuple[bool, list[RawFinding]]:
        active_scanners: list[tuple[Scanner, dict[str, Any], float, bool]] = []
        for s in self._scanners:
            ov = overrides.get(s.scanner_id) if overrides else None
            if ov and not ov.enabled:
                continue
            sc_ctx = dict(context)
            sc_deadline = deadline_s
            is_required = True
            if ov:
                sc_ctx["threshold"] = ov.threshold
                sc_deadline = min(deadline_s, max(0.05, ov.timeout_ms / 1000.0))
                is_required = ov.required
            active_scanners.append((s, sc_ctx, sc_deadline, is_required))

        if not active_scanners:
            return True, []

        tasks = [s.inspect(sc_ctx, canonical_segments, sc_deadline) for s, sc_ctx, sc_deadline, _ in active_scanners]
        results: list[ScanResult] = await asyncio.gather(*tasks)

        all_findings: list[RawFinding] = []
        mandatory_ok = True
        for (_, _, _, is_required), res in zip(active_scanners, results):
            if res.status != ScanStatus.OK:
                if is_required:
                    mandatory_ok = False
            else:
                all_findings.extend(res.findings)

        return mandatory_ok, all_findings

    async def inspect(self, req: InspectRequest, direction: str) -> InspectResponse:
        started = time.monotonic()

        total_chars = sum(len(s.text) for s in req.segments)
        total_segments = len(req.segments)
        if req.tool_calls:
            total_chars += sum(len(tc.arguments_json) for tc in req.tool_calls)
            total_segments += len(req.tool_calls)

        if total_segments > self._max_segments or total_chars > self._max_total_chars:
            raise PayloadTooLargeError("Inspection payload exceeds maximum allowed size")

        canonical_segments: list[tuple[str, CanonicalText]] = [
            (seg.id, canonicalize(seg.text)) for seg in req.segments
        ]
        if req.tool_calls:
            for tc in req.tool_calls:
                canonical_segments.append((f"tool:{tc.id}", canonicalize(tc.arguments_json)))

        deadline_s = max(0.05, req.deadline_ms / 1000.0)
        context = {
            "request_id": req.request_id,
            "tenant_id": req.tenant_id,
            "application_id": req.application_id,
            "policy_version": req.policy_version,
            "model_alias": req.model_alias,
            "profile": req.profile,
            "direction": direction,
            "custom_rules": [r.model_dump() for r in req.custom_rules] if req.custom_rules else [],
        }

        overrides = {ov.scanner_id: ov for ov in req.scanner_overrides} if req.scanner_overrides else None
        mandatory_ok, raw_findings = await self._run_scanners(context, canonical_segments, deadline_s, overrides)
        duration_ms = int((time.monotonic() - started) * 1000)

        if not mandatory_ok:
            return InspectResponse(
                decision="BLOCK",
                policy_version=req.policy_version,
                findings=[],
                sanitized_segments=[],
                mandatory_ok=False,
                duration_ms=duration_ms,
            )

        resolved = resolve_overlaps(raw_findings)

        profile = str(req.profile or "standard").lower()
        if profile != "monitor":
            bulk_limit = 3 if profile == "restricted" else 5
            pii_counts: dict[str, int] = {}
            for f in resolved:
                if f.scanner == "pii":
                    pii_counts[f.segment_id] = pii_counts.get(f.segment_id, 0) + 1
            for seg_id, cnt in pii_counts.items():
                if cnt >= bulk_limit:
                    resolved.append(
                        RawFinding(
                            segment_id=seg_id,
                            start=0,
                            end=1,
                            category="BULK_PII_EXFILTRATION",
                            severity="critical",
                            scanner="pii",
                            confidence=0.99,
                            action="BLOCK",
                        )
                    )

        api_findings = [
            Finding(
                segment_id=f.segment_id,
                start=f.start,
                end=f.end,
                category=f.category,
                severity=f.severity,
                scanner=f.scanner,
                confidence=f.confidence,
            )
            for f in resolved
        ]

        has_block = any(f.action == "BLOCK" for f in resolved)
        if has_block:
            return InspectResponse(
                decision="BLOCK",
                policy_version=req.policy_version,
                findings=api_findings,
                sanitized_segments=[],
                mandatory_ok=True,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        has_mask = any(f.action == "MASK" for f in resolved)
        if not has_mask:
            return InspectResponse(
                decision="ALLOW",
                policy_version=req.policy_version,
                findings=[],
                sanitized_segments=list(req.segments),
                mandatory_ok=True,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        # Apply server-side masking deterministically
        by_seg: dict[str, list[RawFinding]] = {}
        for f in resolved:
            by_seg.setdefault(f.segment_id, []).append(f)

        counters: dict[str, int] = {}
        sanitized_segments: list[Segment] = []
        re_inspect_pairs: list[tuple[str, CanonicalText]] = []

        for seg in req.segments:
            masked_text = apply_masking(seg.text, by_seg.get(seg.id, []), counters)
            sanitized_segments.append(Segment(id=seg.id, role=seg.role, text=masked_text))
            re_inspect_pairs.append((seg.id, canonicalize(masked_text)))

        if req.tool_calls:
            for tc in req.tool_calls:
                masked_args = apply_masking(tc.arguments_json, by_seg.get(f"tool:{tc.id}", []), counters)
                re_inspect_pairs.append((f"tool:{tc.id}", canonicalize(masked_args)))

        # Re-inspect masked output per Blueprint Page 6 & 7
        re_ok, residual = await self._run_scanners(context, re_inspect_pairs, deadline_s, overrides)
        if not re_ok:
            return InspectResponse(
                decision="BLOCK",
                policy_version=req.policy_version,
                findings=api_findings,
                sanitized_segments=[],
                mandatory_ok=False,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        if residual:
            # Fail-safe escalation if residual PII/secret remains after masking
            return InspectResponse(
                decision="BLOCK",
                policy_version=req.policy_version,
                findings=api_findings,
                sanitized_segments=[],
                mandatory_ok=True,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        return InspectResponse(
            decision="MASK",
            policy_version=req.policy_version,
            findings=api_findings,
            sanitized_segments=sanitized_segments,
            mandatory_ok=True,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
