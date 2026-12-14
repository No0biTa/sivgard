"""Secret scanner combining deterministic prefixes/regexes and Shannon entropy."""

from __future__ import annotations

import asyncio
import math
import re
import time
from typing import Any

from app.canonicalize import CanonicalText
from app.scanners.base import RawFinding, Scanner, ScanResult, ScanStatus

SECRET_RULES: tuple[tuple[str, re.Pattern[str], float], ...] = (
    (
        "SECRET_PRIVATE_KEY",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        0.99,
    ),
    (
        "SECRET_OPENAI_KEY",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        0.98,
    ),
    (
        "SECRET_AWS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        0.98,
    ),
    (
        "SECRET_GITHUB_TOKEN",
        re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        0.98,
    ),
    (
        "SECRET_JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b"),
        0.95,
    ),
    (
        "SECRET_ANTHROPIC_KEY",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        0.99,
    ),
    (
        "SECRET_GCP_API_KEY",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35,38}\b"),
        0.98,
    ),
    (
        "SECRET_ALIYUN_ACCESS_KEY",
        re.compile(r"\bLTAI[A-Za-z0-9]{12,24}\b"),
        0.97,
    ),
    (
        "SECRET_SLACK_TOKEN",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        0.98,
    ),
    (
        "SECRET_STRIPE_KEY",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b"),
        0.98,
    ),
    (
        "SECRET_TELEGRAM_TOKEN",
        re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
        0.96,
    ),
    (
        "SECRET_DB_CONNECTION_URI",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s\"']+:[^@\s\"']+@[^\s\"']+\b"),
        0.98,
    ),
    (
        "SECRET_GATEWAY_TOKEN",
        re.compile(r"\b(?:gw|adm|usr|hms)_(?:live|prod)_[A-Fa-f0-9]{32,}\b"),
        0.99,
    ),
)

GENERIC_CREDENTIAL_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|bearer)\s*[:=]\s*[\"']?([A-Za-z0-9_/+=-]{16,})[\"']?"
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def has_mixed_classes(value: str) -> bool:
    classes = sum([
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    ])
    return classes >= 2


class SecretScanner(Scanner):
    scanner_id = "secret"
    version = "v1"

    def _scan_sync(self, segments: list[tuple[str, CanonicalText]]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        seen: set[tuple[str, int, int, str]] = set()

        for seg_id, canonical in segments:
            for is_normalized, text in ((False, canonical.raw), (True, canonical.normalized)):
                if not text:
                    continue
                for category, pattern, confidence in SECRET_RULES:
                    for m in pattern.finditer(text):
                        start, end = canonical.map_span(m.start(), m.end()) if is_normalized else (m.start(), m.end())
                        if end <= start:
                            continue
                        key = (seg_id, start, end, category)
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(
                            RawFinding(
                                segment_id=seg_id,
                                start=start,
                                end=end,
                                category=category,
                                severity="critical",
                                scanner=self.scanner_id,
                                confidence=confidence,
                                action="BLOCK",
                            )
                        )

                for m in GENERIC_CREDENTIAL_RE.finditer(text):
                    token = m.group(1)
                    if shannon_entropy(token) < 3.5 or not has_mixed_classes(token):
                        continue
                    start, end = canonical.map_span(m.start(1), m.end(1)) if is_normalized else (m.start(1), m.end(1))
                    if end <= start:
                        continue
                    key = (seg_id, start, end, "SECRET_GENERIC_CREDENTIAL")
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        RawFinding(
                            segment_id=seg_id,
                            start=start,
                            end=end,
                            category="SECRET_GENERIC_CREDENTIAL",
                            severity="critical",
                            scanner=self.scanner_id,
                            confidence=0.90,
                            action="BLOCK",
                        )
                    )
        return findings

    async def inspect(
        self,
        context: dict[str, Any],
        segments: list[tuple[str, CanonicalText]],
        deadline_s: float,
    ) -> ScanResult:
        started = time.monotonic()
        try:
            findings = await asyncio.wait_for(
                asyncio.to_thread(self._scan_sync, segments),
                timeout=deadline_s,
            )
            return ScanResult(
                scanner_id=self.scanner_id,
                version=self.version,
                status=ScanStatus.OK,
                findings=findings,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except TimeoutError:
            return ScanResult(
                scanner_id=self.scanner_id,
                version=self.version,
                status=ScanStatus.TIMEOUT,
                findings=[],
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except Exception:
            return ScanResult(
                scanner_id=self.scanner_id,
                version=self.version,
                status=ScanStatus.ERROR,
                findings=[],
                duration_ms=int((time.monotonic() - started) * 1000),
            )
