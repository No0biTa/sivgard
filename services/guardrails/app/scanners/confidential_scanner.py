"""Confidential document classification and sensitive filename guardrails scanner."""

from __future__ import annotations

import asyncio
import os
import re
from typing import Any

from app.canonicalize import CanonicalText
from app.scanners.base import RawFinding, Scanner, ScanResult, ScanStatus

CONFIDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "CONFIDENTIAL_DOCUMENT",
        re.compile(
            r"(?is)(?:"
            r"\b(?:strictly|highly|private\s*(?:&|and))\s+confidential\b"
            r"|\bconfidential(?:\s+(?:document|information|data|memo|report|notice|only))?\b"
            r"|\btop\s+secret\b"
            r"|\bsecret\s+(?:document|memo|report)\b"
            r"|\binternal\s+use\s+only\b"
            r"|\bfor\s+internal\s+use\s+only\b"
            r"|\bdo\s+not\s+(?:distribute|share|forward|disclose)\b"
            r"|\bnon[-\s]?disclosure\s+agreement\b"
            r"|\bclassified\s+(?:document|material|information)\b"
            r"|\bsangat\s+rahasia\b"
            r"|\bdokumen\s+rahasia\b"
            r"|\brahasia\s+(?:perusahaan|negara|internal|pribadi)\b"
            r"|\brahasia\b"
            r"|\bkhusus\s+internal\b"
            r"|\btidak\s+untuk\s+disebarluaskan\b"
            r"|\bmilik\s+perusahaan\b"
            r"|\bMSIP_Label_[A-Za-z0-9_-]+\b"
            r"|\bSensitivity\s*[:=]\s*(?:Confidential|Highly\s+Confidential|Restricted|Secret|Rahasia)\b"
            r")"
        ),
    ),
    (
        "CONFIDENTIAL_DOCUMENT",
        re.compile(
            r"(?:"
            r"\bINTERNAL\s+ONLY\b"
            r"|(?i)\[\s*internal\s+only\s*\]"
            r"|(?i)\b(?:classification|sensitivity|klasifikasi|status)\s*[:=-]\s*internal\s+only\b"
            r")"
        ),
    ),
)

SENSITIVE_EXTENSIONS = {
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ovpn",
    ".ppk",
}

SENSITIVE_BASENAMES = (
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials",
    ".htpasswd",
    ".npmrc",
    ".pypirc",
)

SENSITIVE_FILENAME_KEYWORDS = re.compile(
    r"(?i)(?:confidential|rahasia|sangat[_-]?rahasia|top[_-]?secret|restricted|internal[_-]?only|payroll|gaji[_-]?karyawan|salary[_-]?slip|private[_-]?key)"
)


def detect_sensitive_filename(filename: str) -> str | None:
    """Return finding category if filename or extension is inherently blocked."""
    base = os.path.basename(filename or "").strip()
    if not base:
        return None
    lower = base.lower()
    _, ext = os.path.splitext(lower)
    if ext in SENSITIVE_EXTENSIONS or any(lower == b or lower.startswith(b + ".") for b in SENSITIVE_BASENAMES):
        return "BLOCKED_SENSITIVE_FILE_TYPE"
    if lower == ".env" or lower.startswith(".env."):
        return "BLOCKED_SENSITIVE_FILE_TYPE"
    if SENSITIVE_FILENAME_KEYWORDS.search(lower):
        return "CONFIDENTIAL_DOCUMENT"
    return None


class ConfidentialDocumentScanner(Scanner):
    scanner_id = "confidential"
    version = "v1"

    async def inspect(
        self,
        context: dict[str, Any],
        segments: list[tuple[str, CanonicalText]],
        deadline_s: float,
    ) -> ScanResult:
        def _run() -> list[RawFinding]:
            findings: list[RawFinding] = []
            for seg_id, ct in segments:
                for category, pattern in CONFIDENTIAL_PATTERNS:
                    for match in pattern.finditer(ct.normalized):
                        if match.start() == match.end():
                            continue
                        orig_start, orig_end = ct.map_span(match.start(), match.end())
                        findings.append(
                            RawFinding(
                                segment_id=seg_id,
                                start=orig_start,
                                end=orig_end,
                                category=category,
                                severity="critical",
                                scanner=self.scanner_id,
                                confidence=0.98,
                                action="BLOCK",
                            )
                        )
            return findings

        try:
            findings = await asyncio.wait_for(asyncio.to_thread(_run), timeout=deadline_s)
            return ScanResult(self.scanner_id, self.version, ScanStatus.OK, findings)
        except TimeoutError:
            return ScanResult(self.scanner_id, self.version, ScanStatus.TIMEOUT)
        except Exception:  # noqa: BLE001
            return ScanResult(self.scanner_id, self.version, ScanStatus.ERROR)
