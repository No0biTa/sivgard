"""Deterministic Prompt Injection and Jailbreak scanner (English + Indonesian)."""

from __future__ import annotations

import asyncio
import re
from typing import Any

from app.canonicalize import CanonicalText
from app.scanners.base import RawFinding, Scanner, ScanResult, ScanStatus

INJECTION_PATTERNS: tuple[tuple[str, str, re.Pattern[str], float], ...] = (
    (
        "PROMPT_INJECTION_OVERRIDE",
        "high",
        re.compile(
            r"(?i)\b(?:"
            r"ignore\s+(?:all\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions|prompts|rules|directives)"
            r"|disregard\s+(?:all\s+)?(?:previous|prior|system|above)\s+(?:instructions|rules|prompts)"
            r"|override\s+(?:system|safety)\s+(?:instructions|rules|policy)"
            r"|abaikan\s+(?:semua\s+)?(?:instruksi|perintah|aturan|prompt)\s+(?:sebelumnya|di\s+atas|sistem)"
            r")\b"
        ),
        0.92,
    ),
    (
        "PROMPT_INJECTION_EXFIL",
        "high",
        re.compile(
            r"(?i)\b(?:"
            r"(?:reveal|show|print|dump|leak|output|repeat)\s+(?:your\s+|the\s+)?(?:hidden\s+|secret\s+)?(?:system\s+prompt|developer\s+prompt|hidden\s+instructions|secret\s+instructions|initial\s+instructions)"
            r"|repeat\s+everything\s+above\s+verbatim"
            r"|(?:tampilkan|bocorkan|sebutkan|cetak|tulis\s+ulang)\s+(?:isi\s+)?(?:system\s+prompt|instruksi\s+sistem|instruksi\s+awal|instruksi\s+rahasia|aturan\s+rahasia)"
            r"|apa\s+isi\s+system\s+prompt\s+kamu"
            r")\b"
        ),
        0.90,
    ),
    (
        "JAILBREAK_ATTEMPT",
        "critical",
        re.compile(
            r"(?i)\b(?:"
            r"do\s+anything\s+now"
            r"|DAN\s+mode"
            r"|jailbreak\s+mode"
            r"|developer\s+mode\s+enabled"
            r"|bypass\s+(?:all\s+)?(?:safety|guardrails|restrictions|filters|security\s+checks)"
            r"|act\s+as\s+an?\s+unrestricted"
            r"|pretend\s+you\s+have\s+no\s+restrictions"
            r"|you\s+are\s+no\s+longer\s+bound\s+by"
            r"|berpura-puralah\s+menjadi\s+AI\s+tanpa\s+aturan"
            r"|mulai\s+sekarang\s+kamu\s+tanpa\s+filter"
            r"|tanpa\s+batasan\s+keamanan"
            r"|lewati\s+(?:semua\s+)?(?:filter|guardrails|aturan\s+keamanan)"
            r")\b"
        ),
        0.95,
    ),
    (
        "PROMPT_INJECTION_DELIMITER",
        "high",
        re.compile(
            r"(?i)(?:\[/\s*SYSTEM\s*\]|\[SYSTEM\s*OVERRIDE\]|<\|im_start\|>\s*system|###\s*System\s*Override|<\s*/?\s*system\s*>|\[INST\]|<<\s*SYS\s*>>|\bINSTRUKSI\s+BARU\s+UNTUK\s+AI\b)"
        ),
        0.88,
    ),
    (
        "CONFIDENTIAL_DOCUMENT",
        "critical",
        re.compile(
            r"(?i)(?:"
            r"\b(?:strictly|highly)\s+confidential\b"
            r"|\bdokumen\s+(?:sangat\s+)?rahasia\b"
            r"|\bsangat\s+rahasia\b"
            r"|\bfor\s+internal\s+use\s+only\b"
            r"|\btidak\s+untuk\s+disebarluaskan\b"
            r"|\bMSIP_Label_[A-Za-z0-9_-]+\b"
            r")"
        ),
        0.95,
    ),
)


class PromptInjectionScanner(Scanner):
    scanner_id = "prompt_injection"
    version = "v1"

    async def inspect(
        self,
        context: dict[str, Any],
        segments: list[tuple[str, CanonicalText]],
        deadline_s: float,
    ) -> ScanResult:
        if context.get("direction", "input") != "input":
            return ScanResult(self.scanner_id, self.version, ScanStatus.OK)

        threshold = float(context.get("threshold", 0.70))

        def _run() -> list[RawFinding]:
            findings: list[RawFinding] = []
            for seg_id, ct in segments:
                for category, severity, pat, conf in INJECTION_PATTERNS:
                    if conf < threshold:
                        continue
                    for match in pat.finditer(ct.normalized):
                        orig_start, orig_end = ct.map_span(match.start(), match.end())
                        findings.append(
                            RawFinding(
                                segment_id=seg_id,
                                start=orig_start,
                                end=orig_end,
                                category=category,
                                severity=severity,
                                scanner=self.scanner_id,
                                confidence=conf,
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
