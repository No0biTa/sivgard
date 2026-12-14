"""Dynamic per-tenant custom keyword and regex guardrail scanner."""

from __future__ import annotations

import asyncio
import re
from typing import Any

from app.canonicalize import CanonicalText
from app.scanners.base import RawFinding, Scanner, ScanResult, ScanStatus


class CustomRulesScanner(Scanner):
    scanner_id = "custom_rules"
    version = "v1"

    async def inspect(
        self,
        context: dict[str, Any],
        segments: list[tuple[str, CanonicalText]],
        deadline_s: float,
    ) -> ScanResult:
        rules = context.get("custom_rules") or []
        direction = context.get("direction", "input")
        if not rules:
            return ScanResult(self.scanner_id, self.version, ScanStatus.OK)

        def _run() -> list[RawFinding]:
            findings: list[RawFinding] = []
            compiled: list[tuple[dict[str, Any], re.Pattern[str]]] = []
            for rule in rules:
                r_dir = rule.get("direction", "both")
                if r_dir not in ("both", direction):
                    continue
                pattern = str(rule.get("pattern", ""))
                if not pattern:
                    continue
                match_type = rule.get("match_type", "keyword")
                try:
                    regex = (
                        re.compile(re.escape(pattern), re.IGNORECASE)
                        if match_type == "keyword"
                        else re.compile(pattern, re.IGNORECASE)
                    )
                    compiled.append((rule, regex))
                except re.error:
                    continue

            for seg_id, ct in segments:
                for rule, regex in compiled:
                    category = str(rule.get("category") or "CUSTOM_POLICY").upper()
                    severity = str(rule.get("severity") or "high")
                    action = str(rule.get("action") or "BLOCK").upper()
                    if action not in ("BLOCK", "MASK"):
                        action = "BLOCK"
                    for match in regex.finditer(ct.normalized):
                        if match.start() == match.end():
                            continue
                        orig_start, orig_end = ct.map_span(match.start(), match.end())
                        findings.append(
                            RawFinding(
                                segment_id=seg_id,
                                start=orig_start,
                                end=orig_end,
                                category=category,
                                severity=severity,
                                scanner=self.scanner_id,
                                confidence=1.0,
                                action=action,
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
