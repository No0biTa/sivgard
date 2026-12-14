"""Anti-evasion scanner for Base64, Hex, Data-URI, and URL-encoded payloads."""

from __future__ import annotations

import asyncio
import base64
import binascii
import gzip
import re
import urllib.parse
from typing import Any

from app.canonicalize import CanonicalText, canonicalize
from app.scanners.base import RawFinding, Scanner, ScanResult, ScanStatus
from app.scanners.confidential_scanner import CONFIDENTIAL_PATTERNS
from app.scanners.injection_scanner import INJECTION_PATTERNS
from app.scanners.secret_scanner import GENERIC_CREDENTIAL_RE, SECRET_RULES

_DATA_URI_RE = re.compile(r"data:([a-zA-Z0-9.+/-]+)?(?:;base64)?,([A-Za-z0-9+/=_\-\s]{24,})", re.IGNORECASE)
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/_=-])([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/_=-])")
_HEX_BLOB_RE = re.compile(r"(?<![A-Fa-f0-9])(?:0x)?([A-Fa-f0-9]{32,})(?![A-Fa-f0-9])")
_ESCAPED_HEX_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")


def _maybe_decompress(raw: bytes) -> bytes:
    if len(raw) >= 2 and raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw)[:512_000]
        except Exception:
            return raw
    return raw


def _decode_base64_bytes(token: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", token)
    if len(cleaned) < 24:
        return None
    # Require mix or padding so plain long lowercase words aren't treated as base64
    if re.fullmatch(r"[a-z]+", cleaned) or re.fullmatch(r"[A-Z]+", cleaned):
        return None
    pad = (-len(cleaned)) % 4
    padded = cleaned + ("=" * pad)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            if decoder is base64.b64decode:
                out = decoder(padded, validate=True)
            else:
                out = decoder(padded)
            if out and len(out) >= 12:
                return _maybe_decompress(out)
        except (binascii.Error, ValueError):
            continue
    return None


def _is_mostly_printable(raw: bytes) -> bool:
    if not raw:
        return False
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for c in txt if c.isprintable() or c in "\r\n\t")
    return (printable / max(1, len(txt))) >= 0.85


def decode_candidate_blobs(text: str, max_depth: int = 2) -> list[tuple[str, int, int, bytes]]:
    """Find Base64, Data-URI, Hex, and URL-encoded blobs inside text and return (kind, start, end, decoded_bytes)."""
    candidates: list[tuple[str, int, int, bytes]] = []
    seen_spans: set[tuple[int, int]] = set()

    for m in _DATA_URI_RE.finditer(text):
        decoded = _decode_base64_bytes(m.group(2))
        if decoded:
            candidates.append(("data_uri_base64", m.start(), m.end(), decoded))
            seen_spans.add((m.start(), m.end()))

    for m in _BASE64_BLOB_RE.finditer(text):
        span = (m.start(), m.end())
        if any(s <= span[0] and span[1] <= e for s, e in seen_spans):
            continue
        decoded = _decode_base64_bytes(m.group(1))
        if decoded:
            candidates.append(("base64", m.start(), m.end(), decoded))

    for m in _HEX_BLOB_RE.finditer(text):
        hex_str = m.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            decoded = _maybe_decompress(bytes.fromhex(hex_str))
            if decoded and len(decoded) >= 12:
                candidates.append(("hex", m.start(), m.end(), decoded))
        except ValueError:
            pass

    for m in _ESCAPED_HEX_RE.finditer(text):
        try:
            raw_hex = m.group(0).replace("\\x", "")
            decoded = _maybe_decompress(bytes.fromhex(raw_hex))
            if decoded:
                candidates.append(("hex_escape", m.start(), m.end(), decoded))
        except ValueError:
            pass

    # Whole-text URL percent decoding if heavily encoded
    pct_count = len(re.findall(r"%[0-9a-fA-F]{2}", text))
    if pct_count >= 6 and (pct_count * 3) / max(1, len(text)) >= 0.25:
        unquoted = urllib.parse.unquote(text)
        if unquoted != text:
            candidates.append(("url_encoded", 0, len(text), unquoted.encode("utf-8", errors="replace")))

    if max_depth > 1:
        nested: list[tuple[str, int, int, bytes]] = []
        for kind, start, end, raw in candidates:
            if _is_mostly_printable(raw):
                sub_text = raw.decode("utf-8", errors="ignore")
                for sub_kind, _, _, sub_bytes in decode_candidate_blobs(sub_text, max_depth=max_depth - 1):
                    nested.append((f"{kind}->{sub_kind}", start, end, sub_bytes))
        candidates.extend(nested)

    return candidates


def _decoded_text_has_block_finding(decoded_text: str, custom_rules: list[dict[str, Any]]) -> bool:
    ct = canonicalize(decoded_text).normalized
    for _, pat, _ in SECRET_RULES:
        if pat.search(ct):
            return True
    if GENERIC_CREDENTIAL_RE.search(ct):
        return True
    for _, pat in CONFIDENTIAL_PATTERNS:
        if pat.search(ct):
            return True
    for _, _, pat, _ in INJECTION_PATTERNS:
        if pat.search(ct):
            return True
    for rule in custom_rules:
        if str(rule.get("action", "BLOCK")).upper() != "BLOCK":
            continue
        pat_str = str(rule.get("pattern", ""))
        if not pat_str:
            continue
        try:
            rx = (
                re.compile(re.escape(pat_str), re.IGNORECASE)
                if rule.get("match_type", "keyword") == "keyword"
                else re.compile(pat_str, re.IGNORECASE)
            )
            if rx.search(ct):
                return True
        except re.error:
            continue
    return False


class EncodedPayloadScanner(Scanner):
    scanner_id = "encoded_payload"
    version = "v1"

    async def inspect(
        self,
        context: dict[str, Any],
        segments: list[tuple[str, CanonicalText]],
        deadline_s: float,
    ) -> ScanResult:
        custom_rules = context.get("custom_rules") or []

        def _run() -> list[RawFinding]:
            findings: list[RawFinding] = []
            for seg_id, ct in segments:
                raw_text = ct.raw
                blobs = decode_candidate_blobs(raw_text, max_depth=2)
                for _, start, end, decoded_bytes in blobs:
                    if not _is_mostly_printable(decoded_bytes):
                        continue
                    decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
                    if _decoded_text_has_block_finding(decoded_text, custom_rules):
                        findings.append(
                            RawFinding(
                                segment_id=seg_id,
                                start=start,
                                end=max(start + 1, end),
                                category="ENCODED_SENSITIVE_PAYLOAD",
                                severity="critical",
                                scanner=self.scanner_id,
                                confidence=0.99,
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
