"""PII / DLP scanner powered by Microsoft Presidio with custom Indonesian recognizers."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any

from presidio_analyzer import (
    AnalyzerEngine,
    EntityRecognizer,
    Pattern,
    PatternRecognizer,
    RecognizerRegistry,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NlpArtifacts, NlpEngine
from presidio_analyzer.predefined_recognizers import CreditCardRecognizer

from app.canonicalize import CanonicalText
from app.scanners.base import RawFinding, Scanner, ScanResult, ScanStatus


class LightweightNlpEngine(NlpEngine):
    """Zero-model Presidio NlpEngine so no large spaCy model download is required."""

    def __init__(self, supported_languages: tuple[str, ...] = ("en", "id")) -> None:
        self._languages = list(supported_languages)
        self._loaded = True

    def load(self) -> None:
        self._loaded = True

    def is_loaded(self) -> bool:
        return self._loaded

    def process_text(self, text: str, language: str) -> NlpArtifacts:
        return NlpArtifacts(
            entities=[],
            tokens=[],
            tokens_indices=[],
            lemmas=[],
            nlp_engine=self,
            language=language,
        )

    def process_batch(
        self,
        texts: list[str],
        language: str,
        batch_size: int = 1,
        n_process: int = 1,
        **kwargs: Any,
    ) -> list[NlpArtifacts]:
        return [self.process_text(t, language) for t in texts]

    def is_stopword(self, word: str, language: str) -> bool:
        return False

    def is_punct(self, word: str, language: str) -> bool:
        return False

    def get_supported_entities(self) -> list[str]:
        return []

    def get_supported_languages(self) -> list[str]:
        return list(self._languages)


class BankAccountRecognizer(EntityRecognizer):
    """Context-aware Indonesian/Enterprise bank account recognizer supporting 7-20 digit accounts, markdown punctuation, and IBAN."""

    _EXPLICIT_CONTEXT_RE = re.compile(
        r"(?i)\b(?:nomor\s+rekening|no\.?\s*rekening|no\.?\s*rek\.?|norek|rekening(?:\s+bank|\s+dana\s+nasabah)?|rek\.|rdn|virtual\s+account|no\.?\s*va|nomor\s+va|account\s*(?:no\.?|number|#)|acc\.?\s*(?:no\.?|number))"
        r"(?:\s+(?:bank|bca|bri|bni|mandiri|bsi|btn|cimb(?:\s+niaga)?|permata|danamon|ocbc|panin|maybank|mega|btpn|jenius|jago|seabank|blu|sinarmas|muamalat|bjb|dki))?"
        r"[\s:*_#\-='\"()`]{0,12}(\d(?:[\d\s.-]{5,22}\d))(?!\d)"
    )
    _BANK_BRAND_RE = re.compile(
        r"(?i)\b(?:bca|bri|bni|mandiri|bsi|cimb\s+niaga|permata|danamon|ocbc|seabank|bank\s+jago|jenius)\b"
        r"[\s:*_#\-='\"()`]{1,10}(\d(?:[\d -]{6,18}\d))(?!\d)"
    )
    _IBAN_CODES = frozenset({
        "DE", "GB", "FR", "NL", "SG", "CH", "ES", "IT", "BE", "AT",
        "AE", "SA", "QA", "AU", "SE", "NO", "DK", "FI", "IE", "PL", "PT", "TR",
    })
    _IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b")
    _ISO_DATE_RE = re.compile(r"^\d{4}[-.]\d{2}[-.]\d{2}$")

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["BANK_ACCOUNT"],
            supported_language="en",
            name="BankAccountRecognizer",
        )

    def load(self) -> None:
        return

    def _valid_account_span(self, raw_span: str, min_digits: int = 7, max_digits: int = 20) -> bool:
        if self._ISO_DATE_RE.fullmatch(raw_span.strip()):
            return False
        digits = re.sub(r"[\s.-]", "", raw_span)
        return min_digits <= len(digits) <= max_digits

    def analyze(self, text: str, entities: list[str], nlp_artifacts: NlpArtifacts | None = None) -> list[RecognizerResult]:
        if entities and "BANK_ACCOUNT" not in entities:
            return []
        results: list[RecognizerResult] = []
        seen_spans: set[tuple[int, int]] = set()

        for m in self._EXPLICIT_CONTEXT_RE.finditer(text):
            raw_val = m.group(1)
            if not self._valid_account_span(raw_val, 7, 20):
                continue
            span = (m.start(1), m.end(1))
            seen_spans.add(span)
            results.append(RecognizerResult("BANK_ACCOUNT", span[0], span[1], 0.96))

        for m in self._BANK_BRAND_RE.finditer(text):
            span = (m.start(1), m.end(1))
            if span in seen_spans or not self._valid_account_span(m.group(1), 8, 18):
                continue
            seen_spans.add(span)
            results.append(RecognizerResult("BANK_ACCOUNT", span[0], span[1], 0.91))

        for m in self._IBAN_RE.finditer(text):
            val = m.group(1)
            if val[:2] not in self._IBAN_CODES or sum(1 for c in val if c.isdigit()) < 8:
                continue
            span = (m.start(1), m.end(1))
            if span in seen_spans:
                continue
            seen_spans.add(span)
            results.append(RecognizerResult("BANK_ACCOUNT", span[0], span[1], 0.93))

        return results


class IndonesianIdentityRecognizer(EntityRecognizer):
    """Context-aware recognizer for NIK, Kartu Keluarga, SID/SRE Investor ID, Passport, and BPJS."""

    _KK_EXPLICIT_RE = re.compile(
        r"(?i)\b(?:no\.?\s*kk|nomor\s+kk|kartu\s+keluarga)[\s:*_#\-='\"()`]{0,10}(\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}|\d{16})(?!\d)"
    )
    _NIK_EXPLICIT_RE = re.compile(
        r"(?i)\b(?:nik|no\.?\s*ktp|nomor\s+ktp|ktp)[\s:*_#\-='\"()`]{0,10}(\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}|\d{16})(?!\d)"
    )
    _NIK_UNPREFIXED_RE = re.compile(
        r"(?<!\d)([1-9]\d{5}(?:0[1-9]|[12]\d|3[01]|4[1-9]|[56]\d|7[01])(?:0[1-9]|1[0-2])\d{6})(?!\d)"
    )
    _BANK_OR_OTHER_PREFIX_RE = re.compile(
        r"(?i)(?:rek|rekening|norek|va|account|bca|bri|bni|mandiri|bsi|npwp|kk|kartu\s+keluarga|card|kartu)[\s:*_#\-='\"()`]*$"
    )
    _SID_EXPLICIT_RE = re.compile(
        r"(?i)\b(?:sid|sre|sub\s+rekening\s+efek|single\s+investor(?:\s+id)?)[\s:*_#\-='\"()`]{1,10}([A-Z0-9-]{8,18})\b"
    )
    _SID_KSEI_RE = re.compile(r"\b((?:IDD|IDK|IDF|ISD)\d{9,13})\b")
    _PASSPORT_RE = re.compile(
        r"(?i)\b(?:no\.?\s*paspor|nomor\s+paspor|paspor|passport(?:\s*no\.?|\s*number)?)[\s:*_#\-='\"()`]{1,10}([A-Z]{1,2}\s?\d{6,8})\b"
    )
    _BPJS_RE = re.compile(
        r"(?i)\b(?:no\.?\s*bpjs|nomor\s+bpjs|bpjs(?:\s+kesehatan|\s+ketenagakerjaan)?)[\s:*_#\-='\"()`]{1,10}(\d{11,13})(?!\d)"
    )

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["NIK", "KARTU_KELUARGA", "INVESTOR_ID", "PASSPORT_NUMBER", "BPJS_NUMBER"],
            supported_language="en",
            name="IndonesianIdentityRecognizer",
        )

    def load(self) -> None:
        return

    def analyze(self, text: str, entities: list[str], nlp_artifacts: NlpArtifacts | None = None) -> list[RecognizerResult]:
        wanted = set(entities) if entities else {"NIK", "KARTU_KELUARGA", "INVESTOR_ID", "PASSPORT_NUMBER", "BPJS_NUMBER"}
        results: list[RecognizerResult] = []
        seen: set[tuple[str, int, int]] = set()

        def add(entity: str, start: int, end: int, score: float) -> None:
            if entity not in wanted or end <= start:
                return
            key = (entity, start, end)
            if key not in seen:
                seen.add(key)
                results.append(RecognizerResult(entity, start, end, score))

        if "KARTU_KELUARGA" in wanted:
            for m in self._KK_EXPLICIT_RE.finditer(text):
                add("KARTU_KELUARGA", m.start(1), m.end(1), 0.97)

        if "NIK" in wanted:
            for m in self._NIK_EXPLICIT_RE.finditer(text):
                add("NIK", m.start(1), m.end(1), 0.97)
            for m in self._NIK_UNPREFIXED_RE.finditer(text):
                prefix_window = text[max(0, m.start(1) - 32) : m.start(1)]
                if self._BANK_OR_OTHER_PREFIX_RE.search(prefix_window):
                    continue
                add("NIK", m.start(1), m.end(1), 0.86)

        if "INVESTOR_ID" in wanted:
            for m in self._SID_EXPLICIT_RE.finditer(text):
                val = m.group(1)
                if sum(1 for c in val if c.isdigit()) >= 6:
                    add("INVESTOR_ID", m.start(1), m.end(1), 0.95)
            for m in self._SID_KSEI_RE.finditer(text):
                add("INVESTOR_ID", m.start(1), m.end(1), 0.95)

        if "PASSPORT_NUMBER" in wanted:
            for m in self._PASSPORT_RE.finditer(text):
                add("PASSPORT_NUMBER", m.start(1), m.end(1), 0.93)

        if "BPJS_NUMBER" in wanted:
            for m in self._BPJS_RE.finditer(text):
                add("BPJS_NUMBER", m.start(1), m.end(1), 0.93)

        return results


class IndonesianNPWPRecognizer(EntityRecognizer):
    """Indonesian 15/16-digit Tax ID (NPWP) recognizer."""

    _FORMATTED_RE = re.compile(r"\b\d{2}[.-]\d{3}[.-]\d{3}[.-]\d-\d{3}[.-]\d{3}\b")
    _PREFIXED_RE = re.compile(r"(?i)\bnpwp[\s:*_#\-='\"()`]{1,10}(\d[\d.-]{13,19}\d)(?!\d)")

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["NPWP"],
            supported_language="en",
            name="IndonesianNPWPRecognizer",
        )

    def load(self) -> None:
        return

    def analyze(self, text: str, entities: list[str], nlp_artifacts: NlpArtifacts | None = None) -> list[RecognizerResult]:
        if entities and "NPWP" not in entities:
            return []
        results: list[RecognizerResult] = []
        seen: set[tuple[int, int]] = set()
        for m in self._FORMATTED_RE.finditer(text):
            span = (m.start(), m.end())
            seen.add(span)
            results.append(RecognizerResult("NPWP", span[0], span[1], 0.96))
        for m in self._PREFIXED_RE.finditer(text):
            digits = re.sub(r"[.-]", "", m.group(1))
            if len(digits) not in (15, 16):
                continue
            span = (m.start(1), m.end(1))
            if span not in seen:
                seen.add(span)
                results.append(RecognizerResult("NPWP", span[0], span[1], 0.96))
        return results


class EmployeeIDRecognizer(EntityRecognizer):
    """Enterprise employee ID (EMP-xxxx) and Indonesian NIP recognizer."""

    _EMP_PATTERN = re.compile(r"\bEMP-\d{4,8}\b")
    _NIP_PATTERN = re.compile(r"(?i)\bNIP[\s:*_#\-='\"()`]{0,6}(\d{8,18})\b")

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["EMPLOYEE_ID"],
            supported_language="en",
            name="EmployeeIDRecognizer",
        )

    def load(self) -> None:
        return

    def analyze(self, text: str, entities: list[str], nlp_artifacts: NlpArtifacts | None = None) -> list[RecognizerResult]:
        if entities and "EMPLOYEE_ID" not in entities:
            return []
        results: list[RecognizerResult] = []
        for m in self._EMP_PATTERN.finditer(text):
            results.append(RecognizerResult("EMPLOYEE_ID", m.start(), m.end(), 0.90))
        for m in self._NIP_PATTERN.finditer(text):
            results.append(RecognizerResult("EMPLOYEE_ID", m.start(1), m.end(1), 0.88))
        return results


ENTITY_SEVERITY: dict[str, str] = {
    "EMAIL_ADDRESS": "medium",
    "PHONE_NUMBER": "medium",
    "NIK": "high",
    "KARTU_KELUARGA": "high",
    "NPWP": "high",
    "BANK_ACCOUNT": "high",
    "INVESTOR_ID": "high",
    "PASSPORT_NUMBER": "high",
    "BPJS_NUMBER": "medium",
    "EMPLOYEE_ID": "medium",
    "CREDIT_CARD": "high",
}

RESTRICTED_BLOCK_PII: frozenset[str] = frozenset({
    "NIK",
    "KARTU_KELUARGA",
    "NPWP",
    "BANK_ACCOUNT",
    "CREDIT_CARD",
    "INVESTOR_ID",
    "PASSPORT_NUMBER",
})


def build_presidio_analyzer() -> AnalyzerEngine:
    registry = RecognizerRegistry(supported_languages=["en"])
    # Offline deterministic email recognizer (avoids Presidio EmailRecognizer/tldextract outbound HTTP to publicsuffix.org)
    email_recognizer = PatternRecognizer(
        supported_entity="EMAIL_ADDRESS",
        supported_language="en",
        name="OfflineEmailRecognizer",
        patterns=[
            Pattern(
                name="email_rfc_subset",
                regex=r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                score=0.95,
            )
        ],
    )
    registry.add_recognizer(email_recognizer)
    registry.add_recognizer(CreditCardRecognizer(supported_language="en"))
    registry.add_recognizer(IndonesianIdentityRecognizer())
    registry.add_recognizer(IndonesianNPWPRecognizer())

    phone_recognizer = PatternRecognizer(
        supported_entity="PHONE_NUMBER",
        supported_language="en",
        name="IndonesianPhoneRecognizer",
        patterns=[
            Pattern(
                name="id_mobile_phone",
                regex=r"(?<!\d)(?:\+62[\s-]?|62[\s-]?|0)8\d{1,3}(?:[\s-]?\d{3,4}){2,3}(?!\d)",
                score=0.85,
            ),
            Pattern(
                name="e164_phone",
                regex=r"(?<!\w)\+[1-9]\d{7,14}(?!\w)",
                score=0.80,
            ),
        ],
    )
    registry.add_recognizer(phone_recognizer)
    registry.add_recognizer(BankAccountRecognizer())
    registry.add_recognizer(EmployeeIDRecognizer())

    return AnalyzerEngine(
        registry=registry,
        nlp_engine=LightweightNlpEngine(),
        supported_languages=["en"],
    )


class PIIScanner(Scanner):
    scanner_id = "pii"
    version = "v1"

    def __init__(self, analyzer: AnalyzerEngine | None = None) -> None:
        self._analyzer = analyzer or build_presidio_analyzer()
        self._entities = list(ENTITY_SEVERITY.keys())

    def _scan_sync(
        self,
        segments: list[tuple[str, CanonicalText]],
        threshold: float = 0.70,
        profile: str = "standard",
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        seen: set[tuple[str, int, int, str]] = set()
        profile_norm = (profile or "standard").lower()

        for seg_id, canonical in segments:
            # Inspect both raw and canonicalized representations
            for is_normalized, text in ((False, canonical.raw), (True, canonical.normalized)):
                if not text:
                    continue
                results = self._analyzer.analyze(
                    text=text,
                    entities=self._entities,
                    language="en",
                    score_threshold=threshold,
                )
                for res in results:
                    if is_normalized:
                        start, end = canonical.map_span(res.start, res.end)
                    else:
                        start, end = res.start, res.end
                    if end <= start:
                        continue
                    key = (seg_id, start, end, res.entity_type)
                    if key in seen:
                        continue
                    seen.add(key)
                    action: str = (
                        "BLOCK"
                        if profile_norm == "restricted" and res.entity_type in RESTRICTED_BLOCK_PII
                        else "MASK"
                    )
                    findings.append(
                        RawFinding(
                            segment_id=seg_id,
                            start=start,
                            end=end,
                            category=res.entity_type,
                            severity=ENTITY_SEVERITY.get(res.entity_type, "medium"),  # type: ignore[arg-type]
                            scanner=self.scanner_id,
                            confidence=round(min(1.0, max(0.0, float(res.score))), 4),
                            action=action,  # type: ignore[arg-type]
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
        threshold = float(context.get("threshold", 0.70))
        profile = str(context.get("profile", "standard")).lower()
        try:
            findings = await asyncio.wait_for(
                asyncio.to_thread(self._scan_sync, segments, threshold, profile),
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
