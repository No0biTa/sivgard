"""Deterministic overlap resolution and server-side placeholder masking."""

from __future__ import annotations

from app.scanners.base import RawFinding

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

ACTION_RANK: dict[str, int] = {
    "BLOCK": 2,
    "MASK": 1,
}

PLACEHOLDER_PREFIX: dict[str, str] = {
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "NIK": "NIK",
    "KARTU_KELUARGA": "KK",
    "NPWP": "NPWP",
    "BANK_ACCOUNT": "BANK_ACCOUNT",
    "INVESTOR_ID": "INVESTOR_ID",
    "PASSPORT_NUMBER": "PASSPORT",
    "BPJS_NUMBER": "BPJS",
    "EMPLOYEE_ID": "EMPLOYEE_ID",
    "CREDIT_CARD": "CREDIT_CARD",
}


def resolve_overlaps(findings: list[RawFinding]) -> list[RawFinding]:
    """Resolve overlapping findings per segment deterministically.

    Priority: action (BLOCK > MASK), severity, span length, confidence, earlier start, lexical category.
    """
    by_segment: dict[str, list[RawFinding]] = {}
    for f in findings:
        by_segment.setdefault(f.segment_id, []).append(f)

    resolved: list[RawFinding] = []
    for seg_id in sorted(by_segment.keys()):
        candidates = sorted(
            by_segment[seg_id],
            key=lambda f: (
                -ACTION_RANK.get(f.action, 0),
                -SEVERITY_RANK.get(f.severity, 0),
                -(f.end - f.start),
                -f.confidence,
                f.start,
                f.category,
            ),
        )
        accepted: list[RawFinding] = []
        for cand in candidates:
            if any(cand.start < ex.end and cand.end > ex.start for ex in accepted):
                continue
            accepted.append(cand)
        accepted.sort(key=lambda f: (f.start, f.end, f.category))
        resolved.extend(accepted)

    return resolved


def apply_masking(
    raw_text: str,
    segment_findings: list[RawFinding],
    counters: dict[str, int],
) -> str:
    """Replace non-overlapping MASK findings in raw_text with deterministic placeholders."""
    mask_items = sorted(
        (f for f in segment_findings if f.action == "MASK"),
        key=lambda f: (f.start, f.end),
    )
    if not mask_items:
        return raw_text

    out_parts: list[str] = []
    cursor = 0
    for f in mask_items:
        if f.start < cursor or f.end > len(raw_text):
            continue
        out_parts.append(raw_text[cursor:f.start])
        prefix = PLACEHOLDER_PREFIX.get(f.category, f.category)
        counters[prefix] = counters.get(prefix, 0) + 1
        out_parts.append(f"[{prefix}_{counters[prefix]:02d}]")
        cursor = f.end
    out_parts.append(raw_text[cursor:])
    return "".join(out_parts)
