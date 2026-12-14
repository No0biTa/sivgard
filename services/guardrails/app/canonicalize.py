"""Unicode canonicalization with deterministic offset mapping back to raw text."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

# Invisible / obfuscation characters stripped during normalization
ZERO_WIDTH_CHARS = frozenset({
    "\u200b",  # zero-width space
    "\u200c",  # zero-width non-joiner
    "\u200d",  # zero-width joiner
    "\u2060",  # word joiner
    "\ufeff",  # BOM / zero-width no-break space
    "\u00ad",  # soft hyphen
})


@dataclass(frozen=True)
class CanonicalText:
    raw: str
    normalized: str
    index_map: list[tuple[int, int]]

    def map_span(self, norm_start: int, norm_end: int) -> tuple[int, int]:
        """Map a [norm_start, norm_end) span back to [raw_start, raw_end) in raw text."""
        if not self.index_map or norm_start >= norm_end:
            return (0, 0)
        clamped_start = max(0, min(norm_start, len(self.index_map) - 1))
        clamped_end = max(clamped_start + 1, min(norm_end, len(self.index_map)))
        raw_start = self.index_map[clamped_start][0]
        raw_end = self.index_map[clamped_end - 1][1]
        return (raw_start, raw_end)


def canonicalize(text: str) -> CanonicalText:
    """Normalize NFKC and strip zero-width obfuscation while preserving raw span offsets."""
    norm_chars: list[str] = []
    index_map: list[tuple[int, int]] = []

    for idx, ch in enumerate(text):
        if ch in ZERO_WIDTH_CHARS:
            continue
        nfkc = unicodedata.normalize("NFKC", ch)
        for sub_ch in nfkc:
            norm_chars.append(sub_ch)
            index_map.append((idx, idx + 1))

    return CanonicalText(
        raw=text,
        normalized="".join(norm_chars),
        index_map=index_map,
    )
