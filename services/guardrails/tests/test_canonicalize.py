"""Tests for Unicode canonicalization and raw span offset mapping."""

from __future__ import annotations

from app.canonicalize import canonicalize


def test_fullwidth_and_zero_width_roundtrip() -> None:
    raw = "NIK:\u200b ３１７１２３０５０８９５０００１!"
    c = canonicalize(raw)
    assert c.normalized == "NIK: 3171230508950001!"

    idx = c.normalized.index("3171230508950001")
    raw_start, raw_end = c.map_span(idx, idx + 16)
    assert raw[raw_start:raw_end] == "３１７１２３０５０８９５０００１"


def test_zero_width_inside_token_maps_full_span() -> None:
    raw = "sk-proj-\u200babcdefghijklmnopqr\u200dstuv"
    c = canonicalize(raw)
    assert c.normalized == "sk-proj-abcdefghijklmnopqrstuv"

    raw_start, raw_end = c.map_span(0, len(c.normalized))
    assert raw[raw_start:raw_end] == raw
