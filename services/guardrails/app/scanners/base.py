"""Scanner interface and normalized result types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from app.canonicalize import CanonicalText


class ScanStatus(str, Enum):
    OK = "OK"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass(frozen=True)
class RawFinding:
    segment_id: str
    start: int
    end: int
    category: str
    severity: Literal["low", "medium", "high", "critical"]
    scanner: str
    confidence: float
    action: Literal["MASK", "BLOCK"]


@dataclass(frozen=True)
class ScanResult:
    scanner_id: str
    version: str
    status: ScanStatus
    findings: list[RawFinding] = field(default_factory=list)
    duration_ms: int = 0


class Scanner(ABC):
    scanner_id: str
    version: str

    @abstractmethod
    async def inspect(
        self,
        context: dict[str, Any],
        segments: list[tuple[str, CanonicalText]],
        deadline_s: float,
    ) -> ScanResult:
        """Inspect segments within deadline_s and return normalized findings."""
