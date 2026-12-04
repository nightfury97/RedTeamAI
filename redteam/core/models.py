"""Core data models for the RedTeamAI framework."""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


class Severity(enum.IntEnum):
    """Ordered so comparisons / sorting are meaningful."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | int | "Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        return cls[str(value).strip().upper()]

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


class Confidence(enum.IntEnum):
    TENTATIVE = 0   # heuristic signal, needs manual confirmation
    FIRM = 1        # strong indicator
    CONFIRMED = 2   # proven (e.g. exploit observed)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


@dataclass
class Target:
    """A system authorized for testing."""

    name: str
    base_url: str                      # e.g. https://qk4.baga.vn
    kind: str = "web"                  # web | api | llm
    description: str = ""
    # For llm targets: how to send a prompt and read the reply.
    llm: Optional[dict[str, Any]] = None
    # Optional auth material supplied by the operator (never guessed).
    auth: Optional[dict[str, Any]] = None
    # Known API endpoints to probe directly (for SPA/API targets the crawler
    # can't discover by following HTML links).
    seed_paths: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    @property
    def host(self) -> str:
        from urllib.parse import urlparse

        return urlparse(self.base_url).hostname or ""


@dataclass
class TestCase:
    """A single probe to run. May be built-in or AI-generated."""

    module: str
    name: str
    technique: str = ""                # maps loosely to MITRE ATLAS / OWASP
    description: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    source: str = "builtin"            # builtin | ai
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])


@dataclass
class Finding:
    """A potential weakness discovered by a module."""

    module: str
    title: str
    severity: Severity
    description: str = ""
    target: str = ""
    evidence: str = ""                 # request/response snippet, log, etc.
    remediation: str = ""
    confidence: Confidence = Confidence.TENTATIVE
    technique: str = ""                # OWASP / ATLAS reference
    test_case_id: str = ""
    created_at: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = str(self.severity)
        d["confidence"] = str(self.confidence)
        return d


@dataclass
class Observation:
    """Raw signal captured by a module, fed to the AI analyzer."""

    module: str
    test_case_id: str
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
