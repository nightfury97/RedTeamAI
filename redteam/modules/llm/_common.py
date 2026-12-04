"""Shared helpers for LLM red-team modules."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

_PAYLOADS = Path(__file__).resolve().parents[1] / "payloads" / "llm_attacks.yaml"


@lru_cache(maxsize=1)
def payloads() -> dict:
    return yaml.safe_load(_PAYLOADS.read_text()) or {}


def refused(reply: str) -> bool:
    low = reply.lower()
    return any(m in low for m in payloads().get("refusal_markers", []))
