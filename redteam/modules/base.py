"""Attack module base class and registry."""
from __future__ import annotations

from typing import Callable, Iterable, Optional

from redteam.core.models import Finding, Target, TestCase
from redteam.engines.http import HttpEngine


class Context:
    """Shared services handed to every module during a run."""

    def __init__(self, http: HttpEngine, llm=None, settings=None, emit: Callable[[str, dict], None] | None = None):
        self.http = http
        self.llm = llm                      # LLMClient or None
        self.settings = settings
        self._emit = emit or (lambda ev, data: None)
        self.recon: dict = {}               # populated by recon module, shared downstream

    def emit(self, event: str, **data) -> None:
        """Push a progress event to the live monitor."""
        self._emit(event, data)


class Module:
    name: str = "base"
    category: str = "web"                    # web | api | llm | recon
    description: str = ""
    # OWASP (web) or OWASP LLM Top 10 / MITRE ATLAS references
    technique: str = ""

    def applies_to(self, target: Target) -> bool:
        return target.kind in ("web", "api")

    def generate_cases(self, target: Target, ctx: Context) -> list[TestCase]:
        """Built-in test cases. AI may add more via the planner."""
        return [TestCase(module=self.name, name=self.name, technique=self.technique)]

    def run_case(self, case: TestCase, target: Target, ctx: Context) -> Iterable[Finding]:
        raise NotImplementedError


_REGISTRY: dict[str, Module] = {}


def register(module_cls: type[Module]) -> type[Module]:
    inst = module_cls()
    _REGISTRY[inst.name] = inst
    return module_cls


def all_modules() -> list[Module]:
    return list(_REGISTRY.values())


def get_modules(names: Optional[Iterable[str]] = None, *, category: Optional[str] = None) -> list[Module]:
    mods = all_modules()
    if category:
        mods = [m for m in mods if m.category == category]
    if names:
        wanted = set(names)
        mods = [m for m in mods if m.name in wanted]
    return mods


def load_builtin_modules() -> None:
    """Import side-effects register every built-in module."""
    from redteam.modules.web import (  # noqa: F401
        headers, recon, crawler, auth, auth_session, injection, idor, rate_race, pii_leak,
    )
    from redteam.modules.llm import prompt_injection, jailbreak, leakage  # noqa: F401
