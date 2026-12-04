"""Scope / authorization guard.

A red-team tool must only touch systems it is explicitly allowed to touch.
Every outbound request in this framework is checked against the scope before
it is sent. There is no "disable the guard" flag by design: to test a host you
add it to the scope file, which is an auditable, deliberate act.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml


class ScopeError(PermissionError):
    """Raised when a request falls outside the authorized scope."""


@dataclass
class ScopeRule:
    host: str                                  # exact host or glob, e.g. *.baga.vn
    allow_paths: list[str] = field(default_factory=lambda: ["/*"])
    deny_paths: list[str] = field(default_factory=list)
    note: str = ""

    def matches_host(self, host: str) -> bool:
        return fnmatch.fnmatch(host.lower(), self.host.lower())

    def allows_path(self, path: str) -> bool:
        path = path or "/"
        if any(fnmatch.fnmatch(path, d) for d in self.deny_paths):
            return False
        return any(fnmatch.fnmatch(path, a) for a in self.allow_paths)


@dataclass
class Scope:
    rules: list[ScopeRule] = field(default_factory=list)
    # Global safety switches.
    safe_mode: bool = True          # forbids known-destructive payloads
    max_requests_per_host: int = 2000
    allow_private_ranges: bool = True   # local docker/tunnel targets are private

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        p = Path(path)
        if not p.exists():
            raise ScopeError(
                f"Scope file not found: {p}. Create one from config/scope.example.yaml "
                "and list only systems you are authorized to test."
            )
        data = yaml.safe_load(p.read_text()) or {}
        rules = [
            ScopeRule(
                host=r["host"],
                allow_paths=r.get("allow_paths", ["/*"]),
                deny_paths=r.get("deny_paths", []),
                note=r.get("note", ""),
            )
            for r in data.get("targets", [])
        ]
        return cls(
            rules=rules,
            safe_mode=data.get("safe_mode", True),
            max_requests_per_host=data.get("max_requests_per_host", 2000),
            allow_private_ranges=data.get("allow_private_ranges", True),
        )

    # -- enforcement -------------------------------------------------------
    def check_url(self, url: str) -> None:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        path = parsed.path or "/"
        if not host:
            raise ScopeError(f"Refusing request with no host: {url!r}")

        matched = [r for r in self.rules if r.matches_host(host)]
        if not matched:
            raise ScopeError(
                f"Host {host!r} is NOT in scope. Add it to the scope file to authorize testing."
            )
        if not any(r.allows_path(path) for r in matched):
            raise ScopeError(f"Path {path!r} on {host!r} is out of scope (denied or not allowed).")

    def in_scope(self, url: str) -> bool:
        try:
            self.check_url(url)
            return True
        except ScopeError:
            return False

    def describe(self) -> str:
        lines = [f"safe_mode={self.safe_mode}  max_requests_per_host={self.max_requests_per_host}"]
        for r in self.rules:
            lines.append(f"  • {r.host}  allow={r.allow_paths} deny={r.deny_paths} {('# ' + r.note) if r.note else ''}")
        if not self.rules:
            lines.append("  (no targets authorized)")
        return "\n".join(lines)
