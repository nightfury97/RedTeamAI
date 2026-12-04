"""Loading of settings and target definitions."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from redteam.core.models import Target


@dataclass
class Settings:
    scope_file: str = "config/scope.yaml"
    targets_file: str = "config/targets.yaml"
    out_dir: str = "runs"
    request_delay_ms: int = 100
    verify_tls: bool = True
    # AI
    ai_enabled: bool = True
    ai_model: str = "claude-opus-4-8"
    ai_max_cases_per_module: int = 8

    @classmethod
    def load(cls, path: str | Path | None) -> "Settings":
        if path and Path(path).exists():
            data = yaml.safe_load(Path(path).read_text()) or {}
        else:
            data = {}
        known = {f: data[f] for f in cls.__dataclass_fields__ if f in data}  # type: ignore[attr-defined]
        return cls(**known)


def load_targets(path: str | Path) -> list[Target]:
    p = Path(path)
    if not p.exists():
        return []
    data = yaml.safe_load(p.read_text()) or {}
    out: list[Target] = []
    for t in data.get("targets", []):
        out.append(
            Target(
                name=t["name"],
                base_url=t["base_url"].rstrip("/"),
                kind=t.get("kind", "web"),
                description=t.get("description", ""),
                llm=t.get("llm"),
                auth=t.get("auth"),
                seed_paths=t.get("seed_paths", []),
                tags=t.get("tags", []),
            )
        )
    return out


def add_target(path: str | Path, name: str, base_url: str, kind: str = "web",
               description: str = "", tags: list[str] | None = None) -> bool:
    """Append a target to the targets YAML. Returns False if the name already exists."""
    p = Path(path)
    data = yaml.safe_load(p.read_text()) if p.exists() else {}
    data = data or {}
    tlist = data.setdefault("targets", [])
    if any(t.get("name") == name or t.get("base_url", "").rstrip("/") == base_url.rstrip("/")
           for t in tlist):
        return False
    tlist.append({"name": name, "base_url": base_url.rstrip("/"), "kind": kind,
                  "description": description, "tags": tags or ["subdomain"]})
    p.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
    return True


def get_target(targets: list[Target], name_or_url: str) -> Target | None:
    for t in targets:
        if t.name == name_or_url or t.base_url == name_or_url.rstrip("/"):
            return t
    # Allow passing a bare URL that isn't in the targets file (still scope-checked).
    if name_or_url.startswith("http"):
        return Target(name=name_or_url, base_url=name_or_url.rstrip("/"))
    return None
