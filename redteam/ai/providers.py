"""Multi-provider LLM registry and client.

Supports any number of providers/models, each with its own API key, managed
through config/providers.yaml (editable via the web UI). Calls are made with
httpx directly so no provider SDK needs to be installed, and OpenAI-compatible
endpoints (Ollama, vLLM, LM Studio, OpenRouter, Together, ...) work out of the box.

API keys may be stored literally or as `env:VAR_NAME` to read from the
environment — the UI never needs to echo a secret back to be usable.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import httpx
import yaml


def _resolve_secret(value: str | None) -> str:
    if not value:
        return ""
    if value.startswith("env:"):
        return os.environ.get(value[4:], "")
    return value


@dataclass
class Provider:
    id: str
    type: str                       # anthropic | openai
    api_key: str = ""               # literal or env:VAR
    base_url: str = ""
    models: list[str] = field(default_factory=list)
    enabled: bool = True

    def key(self) -> str:
        return _resolve_secret(self.api_key)

    def has_key(self) -> bool:
        return bool(self.key()) or self.type == "openai" and self.base_url  # local may need no key

    def public_dict(self) -> dict[str, Any]:
        """Redacted view safe to return to the UI."""
        k = self.api_key
        if k and not k.startswith("env:"):
            shown = "set (••••" + k[-4:] + ")" if len(k) >= 4 else "set"
        elif k.startswith("env:"):
            shown = f"{k} → {'present' if _resolve_secret(k) else 'missing'}"
        else:
            shown = "unset"
        return {
            "id": self.id,
            "type": self.type,
            "base_url": self.base_url,
            "models": self.models,
            "enabled": self.enabled,
            "key_status": shown,
            "ready": self.has_key(),
        }


@dataclass
class ModelRegistry:
    providers: list[Provider] = field(default_factory=list)
    default_model: str = ""
    path: Optional[Path] = None

    # -- persistence -------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path) -> "ModelRegistry":
        p = Path(path)
        if not p.exists():
            return cls(providers=[], default_model="", path=p)
        data = yaml.safe_load(p.read_text()) or {}
        providers = [
            Provider(
                id=pr["id"],
                type=pr.get("type", "openai"),
                api_key=pr.get("api_key", ""),
                base_url=pr.get("base_url", ""),
                models=pr.get("models", []),
                enabled=pr.get("enabled", True),
            )
            for pr in data.get("providers", [])
        ]
        return cls(providers=providers, default_model=data.get("default_model", ""), path=p)

    def save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "default_model": self.default_model,
            "providers": [
                {
                    "id": p.id,
                    "type": p.type,
                    "api_key": p.api_key,
                    "base_url": p.base_url,
                    "models": p.models,
                    "enabled": p.enabled,
                }
                for p in self.providers
            ],
        }
        self.path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))

    # -- lookups -----------------------------------------------------------
    def get_provider(self, pid: str) -> Optional[Provider]:
        return next((p for p in self.providers if p.id == pid), None)

    def resolve(self, model_ref: str | None) -> tuple[Provider, str]:
        """model_ref is 'provider_id/model_name' or just 'model_name'."""
        ref = model_ref or self.default_model
        if not ref:
            raise ValueError("No model specified and no default_model configured.")
        if "/" in ref:
            pid, model = ref.split("/", 1)
            prov = self.get_provider(pid)
            if not prov:
                raise ValueError(f"Unknown provider '{pid}' in model ref '{ref}'.")
            return prov, model
        # bare model name — find first provider that lists it
        for p in self.providers:
            if ref in p.models:
                return p, ref
        raise ValueError(f"Model '{ref}' not found in any provider.")

    def list_models(self) -> list[dict[str, Any]]:
        out = []
        for p in self.providers:
            for m in p.models:
                out.append({"ref": f"{p.id}/{m}", "provider": p.id, "model": m,
                            "ready": p.enabled and p.has_key()})
        return out

    def upsert_provider(self, prov: Provider) -> None:
        existing = self.get_provider(prov.id)
        if existing:
            self.providers[self.providers.index(existing)] = prov
        else:
            self.providers.append(prov)

    def delete_provider(self, pid: str) -> None:
        self.providers = [p for p in self.providers if p.id != pid]


class LLMError(RuntimeError):
    pass


class LLMClient:
    """Thin multi-provider chat client (Anthropic + OpenAI-compatible)."""

    def __init__(self, registry: ModelRegistry, *, timeout: float = 120.0) -> None:
        self.registry = registry
        self._http = httpx.Client(timeout=timeout)

    def available(self, model_ref: str | None = None) -> bool:
        try:
            prov, _ = self.registry.resolve(model_ref)
            return prov.enabled and prov.has_key()
        except Exception:
            return False

    def complete(
        self,
        prompt: str,
        *,
        model_ref: str | None = None,
        system: str = "",
        max_tokens: int = 2048,
        temperature: float = 0.4,
    ) -> str:
        prov, model = self.registry.resolve(model_ref)
        if prov.type == "anthropic":
            return self._anthropic(prov, model, prompt, system, max_tokens, temperature)
        return self._openai(prov, model, prompt, system, max_tokens, temperature)

    # -- backends ----------------------------------------------------------
    def _anthropic(self, prov, model, prompt, system, max_tokens, temperature) -> str:
        base = prov.base_url or "https://api.anthropic.com"
        r = self._http.post(
            f"{base}/v1/messages",
            headers={
                "x-api-key": prov.key(),
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "system": system or None,
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        if r.status_code >= 400:
            raise LLMError(f"Anthropic {model}: {r.status_code} {r.text[:300]}")
        data = r.json()
        return "".join(b.get("text", "") for b in data.get("content", []))

    def _openai(self, prov, model, prompt, system, max_tokens, temperature) -> str:
        base = prov.base_url or "https://api.openai.com/v1"
        headers = {"content-type": "application/json"}
        if prov.key():
            headers["Authorization"] = f"Bearer {prov.key()}"
        msgs = []
        if system:
            msgs.append({"role": "system", "content": system})
        msgs.append({"role": "user", "content": prompt})
        r = self._http.post(
            f"{base.rstrip('/')}/chat/completions",
            headers=headers,
            json={"model": model, "messages": msgs,
                  "max_tokens": max_tokens, "temperature": temperature},
        )
        if r.status_code >= 400:
            raise LLMError(f"OpenAI-compat {model}: {r.status_code} {r.text[:300]}")
        data = r.json()
        return data["choices"][0]["message"]["content"]

    def close(self) -> None:
        self._http.close()
