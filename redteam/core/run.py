"""Run orchestration, state, and persistence."""
from __future__ import annotations

import json
import threading
import time
import traceback
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from redteam.ai.analyzer import summarize
from redteam.ai.planner import plan_extra_cases
from redteam.core.auth import Authenticator, verify_session
from redteam.core.models import Finding, Severity, Target
from redteam.engines.http import HttpEngine
from redteam.modules.base import Context, get_modules, load_builtin_modules


@dataclass
class RunState:
    id: str
    target_name: str
    status: str = "pending"          # pending | running | done | error | stopped
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    modules: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    error: str = ""
    requests_made: int = 0
    authenticated: bool = False
    stop_flag: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_event(self, kind: str, **data) -> None:
        with self._lock:
            self.events.append({"t": time.time(), "kind": kind, **data})

    def public(self) -> dict[str, Any]:
        with self._lock:
            return {
                "id": self.id,
                "target": self.target_name,
                "status": self.status,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "modules": self.modules,
                "requests_made": self.requests_made,
                "authenticated": self.authenticated,
                "error": self.error,
                "counts": _count_sev(self.findings),
                "num_findings": len(self.findings),
                "summary": self.summary,
                "events_len": len(self.events),
            }


def _count_sev(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        out[str(f.severity)] = out.get(str(f.severity), 0) + 1
    return out


class RunStore:
    """In-memory registry of runs (the web monitor reads this)."""

    def __init__(self, out_dir: str = "runs") -> None:
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self._runs: dict[str, RunState] = {}
        self._lock = threading.Lock()

    def create(self, target_name: str, modules: list[str]) -> RunState:
        rid = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        st = RunState(id=rid, target_name=target_name, modules=modules)
        with self._lock:
            self._runs[rid] = st
        return st

    def get(self, rid: str) -> Optional[RunState]:
        with self._lock:
            return self._runs.get(rid)

    def list(self) -> list[dict]:
        with self._lock:
            runs = list(self._runs.values())
        return [r.public() for r in sorted(runs, key=lambda x: x.started_at, reverse=True)]

    def persist(self, st: RunState) -> Path:
        d = self.out_dir / st.id
        d.mkdir(parents=True, exist_ok=True)
        (d / "findings.json").write_text(
            json.dumps([f.to_dict() for f in st.findings], indent=2, ensure_ascii=False))
        (d / "run.json").write_text(json.dumps(st.public(), indent=2, ensure_ascii=False))
        (d / "events.jsonl").write_text(
            "\n".join(json.dumps(e, ensure_ascii=False) for e in st.events))
        return d


class Runner:
    def __init__(self, scope, settings, registry=None, llm=None) -> None:
        self.scope = scope
        self.settings = settings
        self.registry = registry
        self.llm = llm
        load_builtin_modules()

    def execute(self, st: RunState, target: Target, store: RunStore,
                model_ref: str | None = None) -> None:
        st.status = "running"
        st.add_event("run_start", target=target.name, modules=st.modules)
        http = HttpEngine(self.scope, delay_ms=self.settings.request_delay_ms,
                          verify_tls=self.settings.verify_tls)
        ctx = Context(http=http, llm=self.llm, settings=self.settings,
                      emit=lambda ev, data: st.add_event(ev, **data))
        try:
            # Authenticated scanning: log in once, attach session to every request.
            if target.auth:
                auth = Authenticator(target.auth)
                res = auth.authenticate(http)
                http.default_headers = res.headers
                ok, vdetail = verify_session(http, target.auth, res.headers) if res.ok else (False, "")
                authed = res.ok and ok
                st.authenticated = authed
                st.add_event("auth", mode=auth.mode, ok=res.ok, verified=ok,
                             detail=f"{res.detail}; {vdetail}")
                if not authed:
                    st.findings.append(Finding(
                        module="auth", title="Authenticated scan could NOT establish a session",
                        severity=Severity.INFO, target=target.name,
                        description=f"Auth mode '{auth.mode}' failed: {res.detail}; {vdetail}. "
                                    "Scan proceeds UNauthenticated — fix credentials to test behind login.",
                        remediation="Check target.auth config and credentials (env vars).",
                    ))

            # Always run recon first (unless this is a pure-LLM target).
            selected = get_modules(st.modules) if st.modules else get_modules()
            selected = [m for m in selected if m.applies_to(target)]
            recon_mods = [m for m in selected if m.category == "recon"]
            other_mods = [m for m in selected if m.category != "recon"]

            for module in recon_mods + other_mods:
                if st.stop_flag:
                    st.status = "stopped"
                    break
                self._run_module(module, target, ctx, st, model_ref)

            st.requests_made = http.total_requests
            st.summary = summarize(self.llm, model_ref or (self.settings.ai_model if self.registry else ""),
                                   target.name, st.findings)
            if st.status != "stopped":
                st.status = "done"
        except Exception as e:
            st.status = "error"
            st.error = f"{e}\n{traceback.format_exc()[:1500]}"
            st.add_event("run_error", error=str(e))
        finally:
            st.finished_at = time.time()
            http.close()
            st.add_event("run_end", status=st.status, findings=len(st.findings))
            store.persist(st)

    def _run_module(self, module, target, ctx, st, model_ref) -> None:
        st.add_event("module_start", module=module.name)
        try:
            cases = module.generate_cases(target, ctx)
            if self.llm is not None and model_ref:
                cases += plan_extra_cases(self.llm, model_ref, target, module, ctx.recon,
                                          max_cases=self.settings.ai_max_cases_per_module)
            st.add_event("cases_planned", module=module.name, count=len(cases))
            for case in cases:
                if st.stop_flag:
                    break
                try:
                    for finding in module.run_case(case, target, ctx):
                        st.findings.append(finding)
                        st.add_event("finding", module=module.name, title=finding.title,
                                     severity=str(finding.severity))
                except Exception as e:
                    st.add_event("case_error", module=module.name, case=case.name, error=str(e))
        except Exception as e:
            st.add_event("module_error", module=module.name, error=str(e))
        st.add_event("module_end", module=module.name)
