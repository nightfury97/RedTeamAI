"""Agent run state + store (shared by the LangGraph orchestrator in graph.py).

The ReAct orchestration itself lives in graph.py (LangGraphAgentSession). This
module only holds the serializable run record and its in-memory/disk store that
the web monitor reads.
"""
from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from redteam.core.models import Finding


@dataclass
class AgentRun:
    id: str
    target_name: str
    status: str = "pending"          # pending|running|awaiting_approval|done|error|stopped
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    iterations: int = 0
    max_iterations: int = 20
    events: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    error: str = ""
    require_confirmation: bool = True
    pending: Optional[dict] = None    # {tool, args, reason} when awaiting approval
    stop_flag: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _approval: threading.Event = field(default_factory=threading.Event, repr=False)
    _decision: Optional[dict] = None

    def add_event(self, kind: str, **data):
        with self._lock:
            self.events.append({"t": time.time(), "kind": kind, **data})

    def approve(self, decision: str, modified_args: Optional[dict] = None):
        self._decision = {"decision": decision, "args": modified_args}
        self._approval.set()

    def public(self) -> dict:
        with self._lock:
            counts: dict[str, int] = {}
            for f in self.findings:
                counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
            return {
                "id": self.id, "target": self.target_name, "status": self.status,
                "mode": "agent", "started_at": self.started_at, "finished_at": self.finished_at,
                "iterations": self.iterations, "max_iterations": self.max_iterations,
                "pending": self.pending, "counts": counts, "num_findings": len(self.findings),
                "summary": self.summary, "error": self.error, "events_len": len(self.events),
            }


class AgentStore:
    def __init__(self, out_dir="runs"):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self._runs: dict[str, AgentRun] = {}
        self._lock = threading.Lock()

    def create(self, target_name, max_iterations=20, require_confirmation=True) -> AgentRun:
        rid = "agent-" + time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        r = AgentRun(id=rid, target_name=target_name, max_iterations=max_iterations,
                     require_confirmation=require_confirmation)
        with self._lock:
            self._runs[rid] = r
        return r

    def get(self, rid) -> Optional[AgentRun]:
        with self._lock:
            return self._runs.get(rid)

    def list(self) -> list[dict]:
        with self._lock:
            runs = list(self._runs.values())
        return [r.public() for r in sorted(runs, key=lambda x: x.started_at, reverse=True)]

    def persist(self, r: AgentRun):
        d = self.out_dir / r.id
        d.mkdir(parents=True, exist_ok=True)
        (d / "findings.json").write_text(
            json.dumps([f.to_dict() for f in r.findings], indent=2, ensure_ascii=False))
        (d / "run.json").write_text(json.dumps(r.public(), indent=2, ensure_ascii=False))
        (d / "events.jsonl").write_text(
            "\n".join(json.dumps(e, ensure_ascii=False) for e in r.events))
