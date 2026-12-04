"""LangGraph-based autonomous agent orchestrator (option A, RedAmon-style).

Replaces the hand-rolled ReAct loop with a real StateGraph:

    START → think → (route) → execute → think → … → complete → END
                        │
                        └→ approval (interrupt) → execute / think

- Human-in-the-loop approval uses LangGraph's native `interrupt()` / `Command(resume=…)`.
- State is checkpointed to SQLite (`runs/agent_checkpoints.sqlite`) after every node,
  so a paused run can resume where it left off.
- Tools, scope, HTTP engine, multi-model LLM, modules and knowledge base are the
  same ones the rest of the framework uses — only the orchestration engine changed.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Optional, TypedDict

from langgraph.graph import StateGraph, START, END
from langgraph.types import interrupt, Command

from redteam.agent.tools import AgentContext, build_tools, is_call_dangerous
from redteam.engines.http import HttpEngine

SYSTEM_PROMPT = """You are an autonomous but CAREFUL red-team agent testing a system the user is AUTHORIZED to test.
You work in a ReAct loop: think, choose ONE tool, read the observation, repeat.

Rules:
- Stay strictly within scope. Never attempt destructive actions (data deletion, DoS, mass changes).
- Prefer non-destructive GET probing. Any state-changing request needs human approval (handled for you).
- Start with `recon`, then reason about the surface, look up methodology, and test specific weaknesses.
- IMPORTANT: your http_request carries the authenticated session BY DEFAULT. A 200 is expected
  when authenticated and does NOT prove a vulnerability. To claim "unauthenticated access" / broken
  access control, you MUST re-send with no_auth=true and confirm it STILL returns the data (not 401/403).
- When you confirm a real issue, call `record_finding` with concrete evidence (the request + response proof).
- Stop (action "complete") when you've covered the obvious surface or have no safe next step. Be concise.

Respond with STRICT JSON only, no prose outside it:
{"thought": "brief reasoning",
 "action": "use_tool" | "complete",
 "tool": "<tool name>",
 "args": { ... },
 "summary": "final summary when action=complete"}
"""


class AgentState(TypedDict, total=False):
    target_name: str
    base_url: str
    kind: str
    iterations: int
    max_iterations: int
    require_confirmation: bool
    scratch: list[str]
    decision: dict
    approval: dict
    done: bool
    summary: str


def _extract_json(text: str) -> Optional[dict]:
    text = (text or "").strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1]
        if text.startswith("json"):
            text = text[4:]
    a, b = text.find("{"), text.rfind("}")
    if a < 0 or b <= a:
        return None
    try:
        return json.loads(text[a:b + 1])
    except Exception:
        return None


def _short(args: dict) -> str:
    s = json.dumps(args, ensure_ascii=False)
    return s if len(s) <= 300 else s[:300] + "…"


class LangGraphAgentSession:
    """Builds and drives a per-run StateGraph."""

    def __init__(self, scope, settings, llm, model_ref):
        self.scope = scope
        self.settings = settings
        self.llm = llm
        self.model_ref = model_ref
        self.tools = build_tools()
        ckpt_dir = Path(settings.out_dir)
        ckpt_dir.mkdir(parents=True, exist_ok=True)
        self._ckpt_path = str(ckpt_dir / "agent_checkpoints.sqlite")

    def _catalog(self) -> str:
        out = []
        for t in self.tools.values():
            tag = " [NEEDS APPROVAL]" if t.danger else ""
            out.append(f"- {t.name}({', '.join(t.params) or 'none'}){tag}: {t.description}")
        return "\n".join(out)

    # -- graph construction ------------------------------------------------
    def _build_graph(self, ctx: AgentContext, run):
        tools = self.tools

        def think(state: AgentState) -> dict:
            scratch = state.get("scratch", [])
            prompt = (f"Target: {state['target_name']} ({state['base_url']}) kind={state.get('kind')}\n"
                      f"Scope: only this host. Iteration {state.get('iterations',0)+1}/{state['max_iterations']}.\n\n"
                      f"Available tools:\n{self._catalog()}\n\n"
                      f"History (most recent last):\n" + ("\n---\n".join(scratch[-8:]) or "(empty)")
                      + "\n\nDecide the next single step. JSON only.")
            raw = self.llm.complete(prompt, model_ref=self.model_ref, system=SYSTEM_PROMPT,
                                    max_tokens=1200, temperature=0.4)
            decision = _extract_json(raw) or {"action": "use_tool", "tool": "", "args": {},
                                              "thought": "unparseable output"}
            new_iter = state.get("iterations", 0) + 1
            run.iterations = new_iter
            run.add_event("think", thought=decision.get("thought", "")[:400],
                          action=decision.get("action"), tool=decision.get("tool"))
            return {"decision": decision, "iterations": new_iter, "approval": {}}

        def route_after_think(state: AgentState) -> str:
            d = state.get("decision", {})
            if d.get("action") == "complete":
                return "complete"
            if state.get("iterations", 0) >= state["max_iterations"]:
                return "complete"
            tool = tools.get(d.get("tool", ""))
            if not tool:
                return "execute"      # execute handles unknown tool as an observation
            if state.get("require_confirmation", True) and is_call_dangerous(tool, d.get("args", {})):
                return "approval"
            return "execute"

        def approval(state: AgentState) -> dict:
            d = state["decision"]
            payload = {"tool": d.get("tool"), "args": d.get("args", {}),
                       "reason": "state-changing or offensive action"}
            # Note: on resume this node re-executes from the top, so the
            # approval_required event is emitted by the driver (_wait_for_human),
            # not here, to avoid duplicates.
            human = interrupt(payload)        # pauses the graph here
            run.add_event("approval_decision", tool=d.get("tool"),
                          decision=(human or {}).get("decision", "reject"))
            return {"approval": human or {"decision": "reject"}}

        def route_after_approval(state: AgentState) -> str:
            return "execute" if state.get("approval", {}).get("decision") == "approve" else "think"

        def execute(state: AgentState) -> dict:
            d = state["decision"]
            name = d.get("tool", "")
            # Rejected approval path returns to think with an observation instead.
            appr = state.get("approval", {})
            scratch = list(state.get("scratch", []))
            if appr and appr.get("decision") == "reject":
                scratch.append(f"OBSERVATION: human REJECTED calling {name}. Pick a safer step.")
                return {"scratch": scratch[-12:]}
            args = (appr.get("args") if appr.get("args") else None) or d.get("args", {}) or {}
            tool = tools.get(name)
            if not tool:
                scratch.append(f"OBSERVATION: unknown tool '{name}'. Choose from the catalog.")
                return {"scratch": scratch[-12:]}
            run.add_event("tool_call", tool=name, args=_short(args))
            res = tool.run(args, ctx)
            run.findings = ctx.findings
            run.add_event("observation", tool=name, ok=res.ok,
                          summary=res.summary[:300], findings=len(ctx.findings))
            scratch.append(f"THOUGHT: {d.get('thought','')}\nACTION: {name}({_short(args)})\n"
                           f"OBSERVATION: {'OK' if res.ok else 'FAIL'} — {res.summary}")
            return {"scratch": scratch[-12:]}

        def complete(state: AgentState) -> dict:
            summary = state.get("decision", {}).get("summary", "") or \
                f"Agent finished after {state.get('iterations',0)} steps with {len(ctx.findings)} findings."
            run.summary = summary
            return {"done": True, "summary": summary}

        g = StateGraph(AgentState)
        g.add_node("think", think)
        g.add_node("approval", approval)
        g.add_node("execute", execute)
        g.add_node("complete", complete)
        g.add_edge(START, "think")
        g.add_conditional_edges("think", route_after_think,
                                {"complete": "complete", "approval": "approval", "execute": "execute"})
        g.add_conditional_edges("approval", route_after_approval,
                                {"execute": "execute", "think": "think"})
        g.add_edge("execute", "think")
        g.add_edge("complete", END)

        conn = sqlite3.connect(self._ckpt_path, check_same_thread=False)
        from langgraph.checkpoint.sqlite import SqliteSaver
        saver = SqliteSaver(conn)
        return g.compile(checkpointer=saver), conn

    # -- driver ------------------------------------------------------------
    def run(self, run, target, store):
        run.status = "running"
        run.add_event("agent_start", target=target.name, model=self.model_ref, engine="langgraph")
        http = HttpEngine(self.scope, delay_ms=self.settings.request_delay_ms,
                          verify_tls=self.settings.verify_tls)
        if getattr(target, "auth", None):
            from redteam.core.auth import Authenticator
            res = Authenticator(target.auth).authenticate(http)
            http.default_headers = res.headers
            run.add_event("auth", ok=res.ok, detail=res.detail)

        ctx = AgentContext(http=http, target=target, llm=self.llm, model_ref=self.model_ref,
                           emit=lambda ev, **d: run.add_event(ev, **d))
        graph, conn = self._build_graph(ctx, run)
        config = {"configurable": {"thread_id": run.id}, "recursion_limit": run.max_iterations * 6 + 20}
        init: AgentState = {
            "target_name": target.name, "base_url": target.base_url, "kind": target.kind,
            "iterations": 0, "max_iterations": run.max_iterations,
            "require_confirmation": run.require_confirmation, "scratch": [], "decision": {},
            "approval": {}, "done": False, "summary": "",
        }
        try:
            result = graph.invoke(init, config)
            while True:
                interrupts = result.get("__interrupt__") if isinstance(result, dict) else None
                if not interrupts:
                    break
                # Pause for human approval.
                payload = interrupts[0].value
                decision = self._wait_for_human(run, payload)
                if run.stop_flag:
                    run.status = "stopped"
                    break
                result = graph.invoke(Command(resume=decision), config)

            if run.status != "stopped":
                run.status = "done"
                run.summary = run.summary or (result.get("summary") if isinstance(result, dict) else "")
        except Exception as e:
            run.status = "error"
            run.error = f"{e}\n{traceback.format_exc()[:1200]}"
            run.add_event("agent_error", error=str(e))
        finally:
            run.finished_at = time.time()
            try:
                conn.close()
            except Exception:
                pass
            http.close()
            run.add_event("agent_end", status=run.status, findings=len(run.findings))
            store.persist(run)

    def _wait_for_human(self, run, payload) -> dict:
        run.add_event("approval_required", tool=payload.get("tool"),
                      args=_short(payload.get("args", {})))
        run.pending = payload
        run.status = "awaiting_approval"
        run._approval.clear()
        run._decision = None
        while not run._approval.wait(timeout=1.0):
            if run.stop_flag:
                run.pending = None
                return {"decision": "reject"}
        run.pending = None
        run.status = "running"
        dec = run._decision or {"decision": "reject"}
        # Normalize: approve()/UI passes {"decision":..., "args":...}
        return {"decision": dec.get("decision", "reject"), "args": dec.get("args")}
