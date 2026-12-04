"""Tools the autonomous agent can call.

Each tool is scope-safe (routed through the same HttpEngine as the rest of the
framework, so the scope guard and rate cap always apply). Tools marked
`danger=True` require human approval before they run when confirmation is on.

This mirrors RedAmon's tool/approval model but stays lightweight: no Kali
sandbox or arbitrary shell. The agent drives the framework's own capabilities.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urljoin

from redteam.ai import knowledge
from redteam.core.models import Finding, Severity, Confidence
from redteam.modules.base import Context, get_modules


@dataclass
class ToolResult:
    ok: bool
    summary: str
    data: Any = None


@dataclass
class Tool:
    name: str
    description: str
    params: dict[str, str]           # name -> description (for the LLM)
    run: Callable[[dict, "AgentContext"], ToolResult]
    danger: bool = False             # requires approval when confirmation is on


class AgentContext:
    """Shared state for one agent session."""

    def __init__(self, http, target, llm=None, model_ref=None, emit=None):
        self.http = http
        self.target = target
        self.llm = llm
        self.model_ref = model_ref
        self.emit = emit or (lambda ev, **d: None)
        # Attack-surface memory (lightweight stand-in for RedAmon's Neo4j graph).
        self.surface: dict[str, Any] = {"endpoints": {}, "tech": {}, "notes": []}
        self.findings: list[Finding] = []

    def note_endpoint(self, path: str, status: int, **meta):
        e = self.surface["endpoints"].setdefault(path, {})
        e.update({"status": status, **meta})


# ---- tool implementations ------------------------------------------------
def _t_recon(args, ctx: AgentContext) -> ToolResult:
    from redteam.modules.base import load_builtin_modules
    load_builtin_modules()
    mod_ctx = Context(http=ctx.http, emit=lambda ev, data: ctx.emit(ev, **data))
    found = []
    for module in get_modules(["recon", "crawler"]):
        for case in module.generate_cases(ctx.target, mod_ctx):
            for f in module.run_case(case, ctx.target, mod_ctx):
                ctx.findings.append(f)
    for lp in mod_ctx.recon.get("live_paths", []):
        ctx.note_endpoint(lp["path"], lp.get("status", 0))
        found.append(lp["path"])
    ctx.surface["tech"] = mod_ctx.recon.get("tech", {})
    ctx.surface["params"] = mod_ctx.recon.get("params", [])
    return ToolResult(True, f"Recon found {len(found)} endpoints. tech={ctx.surface['tech']}. "
                            f"Sample: {found[:25]}", data=found)


def _t_http(args, ctx: AgentContext) -> ToolResult:
    method = (args.get("method") or "GET").upper()
    path = args.get("path", "/")
    url = path if path.startswith("http") else urljoin(ctx.target.base_url + "/", path.lstrip("/"))
    headers = args.get("headers") or {}
    body = args.get("body")
    no_auth = bool(args.get("no_auth", False))
    authed = bool(ctx.http.default_headers) and not no_auth
    try:
        r = ctx.http.request(method, url, headers=headers,
                             data=body.encode() if isinstance(body, str) else body,
                             no_auth=no_auth)
    except Exception as e:
        return ToolResult(False, f"request failed: {e}")
    ctx.note_endpoint(path, r.status, method=method)
    auth_note = ("[SENT WITH authenticated session]" if authed
                 else "[SENT ANONYMOUSLY - no session]" if no_auth or not ctx.http.default_headers
                 else "")
    return ToolResult(True, f"{method} {url} -> {r.status} ({len(r.text)}b) {auth_note}\n"
                            f"headers: {json.dumps(dict(list(r.headers.items())[:8]))}\n"
                            f"body: {r.body_snippet}", data={"status": r.status})


def _t_run_module(args, ctx: AgentContext) -> ToolResult:
    from redteam.modules.base import load_builtin_modules
    load_builtin_modules()
    name = args.get("module", "")
    mods = get_modules([name])
    if not mods:
        return ToolResult(False, f"unknown module '{name}'")
    module = mods[0]
    mod_ctx = Context(http=ctx.http, emit=lambda ev, data: ctx.emit(ev, **data))
    # Share any recon the agent already did.
    mod_ctx.recon["live_paths"] = [{"path": p, "status": v.get("status", 0)}
                                   for p, v in ctx.surface["endpoints"].items()]
    mod_ctx.recon["params"] = ctx.surface.get("params", [])
    new = []
    for case in module.generate_cases(ctx.target, mod_ctx):
        for f in module.run_case(case, ctx.target, mod_ctx):
            ctx.findings.append(f)
            new.append(f"[{f.severity}] {f.title}")
    return ToolResult(True, f"Module {name}: {len(new)} findings\n" + "\n".join(new[:20]), data=new)


def _t_record_finding(args, ctx: AgentContext) -> ToolResult:
    try:
        sev = Severity.parse(args.get("severity", "MEDIUM"))
    except Exception:
        sev = Severity.MEDIUM
    f = Finding(
        module="agent", title=args.get("title", "Agent finding")[:160], severity=sev,
        confidence=Confidence.FIRM, target=ctx.target.name,
        description=args.get("description", ""), evidence=args.get("evidence", ""),
        remediation=args.get("remediation", ""), technique=args.get("technique", ""),
    )
    ctx.findings.append(f)
    return ToolResult(True, f"recorded finding: [{sev}] {f.title}")


def _t_knowledge(args, ctx: AgentContext) -> ToolResult:
    q = args.get("query", "")
    skills = knowledge.search(q, k=3)
    if not skills:
        return ToolResult(True, "no matching methodology")
    out = "\n\n".join(f"### {s.name}\n{s.description[:600]}" for s in skills)
    return ToolResult(True, out, data=[s.name for s in skills])


def _t_surface(args, ctx: AgentContext) -> ToolResult:
    eps = ctx.surface["endpoints"]
    return ToolResult(True, f"Attack surface: {len(eps)} endpoints, tech={ctx.surface['tech']}\n"
                            + "\n".join(f"{p} -> {v.get('status')}" for p, v in list(eps.items())[:40]))


def build_tools() -> dict[str, Tool]:
    tools = [
        Tool("recon", "Fingerprint the target and discover endpoints (runs recon + crawler).",
             {}, _t_recon, danger=False),
        Tool("http_request",
             "Send one HTTP request. By default it carries the authenticated session if the "
             "target has auth configured — so a 200 does NOT prove unauthenticated access. "
             "To test broken access control, set no_auth=true to send the request ANONYMOUSLY "
             "and compare. GET is safe; non-GET may change state.",
             {"method": "HTTP method (GET/POST/...)", "path": "path or full URL",
              "headers": "optional dict", "body": "optional request body",
              "no_auth": "true = send without the session (test anonymous access)"},
             _t_http, danger=False),
        Tool("run_module",
             "Run a built-in test module by name against the discovered surface.",
             {"module": "one of: sec-headers, auth-surface, auth-session, injection, idor, rate-race"},
             _t_run_module, danger=True),
        Tool("search_methodology",
             "Look up hunting methodology from the knowledge base to guide the next step.",
             {"query": "what you want to test, e.g. 'idor on user endpoint'"},
             _t_knowledge, danger=False),
        Tool("get_surface", "Show the current attack-surface map.", {}, _t_surface, danger=False),
        Tool("record_finding", "Record a confirmed vulnerability with evidence.",
             {"title": "short title", "severity": "INFO|LOW|MEDIUM|HIGH|CRITICAL",
              "description": "what it is", "evidence": "request/response proof",
              "remediation": "how to fix", "technique": "OWASP ref"},
             _t_record_finding, danger=False),
    ]
    # http_request with a non-GET method is treated as dangerous at call time (see loop).
    return {t.name: t for t in tools}


def is_call_dangerous(tool: Tool, args: dict) -> bool:
    if tool.danger:
        return True
    if tool.name == "http_request" and (args.get("method") or "GET").upper() != "GET":
        return True
    return False
