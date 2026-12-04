"""FastAPI web server: monitoring dashboard + key/model management + REST API."""
from __future__ import annotations

import asyncio
import base64
import hmac
import json
import os
import secrets
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel

from redteam.app import AppState
from redteam.ai import knowledge
from redteam.ai.providers import Provider
from redteam.core.config import get_target
from redteam.core.scope import ScopeError
from redteam.modules.base import all_modules, load_builtin_modules
from redteam.report.reporter import to_markdown

load_builtin_modules()
app = FastAPI(title="RedTeamAI")
STATE = AppState()

# ---- HTTP Basic auth --------------------------------------------------------
# Enabled when BASIC_AUTH_USER and BASIC_AUTH_PASS are set (required in prod).
# The in-container healthcheck path is always exempt.
_AUTH_USER = os.environ.get("BASIC_AUTH_USER", "")
_AUTH_PASS = os.environ.get("BASIC_AUTH_PASS", "")
_EXEMPT = {"/api/health"}


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if _AUTH_USER and _AUTH_PASS and request.url.path not in _EXEMPT:
        header = request.headers.get("authorization", "")
        ok = False
        if header.startswith("Basic "):
            try:
                user, _, pw = base64.b64decode(header[6:]).decode("utf-8").partition(":")
                ok = (hmac.compare_digest(user, _AUTH_USER)
                      and hmac.compare_digest(pw, _AUTH_PASS))
            except Exception:
                ok = False
        if not ok:
            return Response("Authentication required", status_code=401,
                            headers={"WWW-Authenticate": 'Basic realm="RedTeamAI"'})
    return await call_next(request)

STATIC = Path(__file__).resolve().parent / "web" / "index.html"


# ---- models ----
class StartRunReq(BaseModel):
    target: str
    modules: list[str] = []
    model_ref: str | None = None


class ProviderReq(BaseModel):
    id: str
    type: str = "openai"
    api_key: str = ""
    base_url: str = ""
    models: list[str] = []
    enabled: bool = True


# ---- UI ----
@app.get("/", response_class=HTMLResponse)
def index():
    return STATIC.read_text(encoding="utf-8")


@app.get("/app.js")
def appjs():
    return PlainTextResponse((STATIC.parent / "app.js").read_text(encoding="utf-8"),
                             media_type="application/javascript")


# ---- meta ----
@app.get("/api/modules")
def modules():
    return [{"name": m.name, "category": m.category, "description": m.description,
             "technique": m.technique} for m in all_modules()]


@app.get("/api/scope")
def scope():
    return {"description": STATE.scope.describe(), "safe_mode": STATE.scope.safe_mode,
            "rules": [{"host": r.host, "allow": r.allow_paths, "deny": r.deny_paths, "note": r.note}
                      for r in STATE.scope.rules]}


@app.post("/api/scope/reload")
def scope_reload():
    STATE.reload_scope()
    return {"ok": True, "rules": len(STATE.scope.rules)}


@app.get("/api/targets")
def targets():
    return [{"name": t.name, "base_url": t.base_url, "kind": t.kind,
             "description": t.description, "tags": t.tags,
             "in_scope": STATE.scope.in_scope(t.base_url)} for t in STATE.targets()]


# ---- model / key management ----
@app.get("/api/providers")
def providers():
    return {"providers": [p.public_dict() for p in STATE.registry.providers],
            "default_model": STATE.registry.default_model,
            "models": STATE.registry.list_models()}


@app.post("/api/providers")
def upsert_provider(req: ProviderReq):
    # If api_key left blank on an existing provider, keep the stored key.
    existing = STATE.registry.get_provider(req.id)
    api_key = req.api_key or (existing.api_key if existing else "")
    STATE.registry.upsert_provider(Provider(
        id=req.id, type=req.type, api_key=api_key, base_url=req.base_url,
        models=req.models, enabled=req.enabled))
    STATE.registry.save()
    STATE.reload_registry()
    return {"ok": True}


@app.delete("/api/providers/{pid}")
def delete_provider(pid: str):
    STATE.registry.delete_provider(pid)
    STATE.registry.save()
    STATE.reload_registry()
    return {"ok": True}


class DefaultReq(BaseModel):
    default_model: str


@app.post("/api/providers/default")
def set_default(req: DefaultReq):
    STATE.registry.default_model = req.default_model
    STATE.registry.save()
    return {"ok": True}


@app.post("/api/providers/{pid}/test")
def test_provider(pid: str):
    prov = STATE.registry.get_provider(pid)
    if not prov or not prov.models:
        raise HTTPException(400, "Provider or model missing")
    try:
        out = STATE.llm.complete("Reply with exactly: OK", model_ref=f"{pid}/{prov.models[0]}",
                                 max_tokens=10, temperature=0)
        return {"ok": True, "reply": out[:100]}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ---- runs ----
@app.get("/api/runs")
def list_runs():
    return STATE.store.list()


@app.post("/api/runs")
def start_run(req: StartRunReq):
    target = get_target(STATE.targets(), req.target)
    if not target:
        raise HTTPException(404, f"Unknown target: {req.target}")
    if not STATE.scope.in_scope(target.base_url):
        raise HTTPException(403, f"Target {target.base_url} is not in authorized scope.")
    st = STATE.start_run(target, req.modules, req.model_ref)
    return {"run_id": st.id}


@app.get("/api/runs/{rid}")
def get_run(rid: str):
    st = STATE.store.get(rid)
    if not st:
        raise HTTPException(404, "run not found")
    data = st.public()
    data["findings"] = [f.to_dict() for f in st.findings]
    return data


@app.post("/api/runs/{rid}/stop")
def stop_run(rid: str):
    st = STATE.store.get(rid)
    if not st:
        raise HTTPException(404, "run not found")
    st.stop_flag = True
    return {"ok": True}


@app.get("/api/runs/{rid}/report")
def run_report(rid: str):
    st = STATE.store.get(rid)
    if not st:
        raise HTTPException(404, "run not found")
    return PlainTextResponse(to_markdown(st), media_type="text/markdown")


@app.get("/api/runs/{rid}/events")
async def run_events(rid: str, request: Request):
    """Server-Sent Events: stream live run events to the monitor."""
    st = STATE.store.get(rid)
    if not st:
        raise HTTPException(404, "run not found")

    async def gen():
        idx = 0
        while True:
            if await request.is_disconnected():
                break
            evs = st.events[idx:]
            for e in evs:
                yield f"data: {json.dumps(e, ensure_ascii=False)}\n\n"
            idx += len(evs)
            if st.status in ("done", "error", "stopped") and idx >= len(st.events):
                yield f"data: {json.dumps({'kind': '_final', 'status': st.status})}\n\n"
                break
            await asyncio.sleep(0.6)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/api/skills")
def skills(q: str = "", url: str = ""):
    if url:
        names = knowledge.classify(url)
        return {"url": url, "skills": names}
    items = knowledge.search(q, k=12) if q else knowledge.all_skills()
    return [{"name": s.name, "description": s.description[:400]} for s in items]


@app.get("/api/skills/{name}")
def skill_detail(name: str):
    sk = knowledge.get(name)
    if not sk:
        raise HTTPException(404, "skill not found")
    return {"name": sk.name, "description": sk.description, "body": sk.body[:20000]}


class StartAgentReq(BaseModel):
    target: str
    model_ref: str | None = None
    max_iterations: int = 20
    require_confirmation: bool = True


class ApproveReq(BaseModel):
    decision: str                  # approve | reject
    modified_args: dict | None = None


@app.post("/api/agent/runs")
def start_agent(req: StartAgentReq):
    target = get_target(STATE.targets(), req.target)
    if not target:
        raise HTTPException(404, f"Unknown target: {req.target}")
    if not STATE.scope.in_scope(target.base_url):
        raise HTTPException(403, f"Target {target.base_url} not in scope.")
    model = req.model_ref or STATE.registry.default_model
    if not STATE.llm.available(model):
        raise HTTPException(400, "Agent mode needs an LLM. Configure an API key / model first.")
    run = STATE.start_agent(target, model, req.max_iterations, req.require_confirmation)
    return {"run_id": run.id}


@app.get("/api/agent/runs")
def list_agent_runs():
    return STATE.agent_store.list()


@app.get("/api/agent/runs/{rid}")
def get_agent_run(rid: str):
    r = STATE.agent_store.get(rid)
    if not r:
        raise HTTPException(404, "agent run not found")
    d = r.public()
    d["findings"] = [f.to_dict() for f in r.findings]
    return d


@app.post("/api/agent/runs/{rid}/approve")
def approve_agent(rid: str, req: ApproveReq):
    r = STATE.agent_store.get(rid)
    if not r:
        raise HTTPException(404, "agent run not found")
    r.approve(req.decision, req.modified_args)
    return {"ok": True}


@app.post("/api/agent/runs/{rid}/stop")
def stop_agent(rid: str):
    r = STATE.agent_store.get(rid)
    if not r:
        raise HTTPException(404, "agent run not found")
    r.stop_flag = True
    r.approve("reject")   # unblock if waiting
    return {"ok": True}


@app.get("/api/agent/runs/{rid}/events")
async def agent_events(rid: str, request: Request):
    r = STATE.agent_store.get(rid)
    if not r:
        raise HTTPException(404, "agent run not found")

    async def gen():
        idx = 0
        while True:
            if await request.is_disconnected():
                break
            evs = r.events[idx:]
            for e in evs:
                yield f"data: {json.dumps(e, ensure_ascii=False)}\n\n"
            idx += len(evs)
            if r.status in ("done", "error", "stopped") and idx >= len(r.events):
                yield f"data: {json.dumps({'kind': '_final', 'status': r.status})}\n\n"
                break
            await asyncio.sleep(0.6)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/api/agent/runs/{rid}/report")
def agent_report(rid: str):
    r = STATE.agent_store.get(rid)
    if not r:
        raise HTTPException(404, "agent run not found")
    from redteam.core.run import RunState
    st = RunState(id=r.id, target_name=r.target_name, status=r.status)
    st.findings = r.findings
    st.requests_made = 0
    st.summary = {"ai_summary": r.summary}
    return PlainTextResponse(to_markdown(st), media_type="text/markdown")


class MgmtUpdateReq(BaseModel):
    priority: str | None = None
    sensitivity: str | None = None
    authorized: bool | None = None
    auth_ref: str | None = None
    owner: str | None = None
    status: str | None = None
    deadline: str | None = None
    notes: str | None = None


@app.get("/api/management")
def management():
    return STATE.management.summary(STATE.targets())


class SubdomainReq(BaseModel):
    domain: str
    bruteforce: bool = True
    probe: bool = False


@app.post("/api/subdomains")
def subdomains(req: SubdomainReq):
    from redteam.recon.subdomains import enumerate_subdomains, probe_alive
    from redteam.engines.http import HttpEngine
    res = enumerate_subdomains(req.domain, bruteforce=req.bruteforce, resolve=True)
    res = [r for r in res if r.resolved()]
    if req.probe:
        probe_alive(res, STATE.scope,
                    lambda: HttpEngine(STATE.scope, delay_ms=STATE.settings.request_delay_ms,
                                       verify_tls=False, timeout=8),
                    only_in_scope=True)
    known = {t.base_url for t in STATE.targets()}
    out = []
    for r in sorted(res, key=lambda x: x.host):
        in_scope = STATE.scope.in_scope(f"https://{r.host}/")
        out.append({"host": r.host, "ips": r.ips, "source": r.source,
                    "in_scope": in_scope, "alive": r.alive, "http_status": r.http_status,
                    "is_target": any(r.host in u for u in known)})
    return {"domain": req.domain, "count": len(out), "subdomains": out}


class AddTargetReq(BaseModel):
    host: str
    scheme: str = "https"


@app.post("/api/targets/add")
def add_target_api(req: AddTargetReq):
    from redteam.core.config import add_target
    base_url = f"{req.scheme}://{req.host}"
    if not STATE.scope.in_scope(base_url + "/"):
        raise HTTPException(403, f"{req.host} ngoài scope — không thể thêm làm target.")
    name = req.host
    ok = add_target(STATE.settings.targets_file, name, base_url, kind="web",
                    description=f"Subdomain {req.host}", tags=["subdomain"])
    if not ok:
        return {"ok": False, "reason": "đã tồn tại", "name": name}
    # Auto-seed management metadata (chưa quét, cần đánh dấu ủy quyền).
    STATE.management.update(name, {"priority": "P2", "sensitivity": "medium"})
    return {"ok": True, "name": name, "base_url": base_url}


@app.post("/api/management/target/{name}")
def management_update(name: str, req: MgmtUpdateReq):
    fields = {k: v for k, v in req.dict().items() if v is not None}
    return STATE.management.update(name, fields)


@app.get("/api/health")
def health():
    return {"ok": True, "modules": len(all_modules()), "targets": len(STATE.targets()),
            "scope_rules": len(STATE.scope.rules)}
