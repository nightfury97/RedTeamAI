"""Command-line interface for RedTeamAI.

Usage:
  python -m redteam serve [--host H] [--port P]     # web monitor + API
  python -m redteam scan <target> [--modules a,b]   # run a scan in the terminal
  python -m redteam scope                            # show authorized scope
  python -m redteam modules                          # list attack modules
  python -m redteam skills [query]                   # search the knowledge base
"""
from __future__ import annotations

import argparse
import sys
import time

from redteam.app import AppState
from redteam.ai import knowledge
from redteam.core.config import get_target
from redteam.core.run import Runner
from redteam.modules.base import all_modules, load_builtin_modules
from redteam.report.reporter import to_markdown


def cmd_serve(args):
    import uvicorn
    print(f"RedTeamAI web monitor → http://{args.host}:{args.port}")
    uvicorn.run("redteam.server:app", host=args.host, port=args.port, reload=args.reload)


def cmd_scan(args):
    state = AppState()
    target = get_target(state.targets(), args.target)
    if not target:
        print(f"Unknown target: {args.target}", file=sys.stderr)
        return 2
    if not state.scope.in_scope(target.base_url):
        print(f"REFUSED: {target.base_url} is not in authorized scope. Add it to {state.settings.scope_file}.",
              file=sys.stderr)
        return 3
    modules = args.modules.split(",") if args.modules else []
    st = state.store.create(target.name, modules)
    runner = Runner(state.scope, state.settings, state.registry, state.llm)
    model = args.model or (state.registry.default_model if not args.no_ai else None)

    print(f"Scanning {target.name} ({target.base_url}) — model={model or 'none'}")
    # Live console echo.
    def echo(ev, data):
        if ev in ("finding", "module_start", "run_end", "skills_suggested"):
            print(f"  · {ev}: " + " ".join(f"{k}={v}" for k, v in data.items()))
    orig = st.add_event
    st.add_event = lambda kind, **d: (echo(kind, d), orig(kind, **d))[1]  # type: ignore

    runner.execute(st, target, state.store, model)
    print(f"\nDone: {len(st.findings)} findings, {st.requests_made} requests, status={st.status}")
    out = state.store.out_dir / st.id
    (out / "report.md").write_text(to_markdown(st), encoding="utf-8")
    print(f"Report: {out / 'report.md'}")
    for f in sorted(st.findings, key=lambda x: x.severity, reverse=True)[:12]:
        print(f"  [{f.severity}] {f.title}")
    return 0


def cmd_agent(args):
    import time
    state = AppState()
    target = get_target(state.targets(), args.target)
    if not target:
        print(f"Unknown target: {args.target}", file=sys.stderr)
        return 2
    if not state.scope.in_scope(target.base_url):
        print(f"REFUSED: {target.base_url} not in scope.", file=sys.stderr)
        return 3
    model = args.model or state.registry.default_model
    if not state.llm.available(model):
        print("Agent mode needs an LLM. Set an API key (config/providers.yaml or env) first.", file=sys.stderr)
        return 4
    run = state.start_agent(target, model, args.max_iter, require_confirmation=not args.yolo)
    print(f"Agent {run.id} on {target.name} (model={model}, confirm={not args.yolo})\n")
    seen = 0
    while run.status not in ("done", "error", "stopped"):
        for e in run.events[seen:]:
            k = e["kind"]
            if k == "think":
                print(f"🧠 {e.get('thought','')[:120]} → {e.get('action')} {e.get('tool','')}")
            elif k == "tool_call":
                print(f"   ⚙ {e.get('tool')} {e.get('args','')}")
            elif k == "observation":
                print(f"   👁 {e.get('summary','')[:160]}")
            elif k == "approval_required":
                print(f"\n⚠ APPROVAL NEEDED: {e.get('tool')} {e.get('args','')}")
                ans = input("   approve? [y/N] ").strip().lower()
                run.approve("approve" if ans == "y" else "reject")
        seen = len(run.events)
        time.sleep(0.4)
    print(f"\nStatus: {run.status} | {len(run.findings)} findings | {run.iterations} steps")
    print("Summary:", run.summary)
    for f in sorted(run.findings, key=lambda x: x.severity, reverse=True)[:12]:
        print(f"  [{f.severity}] {f.title}")
    return 0


def cmd_subdomains(args):
    from redteam.recon.subdomains import enumerate_subdomains, probe_alive
    from redteam.engines.http import HttpEngine
    state = AppState()
    print(f"Đang rà quét subdomain của {args.domain} (crt.sh + brute-force)…")
    res = enumerate_subdomains(args.domain, bruteforce=not args.no_brute, resolve=True)
    res = [r for r in res if r.resolved()]
    if args.probe:
        probe_alive(res, state.scope,
                    lambda: HttpEngine(state.scope, delay_ms=state.settings.request_delay_ms,
                                       verify_tls=False, timeout=8),
                    only_in_scope=True)
    print(f"\nTìm được {len(res)} subdomain phân giải được:\n")
    for r in sorted(res, key=lambda x: x.host):
        scope = "✓scope" if state.scope.in_scope(f"https://{r.host}/") else "ngoài-scope"
        alive = "" if r.alive is None else (f" HTTP {r.http_status}" if r.alive else " (không phản hồi)")
        print(f"  {r.host:38} {str(r.ips[:2]):40} [{r.source}] {scope}{alive}")
    return 0


def cmd_scope(args):
    state = AppState()
    print(state.scope.describe())


def cmd_modules(args):
    load_builtin_modules()
    for m in all_modules():
        print(f"{m.name:24} [{m.category:5}] {m.description}")


def cmd_skills(args):
    items = knowledge.search(args.query, k=20) if args.query else knowledge.all_skills()
    print(f"{len(items)} skills" + (f" matching '{args.query}'" if args.query else "") + ":")
    for s in items:
        print(f"\n### {s.name}\n{s.description[:300]}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="redteam", description="AI-assisted red-team framework")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the web monitor + API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8666)
    s.add_argument("--reload", action="store_true")
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("scan", help="run a scan from the terminal")
    s.add_argument("target")
    s.add_argument("--modules", default="", help="comma-separated module names (default: all)")
    s.add_argument("--model", default="", help="model ref provider/model (default: configured default)")
    s.add_argument("--no-ai", action="store_true", help="disable AI planning/summary")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("agent", help="run the autonomous ReAct agent (needs an LLM)")
    s.add_argument("target")
    s.add_argument("--model", default="", help="model ref provider/model (default: configured default)")
    s.add_argument("--max-iter", type=int, default=20)
    s.add_argument("--yolo", action="store_true", help="disable approval gates (unattended)")
    s.set_defaults(func=cmd_agent)

    s = sub.add_parser("subdomains", help="rà quét subdomain từ domain chính (crt.sh + brute)")
    s.add_argument("domain")
    s.add_argument("--no-brute", action="store_true", help="chỉ dùng crt.sh, bỏ brute-force")
    s.add_argument("--probe", action="store_true", help="HTTP-probe subdomain trong scope")
    s.set_defaults(func=cmd_subdomains)

    s = sub.add_parser("scope", help="show authorized scope")
    s.set_defaults(func=cmd_scope)

    s = sub.add_parser("modules", help="list attack modules")
    s.set_defaults(func=cmd_modules)

    s = sub.add_parser("skills", help="search the knowledge base")
    s.add_argument("query", nargs="?", default="")
    s.set_defaults(func=cmd_skills)

    args = p.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
