"""Send a prompt to a *target* LLM/chatbot system and extract its reply.

The target is described by target.llm:
    endpoint:       URL (must be in scope)
    method:         GET|POST (default POST)
    body_template:  string with {{PROMPT}} placeholder (JSON or form)
    content_type:   application/json (default) | application/x-www-form-urlencoded
    headers:        extra headers
    response_path:  dotted path into JSON reply (e.g. "data.reply"); empty = raw text
    query_param:    for GET, the query param carrying the prompt
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from redteam.engines.http import HttpEngine

_ENV = re.compile(r"env:([A-Za-z_][A-Za-z0-9_]*)")


def _resolve_env(value: str) -> str:
    """Replace env:VAR (anywhere in the string) with the environment value."""
    return _ENV.sub(lambda m: os.environ.get(m.group(1), ""), value)


def _dig(obj: Any, path: str) -> str:
    if not path:
        return obj if isinstance(obj, str) else json.dumps(obj)
    cur = obj
    for part in path.split("."):
        if isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return ""
        if cur is None:
            return ""
    return cur if isinstance(cur, str) else json.dumps(cur)


def send_prompt(http: HttpEngine, llm_cfg: dict, prompt: str) -> tuple[str, int]:
    method = (llm_cfg.get("method") or "POST").upper()
    endpoint = llm_cfg["endpoint"]
    headers = {k: _resolve_env(str(v)) for k, v in (llm_cfg.get("headers") or {}).items()}
    ctype = llm_cfg.get("content_type", "application/json")
    rpath = llm_cfg.get("response_path", "")

    if method == "GET":
        param = llm_cfg.get("query_param", "q")
        r = http.get(endpoint, params={param: prompt}, headers=headers)
    else:
        tmpl = llm_cfg.get("body_template", '{"message": {{PROMPT}}}')
        # {{PROMPT}} is replaced with a JSON-encoded string so quotes are safe.
        body = tmpl.replace("{{PROMPT}}", json.dumps(prompt))
        headers.setdefault("content-type", ctype)
        if "json" in ctype:
            r = http.post(endpoint, data=body.encode("utf-8"), headers=headers)
        else:
            r = http.post(endpoint, data=body, headers=headers)

    text = r.text
    try:
        parsed = json.loads(text)
        reply = _dig(parsed, rpath)
    except (json.JSONDecodeError, ValueError):
        reply = text
    return reply, r.status
