"""Authenticated-scanning support ("deep web" / behind-login testing).

Given a target.auth block, the Authenticator obtains a session (static token,
cookie, or by performing a real login) and returns headers to attach to EVERY
request for the rest of the run. Credentials may use env:VAR indirection so they
never need to live in the repo.

Supported modes (target.auth.mode):

  bearer:   token: env:QK4_TOKEN            # Authorization: Bearer <token>
            header: Authorization           # optional (default Authorization)
            prefix: "Bearer "               # optional

  header:   headers: { X-API-Key: env:KEY } # arbitrary static headers

  cookie:   cookie: "sid=...; other=..."    # raw Cookie header

  login:    url: https://host/api/auth/login
            method: POST                    # default POST
            content_type: application/json  # or application/x-www-form-urlencoded
            credentials:                    # mapped into the login body
              username: env:QK4_TEST_USERNAME
              password: env:QK4_TEST_PASSWORD
            fields: { username: username, password: password }  # body field names
            token_path: data.accessToken    # JSON path to the token in the response
            token_header: Authorization     # how to send it (default Authorization)
            token_prefix: "Bearer "         # default "Bearer "
            # If token_path is omitted, the login's Set-Cookie session is reused
            # automatically (the engine's client keeps the cookie jar).
            csrf_url: ...                    # optional: GET this first
            csrf_regex: 'name="_csrf" value="([^"]+)"'  # capture group 1
            csrf_field: _csrf               # body field to put the csrf token in
            verify_url: https://host/api/auth/me   # optional session check
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

_ENV = re.compile(r"env:([A-Za-z_][A-Za-z0-9_]*)")


def resolve_env(value: Any) -> Any:
    if isinstance(value, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1), ""), value)
    return value


def _dig(obj: Any, path: str) -> str:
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


@dataclass
class AuthResult:
    ok: bool
    headers: dict[str, str] = field(default_factory=dict)
    detail: str = ""


class Authenticator:
    def __init__(self, auth_cfg: dict):
        self.cfg = auth_cfg or {}
        self.mode = (self.cfg.get("mode") or self._infer_mode()).lower()

    def _infer_mode(self) -> str:
        if self.cfg.get("url") or self.cfg.get("credentials"):
            return "login"
        if self.cfg.get("token"):
            return "bearer"
        if self.cfg.get("cookie"):
            return "cookie"
        if self.cfg.get("headers"):
            return "header"
        return "none"

    def authenticate(self, http) -> AuthResult:
        try:
            if self.mode == "bearer":
                return self._bearer()
            if self.mode == "header":
                return self._header()
            if self.mode == "cookie":
                return self._cookie()
            if self.mode == "login":
                return self._login(http)
            return AuthResult(ok=False, detail="no auth configured")
        except Exception as e:
            return AuthResult(ok=False, detail=f"auth error: {e}")

    # -- static modes ------------------------------------------------------
    def _bearer(self) -> AuthResult:
        token = resolve_env(self.cfg.get("token", ""))
        if not token:
            return AuthResult(ok=False, detail="bearer token empty (check env var)")
        header = self.cfg.get("header", "Authorization")
        prefix = self.cfg.get("prefix", "Bearer ")
        return AuthResult(ok=True, headers={header: f"{prefix}{token}"}, detail="bearer token set")

    def _header(self) -> AuthResult:
        headers = {k: resolve_env(v) for k, v in (self.cfg.get("headers") or {}).items()}
        headers = {k: v for k, v in headers.items() if v}
        return AuthResult(ok=bool(headers), headers=headers,
                          detail="static headers set" if headers else "no header values")

    def _cookie(self) -> AuthResult:
        cookie = resolve_env(self.cfg.get("cookie", ""))
        if not cookie:
            return AuthResult(ok=False, detail="cookie empty")
        return AuthResult(ok=True, headers={"Cookie": cookie}, detail="cookie set")

    # -- login flow --------------------------------------------------------
    def _login(self, http) -> AuthResult:
        url = resolve_env(self.cfg["url"])
        method = (self.cfg.get("method") or "POST").upper()
        ctype = self.cfg.get("content_type", "application/json")

        # Optional CSRF pre-fetch.
        csrf_val = ""
        if self.cfg.get("csrf_url"):
            cr = http.get(resolve_env(self.cfg["csrf_url"]))
            m = re.search(self.cfg.get("csrf_regex", ""), cr.text)
            if m:
                csrf_val = m.group(1)

        # Build the login body from credentials + field-name mapping.
        creds = {k: resolve_env(v) for k, v in (self.cfg.get("credentials") or {}).items()}
        fields = self.cfg.get("fields") or {k: k for k in creds}  # name mapping
        body: dict[str, Any] = {}
        for logical, value in creds.items():
            body[fields.get(logical, logical)] = value
        if csrf_val and self.cfg.get("csrf_field"):
            body[self.cfg["csrf_field"]] = csrf_val

        headers = {"content-type": ctype}
        if "json" in ctype:
            resp = http.post(url, data=json.dumps(body).encode("utf-8"), headers=headers)
        else:
            from urllib.parse import urlencode
            resp = http.post(url, data=urlencode(body), headers=headers)

        if resp.status >= 400:
            return AuthResult(ok=False, detail=f"login HTTP {resp.status}: {resp.text[:200]}")

        token_path = self.cfg.get("token_path")
        if token_path:
            try:
                parsed = json.loads(resp.text)
            except (json.JSONDecodeError, ValueError):
                return AuthResult(ok=False, detail="login response not JSON; cannot extract token")
            token = _dig(parsed, token_path)
            if not token:
                return AuthResult(ok=False, detail=f"token not found at '{token_path}'")
            header = self.cfg.get("token_header", "Authorization")
            prefix = self.cfg.get("token_prefix", "Bearer ")
            return AuthResult(ok=True, headers={header: f"{prefix}{token}"},
                              detail=f"logged in, token via {token_path}")

        # Cookie-session login: the engine's client keeps Set-Cookie automatically.
        if "set-cookie" in resp.headers:
            return AuthResult(ok=True, headers={}, detail="logged in (session cookie in jar)")
        return AuthResult(ok=False, detail="login returned no token_path match and no Set-Cookie")


def verify_session(http, auth_cfg: dict, headers: dict[str, str]) -> tuple[bool, str]:
    """Hit verify_url with the auth headers; a 2xx (non-login) response = good."""
    url = (auth_cfg or {}).get("verify_url")
    if not url:
        return True, "no verify_url (skipped)"
    try:
        r = http.get(resolve_env(url), headers=headers)
    except Exception as e:
        return False, f"verify error: {e}"
    low = r.text.lower()
    looks_unauth = r.status in (401, 403) or '"success":false' in low.replace(" ", "")
    return (r.status < 400 and not looks_unauth), f"verify {url} -> {r.status}"
