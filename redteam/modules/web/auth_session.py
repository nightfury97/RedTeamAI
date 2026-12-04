"""Authentication & session management checks.

Uses operator-supplied material only (target.auth) — it never brute-forces or
guesses credentials. With a session token/cookie configured it compares
authenticated vs unauthenticated access; without it, it inspects session cookies
and tokens-in-URL.

target.auth example:
  auth:
    headers: { Authorization: "Bearer <token>" }   # or
    cookie: "sid=<value>"
    protected_paths: ["/api/me", "/dashboard"]
"""
from __future__ import annotations

from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register


@register
class AuthSessionModule(Module):
    name = "auth-session"
    category = "web"
    description = "Session management: authenticated vs anonymous access, token-in-URL, cookie scope."
    technique = "OWASP-A07-AuthFailures"

    def _auth_headers(self, target: Target) -> dict:
        a = target.auth or {}
        h = dict(a.get("headers") or {})
        if a.get("cookie"):
            h["Cookie"] = a["cookie"]
        return h

    def generate_cases(self, target, ctx):
        a = target.auth or {}
        paths = a.get("protected_paths") or [
            lp["path"] for lp in ctx.recon.get("live_paths", []) if lp.get("status") in (200, 401, 403)
        ][:8]
        cases = [TestCase(module=self.name, name="token-in-url", technique=self.technique)]
        for p in paths:
            cases.append(TestCase(module=self.name, name=f"access:{p}",
                                  technique=self.technique, params={"path": p}))
        return cases

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []

        if case.name == "token-in-url":
            # Tokens / session ids leaked in query strings (logs, referrer).
            for pr in ctx.recon.get("params", []):
                u = pr["url"].lower()
                if any(k in u for k in ("token=", "sessionid=", "sid=", "auth=", "apikey=", "api_key=", "jwt=")):
                    findings.append(Finding(
                        module=self.name, title="Credential/token passed in URL",
                        severity=Severity.MEDIUM, confidence=Confidence.FIRM, target=target.name,
                        description="Secrets in query strings leak via logs, browser history and Referer headers.",
                        evidence=pr["url"][:200],
                        remediation="Send tokens in headers or POST bodies, never in the URL.",
                        technique=self.technique, test_case_id=case.id,
                    ))
            return findings

        # Compare authenticated vs anonymous access to a protected path.
        path = case.params["path"]
        url = target.base_url + path
        auth_h = self._auth_headers(target)
        try:
            # Explicitly anonymous: bypass any session the engine attaches.
            anon = ctx.http.get(url, no_auth=True)
        except Exception:
            return findings

        has_session = bool(auth_h) or bool(getattr(ctx.http, "default_headers", None))
        if not has_session:
            # No session at all — only flag if a sensitive-looking path is open anonymously.
            if anon.status == 200 and any(k in path.lower() for k in ("admin", "dashboard", "account", "me", "profile", "settings")):
                findings.append(Finding(
                    module=self.name, title=f"Sensitive path reachable anonymously: {path}",
                    severity=Severity.MEDIUM, confidence=Confidence.TENTATIVE, target=target.name,
                    description="A sensitive-looking path returned 200 without authentication. Confirm access control.",
                    evidence=f"GET {url} (no auth) -> 200",
                    remediation="Require authentication/authorization on this path.",
                    technique=self.technique, test_case_id=case.id,
                ))
            return findings

        # Only DATA/API endpoints are meaningful here. Public static assets and the
        # SPA shell are supposed to be identical with/without a session, so comparing
        # their bodies produces false positives — skip them.
        if not self._is_protected_candidate(path, anon):
            return findings

        try:
            # Authenticated request: engine attaches the session; auth_h overrides if present.
            authed = ctx.http.get(url, headers=auth_h or None)
        except Exception:
            return findings

        # Broken access control signal: a data endpoint returns the SAME content to an
        # anonymous caller as to the authenticated one.
        if (anon.status == 200 and authed.status == 200 and anon.text == authed.text
                and len(anon.text) > 0):
            findings.append(Finding(
                module=self.name, title=f"Data endpoint returns same content without auth: {path}",
                severity=Severity.MEDIUM, confidence=Confidence.TENTATIVE, target=target.name,
                description="An API/data endpoint returned identical content with and without the session. "
                            "If this response contains protected data, authorization is not enforced. Confirm manually.",
                evidence=f"GET {url}: anon=200 authed=200 (identical body)\n{anon.body_snippet}",
                remediation="Enforce server-side authorization on every data endpoint.",
                technique="OWASP-A01-AccessControl", test_case_id=case.id,
            ))
        ctx.emit("module_done", module=self.name, findings=len(findings))
        return findings

    # Static assets / SPA shell are public by design — never flag them.
    _STATIC = (".js", ".css", ".map", ".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg",
               ".woff", ".woff2", ".ttf", ".webp", ".json")
    _PUBLIC = ("/_next/", "/static/", "/assets/", "/robots.txt", "/sitemap", "/favicon",
               "/login", "/signin", "/register", "/.well-known/")

    def _is_protected_candidate(self, path: str, resp) -> bool:
        low = path.lower()
        if low.endswith(self._STATIC) or any(p in low for p in self._PUBLIC):
            return False
        ctype = resp.headers.get("content-type", "")
        # Treat as a data endpoint if it's under /api, or returns JSON, or looks sensitive.
        if "/api/" in low or low.startswith("/api"):
            return True
        if "json" in ctype:
            return True
        return any(k in low for k in ("admin", "dashboard", "account", "profile", "settings", "user", "me"))
