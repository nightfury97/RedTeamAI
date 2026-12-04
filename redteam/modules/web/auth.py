"""Authentication surface checks: HTTP methods, auth enforcement, verbose errors.

Safe by design: no credential brute-forcing. It probes whether protected
endpoints are reachable without auth and whether dangerous methods are allowed.
"""
from __future__ import annotations

from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register

DANGEROUS_METHODS = ["TRACE", "TRACK", "PUT", "DELETE"]


@register
class AuthSurfaceModule(Module):
    name = "auth-surface"
    category = "web"
    description = "Check HTTP methods, unauthenticated access to protected paths, verbose errors."
    technique = "OWASP-A01-AccessControl"

    def generate_cases(self, target, ctx):
        cases = [TestCase(module=self.name, name="http-methods", technique=self.technique)]
        # Probe live paths discovered by recon that returned 401/403 — confirm they stay protected.
        for lp in ctx.recon.get("live_paths", []):
            if lp["status"] in (401, 403):
                cases.append(TestCase(
                    module=self.name, name=f"authz:{lp['path']}",
                    technique=self.technique, params={"path": lp["path"], "expected": lp["status"]},
                ))
        return cases

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []
        if case.name == "http-methods":
            try:
                r = ctx.http.request("OPTIONS", target.base_url + "/")
                allow = r.headers.get("allow", "")
            except Exception:
                allow = ""
            for m in DANGEROUS_METHODS:
                if m in allow.upper():
                    findings.append(Finding(
                        module=self.name, title=f"Dangerous HTTP method allowed: {m}",
                        severity=Severity.MEDIUM, confidence=Confidence.FIRM, target=target.name,
                        description=f"Server advertises {m} via OPTIONS Allow header.",
                        evidence=f"Allow: {allow}",
                        remediation=f"Disable {m} unless explicitly required.",
                        technique=self.technique, test_case_id=case.id,
                    ))
            return findings

        # authz probe: a path that was 401/403 — does any trivial trick change that?
        path = case.params["path"]
        url = target.base_url + path
        try:
            r = ctx.http.get(url)
        except Exception:
            return findings
        if r.status == 200:
            findings.append(Finding(
                module=self.name, title=f"Protected path now returns 200: {path}",
                severity=Severity.HIGH, confidence=Confidence.TENTATIVE, target=target.name,
                description="A path previously seen as protected returned 200 without auth; verify access control.",
                evidence=f"GET {url} -> 200\n{r.body_snippet}",
                remediation="Enforce authorization server-side on every request to this path.",
                technique=self.technique, test_case_id=case.id,
            ))
        # Verbose errors
        if r.status >= 500 and any(k in r.text.lower() for k in ("traceback", "stack trace", "exception", "sqlstate")):
            findings.append(Finding(
                module=self.name, title=f"Verbose server error at {path}",
                severity=Severity.LOW, confidence=Confidence.FIRM, target=target.name,
                description="Stack trace / internal error leaked to the client.",
                evidence=r.body_snippet, remediation="Return generic errors; log details server-side only.",
                technique="OWASP-A05-Misconfig", test_case_id=case.id,
            ))
        return findings
