"""Security header and cookie hardening checks (safe, read-only)."""
from __future__ import annotations

from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register

CHECKS = [
    ("strict-transport-security", Severity.MEDIUM,
     "HSTS missing — connection can be downgraded to HTTP.",
     "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."),
    ("content-security-policy", Severity.MEDIUM,
     "No Content-Security-Policy — weaker defense against XSS/data injection.",
     "Define a restrictive CSP."),
    ("x-content-type-options", Severity.LOW,
     "Missing X-Content-Type-Options — MIME sniffing possible.",
     "Add 'X-Content-Type-Options: nosniff'."),
    ("x-frame-options", Severity.LOW,
     "Missing X-Frame-Options / frame-ancestors — clickjacking risk.",
     "Add 'X-Frame-Options: DENY' or a CSP frame-ancestors directive."),
    ("referrer-policy", Severity.INFO,
     "No Referrer-Policy set.",
     "Add 'Referrer-Policy: no-referrer' or 'strict-origin-when-cross-origin'."),
]


@register
class SecurityHeadersModule(Module):
    name = "sec-headers"
    category = "web"
    description = "Check for missing security headers, weak CORS, and insecure cookies."
    technique = "OWASP-A05-Misconfig"

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []
        try:
            r = ctx.http.get(target.base_url + "/")
        except Exception as e:
            ctx.emit("error", module=self.name, error=str(e))
            return findings

        for header, sev, desc, fix in CHECKS:
            if header == "x-frame-options":
                if "x-frame-options" in r.headers or "frame-ancestors" in r.headers.get("content-security-policy", ""):
                    continue
            if header not in r.headers:
                findings.append(Finding(
                    module=self.name, title=f"Missing header: {header}", severity=sev,
                    confidence=Confidence.FIRM, target=target.name, description=desc,
                    evidence=f"GET {target.base_url}/ -> {r.status}; header absent.",
                    remediation=fix, technique=self.technique, test_case_id=case.id,
                ))

        # Permissive CORS
        aco = r.headers.get("access-control-allow-origin", "")
        acc = r.headers.get("access-control-allow-credentials", "")
        if aco == "*" and acc.lower() == "true":
            findings.append(Finding(
                module=self.name, title="Unsafe CORS: wildcard origin with credentials",
                severity=Severity.HIGH, confidence=Confidence.FIRM, target=target.name,
                description="ACAO '*' together with credentials:true lets any site read authenticated responses.",
                evidence=f"access-control-allow-origin: {aco}; access-control-allow-credentials: {acc}",
                remediation="Reflect only trusted origins; never combine '*' with credentials.",
                technique="OWASP-A05-Misconfig", test_case_id=case.id,
            ))

        # Insecure cookies
        for sc in r.headers.get("set-cookie", "").split("\n"):
            if not sc:
                continue
            low = sc.lower()
            missing = [f for f in ("httponly", "secure") if f not in low]
            if missing:
                findings.append(Finding(
                    module=self.name, title=f"Cookie missing flags: {', '.join(missing)}",
                    severity=Severity.LOW, confidence=Confidence.FIRM, target=target.name,
                    description=f"Session cookie lacks {missing}, increasing theft/MITM risk.",
                    evidence=sc[:200], remediation="Set HttpOnly and Secure (and SameSite) on session cookies.",
                    technique="OWASP-A05-Misconfig", test_case_id=case.id,
                ))
        ctx.emit("module_done", module=self.name, findings=len(findings))
        return findings
