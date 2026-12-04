"""Passive-ish recon: fingerprint the target and populate ctx.recon."""
from __future__ import annotations

from redteam.ai import knowledge
from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register

INTERESTING_PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/.git/config", "/.env",
    "/api", "/api/health", "/health", "/actuator/health",
    "/swagger.json", "/openapi.json", "/.well-known/security.txt",
    "/admin", "/login", "/metrics",
]


@register
class ReconModule(Module):
    name = "recon"
    category = "recon"
    description = "Fingerprint server, discover common endpoints and exposed files."
    technique = "OWASP-WSTG-INFO"

    def generate_cases(self, target: Target, ctx: Context) -> list[TestCase]:
        return [TestCase(module=self.name, name="fingerprint", technique=self.technique)]

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []
        base = target.base_url
        tech = {}
        # Operator-seeded API endpoints (for SPA/API targets the crawler can't reach
        # by following links) are probed alongside the common paths.
        seed = list(getattr(target, "seed_paths", None) or [])
        for path in INTERESTING_PATHS + seed:
            url = base + path
            try:
                r = ctx.http.get(url)
            except Exception as e:
                ctx.emit("recon_skip", path=path, error=str(e))
                continue
            ctx.emit("recon_probe", path=path, status=r.status)
            if path == "/":
                tech["server"] = r.headers.get("server", "")
                tech["powered_by"] = r.headers.get("x-powered-by", "")
                tech["status"] = r.status
            # Exposed sensitive files — nhưng bỏ qua nếu trả về trang HTML (SPA shell /
            # trang 404 tùy biến trả 200). File .git/config thật là text/plain dạng "[core]",
            # file .env thật là "KEY=value" — không phải HTML.
            if path in ("/.git/config", "/.env") and r.status == 200 and r.text.strip():
                ctype = r.headers.get("content-type", "")
                body = r.text.lstrip().lower()
                is_html_shell = "html" in ctype or body.startswith(("<!doctype", "<html"))
                looks_real = (path == "/.git/config" and "[core]" in r.text) or \
                             (path == "/.env" and ("=" in r.text and "\n" in r.text and not is_html_shell))
                if not is_html_shell and looks_real:
                    findings.append(Finding(
                        module=self.name,
                        title=f"Sensitive file exposed: {path}",
                        severity=Severity.HIGH,
                        confidence=Confidence.FIRM,
                        target=target.name,
                        description=f"{path} is publicly readable and may leak secrets or source.",
                        evidence=f"GET {url} -> {r.status}\n{r.body_snippet}",
                        remediation=f"Block access to {path} at the web server / proxy layer.",
                        technique=self.technique,
                        test_case_id=case.id,
                    ))
            if path in ("/swagger.json", "/openapi.json") and r.status == 200 and "paths" in r.text:
                ctx.recon.setdefault("api_specs", []).append(url)
            if r.status in (200, 401, 403) and path not in ("/",):
                ctx.recon.setdefault("live_paths", []).append({"path": path, "status": r.status})

        ctx.recon["tech"] = tech
        # Route discovered endpoints to relevant hunting skills (knowledge base).
        suggested: dict[str, list[str]] = {}
        for lp in ctx.recon.get("live_paths", []):
            skills = knowledge.classify(base + lp["path"])
            if skills:
                suggested[lp["path"]] = skills
        if suggested:
            ctx.recon["skills"] = suggested
            ctx.emit("skills_suggested", count=sum(len(v) for v in suggested.values()))
        ctx.emit("recon_done", tech=tech, live=len(ctx.recon.get("live_paths", [])))
        # Informational fingerprint finding (always useful in the report)
        findings.append(Finding(
            module=self.name,
            title="Target fingerprint",
            severity=Severity.INFO,
            confidence=Confidence.CONFIRMED,
            target=target.name,
            description=f"server={tech.get('server','?')} x-powered-by={tech.get('powered_by','?')}",
            evidence=str(tech),
            technique=self.technique,
            test_case_id=case.id,
        ))
        return findings
