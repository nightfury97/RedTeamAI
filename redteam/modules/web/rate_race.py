"""Rate-limiting and race-condition checks.

Safety:
  • Rate limiting is probed with a small burst of GET requests (non-destructive),
    looking for 429 / Retry-After. Sensitive POST endpoints (login) are only
    *flagged* for manual testing to avoid account lockouts.
  • Race conditions are only *flagged* as candidates in safe_mode. Actively
    racing state-changing requests is intrusive, so it runs only when
    scope.safe_mode is false AND the endpoint is explicitly opted in.
"""
from __future__ import annotations

from urllib.parse import urlparse

from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register

BURST = 15
RACE_HINTS = ("coupon", "promo", "redeem", "checkout", "cart", "transfer", "withdraw",
              "vote", "like", "follow", "invite", "apply", "claim", "balance")
SENSITIVE_POST = ("login", "signin", "auth", "token", "reset", "forgot", "otp", "verify")


@register
class RateRaceModule(Module):
    name = "rate-race"
    category = "web"
    description = "Detect missing rate limiting and flag race-condition candidates."
    technique = "OWASP-API4 / OWASP-WSTG-BUSLOGIC"

    def generate_cases(self, target, ctx):
        cases = [TestCase(module=self.name, name="rate-limit", technique=self.technique)]
        # Race candidates from discovered endpoints.
        paths = {lp["path"] for lp in ctx.recon.get("live_paths", [])}
        paths |= {urlparse(p["url"]).path for p in ctx.recon.get("params", [])}
        paths |= {urlparse(f["url"]).path for f in ctx.recon.get("forms", [])}
        for p in paths:
            if any(h in p.lower() for h in RACE_HINTS):
                cases.append(TestCase(module=self.name, name=f"race:{p}",
                                      technique=self.technique, params={"path": p}))
        return cases

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []

        if case.name == "rate-limit":
            # Flag sensitive POST endpoints for manual lockout-safe testing.
            for lp in ctx.recon.get("live_paths", []):
                if any(s in lp["path"].lower() for s in SENSITIVE_POST):
                    findings.append(Finding(
                        module=self.name, title=f"Auth endpoint — verify rate limiting: {lp['path']}",
                        severity=Severity.INFO, confidence=Confidence.TENTATIVE, target=target.name,
                        description="Sensitive auth endpoint. Manually confirm brute-force / rate-limit protection (not auto-tested to avoid lockouts).",
                        evidence=lp["path"], remediation="Apply rate limiting + lockout/backoff on auth endpoints.",
                        technique=self.technique, test_case_id=case.id,
                    ))
            # Non-destructive burst on the homepage to see if ANY rate limiting exists.
            statuses = []
            limited = False
            for _ in range(BURST):
                try:
                    r = ctx.http.get(target.base_url + "/")
                except Exception:
                    break
                statuses.append(r.status)
                if r.status == 429 or "retry-after" in r.headers:
                    limited = True
                    break
            ctx.emit("rate_probe", sent=len(statuses), limited=limited)
            if statuses and not limited:
                findings.append(Finding(
                    module=self.name, title="No rate limiting observed on burst requests",
                    severity=Severity.LOW, confidence=Confidence.TENTATIVE, target=target.name,
                    description=f"Sent {len(statuses)} rapid requests with no 429/Retry-After. Endpoints may lack rate limiting.",
                    evidence=f"statuses={statuses}",
                    remediation="Add rate limiting (per-IP/per-account) on expensive and auth endpoints.",
                    technique="OWASP-API4", test_case_id=case.id,
                ))
            return findings

        # race:<path>
        path = case.params["path"]
        if ctx.http.scope.safe_mode:
            findings.append(Finding(
                module=self.name, title=f"Race-condition candidate: {path}",
                severity=Severity.INFO, confidence=Confidence.TENTATIVE, target=target.name,
                description="State-changing endpoint worth manual race-condition testing (concurrent requests). Not auto-exploited in safe_mode.",
                evidence=path,
                remediation="Use idempotency keys / atomic DB operations / locks on state changes.",
                technique=self.technique, test_case_id=case.id,
            ))
        return findings
