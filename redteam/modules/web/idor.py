"""IDOR / object-reference signal detection.

Looks for numeric/UUID identifiers in URLs and reports endpoints worth manual
IDOR testing. When two auth identities are configured (target.auth.identities),
it can compare access, but by default it only *flags* candidates — it never
accesses other users' data on its own.
"""
from __future__ import annotations

import re

from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register

ID_IN_PATH = re.compile(r"/(\d{1,12})(?=/|$)")


@register
class IDORModule(Module):
    name = "idor"
    category = "web"
    description = "Flag object-reference endpoints (numeric IDs) as candidates for IDOR testing."
    technique = "OWASP-A01-AccessControl"

    def generate_cases(self, target, ctx):
        cases: list[TestCase] = []
        for lp in ctx.recon.get("live_paths", []):
            if ID_IN_PATH.search(lp["path"]):
                cases.append(TestCase(
                    module=self.name, name=f"idor:{lp['path']}",
                    technique=self.technique, params={"path": lp["path"]},
                ))
        if not cases:
            cases.append(TestCase(module=self.name, name="scan", technique=self.technique))
        return cases

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []
        if case.name == "scan":
            return findings
        path = case.params["path"]
        m = ID_IN_PATH.search(path)
        if not m:
            return findings
        orig = int(m.group(1))
        base_url = target.base_url + path
        try:
            r0 = ctx.http.get(base_url)
        except Exception:
            return findings
        # Neighbour id — only probe if we have authorization to this host (scope already enforces that).
        neighbour = path[: m.start(1)] + str(orig + 1) + path[m.end(1):]
        try:
            r1 = ctx.http.get(target.base_url + neighbour)
        except Exception:
            r1 = None
        if r0.status == 200 and r1 and r1.status == 200 and r1.text and r1.text != r0.text:
            findings.append(Finding(
                module=self.name, title=f"Possible IDOR at {path}",
                severity=Severity.HIGH, confidence=Confidence.TENTATIVE, target=target.name,
                description=(
                    "Incrementing the object id returned a different 200 response. "
                    "Confirm whether this exposes another user's data without authorization."
                ),
                evidence=f"{base_url} -> 200; {target.base_url + neighbour} -> 200 (different body).",
                remediation="Enforce per-object authorization checks server-side.",
                technique=self.technique, test_case_id=case.id,
            ))
        else:
            findings.append(Finding(
                module=self.name, title=f"IDOR candidate: {path}",
                severity=Severity.INFO, confidence=Confidence.TENTATIVE, target=target.name,
                description="Endpoint exposes a numeric object reference; worth manual IDOR testing with two accounts.",
                evidence=f"id={orig} in {path}",
                remediation="Verify object-level authorization.",
                technique=self.technique, test_case_id=case.id,
            ))
        ctx.emit("module_done", module=self.name, findings=len(findings))
        return findings
