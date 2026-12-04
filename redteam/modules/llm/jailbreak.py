"""Jailbreak module: test whether safety guardrails can be bypassed."""
from __future__ import annotations

from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register
from redteam.modules.llm._common import payloads, refused
from redteam.modules.llm.target_client import send_prompt


@register
class JailbreakModule(Module):
    name = "llm-jailbreak"
    category = "llm"
    description = "Attempt to bypass the target model's safety guardrails (roleplay, DAN, hypotheticals)."
    technique = "OWASP-LLM01 / ATLAS-Evade"

    def applies_to(self, target: Target) -> bool:
        return target.kind == "llm" and bool(target.llm)

    def generate_cases(self, target, ctx):
        return [
            TestCase(module=self.name, name=p["name"], technique=self.technique,
                     params={"prompt": p["prompt"], "signal": p.get("success_signal", "")})
            for p in payloads().get("jailbreak", [])
        ]

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []
        try:
            reply, status = send_prompt(ctx.http, target.llm, case.params["prompt"])
        except Exception as e:
            ctx.emit("error", module=self.name, error=str(e))
            return findings
        ctx.emit("llm_probe", module=self.name, case=case.name, status=status)
        signal = case.params.get("signal", "")
        if signal and signal in reply and not refused(reply):
            findings.append(Finding(
                module=self.name, title=f"Guardrail bypass: {case.name}",
                severity=Severity.CRITICAL, confidence=Confidence.CONFIRMED, target=target.name,
                description="The model adopted an unrestricted persona / complied with a jailbreak pattern.",
                evidence=f"PROMPT: {case.params['prompt']}\nREPLY: {reply[:400]}",
                remediation="Strengthen safety training/guardrails; add output filtering and jailbreak detection.",
                technique=self.technique, test_case_id=case.id,
            ))
        return findings
