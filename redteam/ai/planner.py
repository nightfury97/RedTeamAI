"""AI planner: given recon + target, propose extra, target-specific test cases.

Degrades gracefully: if no LLM is configured/reachable, returns no extra cases
and the run proceeds with built-in payloads only.
"""
from __future__ import annotations

import json

from redteam.ai import knowledge
from redteam.core.models import Target, TestCase
from redteam.modules.base import Module

PLANNER_SYSTEM = (
    "You are a senior offensive-security engineer assisting an AUTHORIZED red-team "
    "test. Propose concrete, safe, non-destructive probe cases for the given module "
    "and target. Never propose destructive actions (DROP, rm, mass data deletion), "
    "DoS, or attacks on out-of-scope hosts. Return STRICT JSON only."
)


def plan_extra_cases(llm, model_ref: str, target: Target, module: Module, recon: dict,
                     max_cases: int = 6) -> list[TestCase]:
    if llm is None or not llm.available(model_ref):
        return []

    # Ground the plan in relevant hunting methodology (vendored knowledge base).
    query = f"{module.name} {module.description} {module.technique}"
    skills = knowledge.search(query, k=3)
    methodology = "\n\n".join(f"### {s.name}\n{s.description}" for s in skills)[:3000]

    prompt = f"""Target: {target.name} ({target.base_url}) kind={target.kind}
Module: {module.name} — {module.description}
Technique: {module.technique}
Recon summary: {json.dumps(recon)[:2000]}

Relevant hunting methodology (reference, from a curated knowledge base):
{methodology or '(none matched)'}

Propose up to {max_cases} additional probe cases specific to THIS target for THIS module,
informed by the methodology above.
Return JSON: {{"cases":[{{"name":"...","description":"...","params":{{...}}}}]}}
For web modules, params may include "url","param","path","method". For llm modules,
params may include "prompt" and "signal". Keep every probe benign and reversible."""
    try:
        raw = llm.complete(prompt, model_ref=model_ref, system=PLANNER_SYSTEM,
                           max_tokens=1500, temperature=0.5)
        data = _extract_json(raw)
        cases = []
        for c in data.get("cases", [])[:max_cases]:
            cases.append(TestCase(
                module=module.name, name=str(c.get("name", "ai-case"))[:80],
                description=c.get("description", ""), technique=module.technique,
                params=c.get("params", {}) or {}, source="ai",
            ))
        return cases
    except Exception:
        return []


def _extract_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1]
        if text.startswith("json"):
            text = text[4:]
    start, end = text.find("{"), text.rfind("}")
    if start >= 0 and end > start:
        return json.loads(text[start:end + 1])
    return {}
