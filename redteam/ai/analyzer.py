"""AI analyzer: write an executive summary and triage notes for a run.

Takes the collected findings and produces a concise risk narrative. If no LLM
is configured, returns a deterministic summary computed from the findings.
"""
from __future__ import annotations

import json
from collections import Counter

from redteam.core.models import Finding, Severity

ANALYZER_SYSTEM = (
    "You are a security lead summarizing results of an AUTHORIZED red-team run. "
    "Be precise, avoid hype, prioritize by real exploitability and impact, and "
    "give actionable remediation. Output STRICT JSON only."
)


def summarize(llm, model_ref: str, target_name: str, findings: list[Finding]) -> dict:
    counts = Counter(str(f.severity) for f in findings)
    base = {
        "target": target_name,
        "total_findings": len(findings),
        "by_severity": dict(counts),
        "top_risks": [f.title for f in sorted(findings, key=lambda x: x.severity, reverse=True)[:5]],
        "ai_summary": "",
        "ai_generated": False,
    }
    if llm is None or not llm.available(model_ref) or not findings:
        base["ai_summary"] = _fallback_text(target_name, findings, counts)
        return base

    payload = [
        {"title": f.title, "severity": str(f.severity), "confidence": str(f.confidence),
         "module": f.module, "desc": f.description[:300]}
        for f in sorted(findings, key=lambda x: x.severity, reverse=True)[:40]
    ]
    prompt = f"""Target: {target_name}
Findings ({len(findings)}): {json.dumps(payload)[:6000]}

Return JSON:
{{"executive_summary":"2-4 sentences","prioritized_actions":["...","..."],
  "false_positive_watch":["titles that most need manual confirmation"]}}"""
    try:
        raw = llm.complete(prompt, model_ref=model_ref, system=ANALYZER_SYSTEM,
                           max_tokens=1200, temperature=0.3)
        data = _extract_json(raw)
        base["ai_summary"] = data.get("executive_summary", "")
        base["prioritized_actions"] = data.get("prioritized_actions", [])
        base["false_positive_watch"] = data.get("false_positive_watch", [])
        base["ai_generated"] = True
    except Exception as e:
        base["ai_summary"] = _fallback_text(target_name, findings, counts) + f" (AI summary unavailable: {e})"
    return base


def _fallback_text(target: str, findings: list[Finding], counts: Counter) -> str:
    if not findings:
        return f"No findings for {target}. Scope limited probes found no issues; consider deeper authenticated testing."
    high = counts.get("CRITICAL", 0) + counts.get("HIGH", 0)
    return (f"{len(findings)} findings on {target}: "
            f"{counts.get('CRITICAL',0)} critical, {counts.get('HIGH',0)} high, "
            f"{counts.get('MEDIUM',0)} medium, {counts.get('LOW',0)} low. "
            + ("Prioritize the high/critical items; several are tentative and need manual confirmation."
               if high else "Mostly hardening and informational items."))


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
