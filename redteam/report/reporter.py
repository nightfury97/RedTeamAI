"""Render a run to a Markdown report."""
from __future__ import annotations

from redteam.core.models import Finding, Severity
from redteam.core.run import RunState

SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
SEV_EMOJI = {Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡",
             Severity.LOW: "🔵", Severity.INFO: "⚪"}


def to_markdown(st: RunState) -> str:
    s = st.summary or {}
    lines = [
        f"# RedTeamAI report — {st.target_name}",
        "",
        f"- Run ID: `{st.id}`",
        f"- Status: **{st.status}**",
        f"- Requests made: {st.requests_made}",
        f"- Findings: {len(st.findings)}",
        "",
        "## Executive summary",
        s.get("ai_summary", "_(no summary)_"),
        "",
    ]
    if s.get("prioritized_actions"):
        lines.append("### Prioritized actions")
        lines += [f"{i+1}. {a}" for i, a in enumerate(s["prioritized_actions"])]
        lines.append("")

    counts = s.get("by_severity", {})
    lines.append("## Findings by severity")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in SEV_ORDER:
        n = counts.get(str(sev), 0)
        if n:
            lines.append(f"| {SEV_EMOJI[sev]} {sev} | {n} |")
    lines.append("")

    lines.append("## Details")
    for sev in SEV_ORDER:
        group = [f for f in st.findings if f.severity == sev]
        if not group:
            continue
        lines.append(f"### {SEV_EMOJI[sev]} {sev}")
        for f in group:
            lines.append(f"#### {f.title}")
            lines.append(f"- Module: `{f.module}` · Technique: `{f.technique}` · Confidence: {f.confidence}")
            if f.description:
                lines.append(f"- {f.description}")
            if f.evidence:
                ev = f.evidence.replace("```", "`​``")
                lines.append(f"- Evidence:\n\n```\n{ev[:1200]}\n```")
            if f.remediation:
                lines.append(f"- **Fix:** {f.remediation}")
            lines.append("")
    return "\n".join(lines)
