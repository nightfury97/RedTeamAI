"""Knowledge base of bug-hunting skills (vendored from Claude-BugHunter, CC BY 4.0).

Each skill is a Markdown methodology file with YAML frontmatter (name, description).
The base provides:
  • search(query)     — rank skills by relevance to a query/target/module
  • classify(url)     — map a concrete URL to the hunt skills worth running
  • get(name)         — full methodology text, used to ground AI test-case planning

See redteam/knowledge/ATTRIBUTION.md for credit. Content is methodology text only;
it is loaded as reference material, never executed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

SKILLS_DIR = Path(__file__).resolve().parents[1] / "knowledge" / "skills"

# URL → skill routing, adapted from Claude-BugHunter's MIT-licensed cbh classify.
CLASSIFY_RULES: list[tuple[str, list[str]]] = [
    (r"[?&](url|next|redirect|return|callback|target|destination|continue)=", ["hunt-ssrf", "hunt-open-redirect"]),
    (r"[?&](id|user|userid|user_id|uid|pid|post|order|invoice|account)=\d", ["hunt-idor"]),
    (r"/(api|rest|v[0-9])/", ["hunt-api-misconfig", "hunt-idor", "hunt-shadow-api"]),
    (r"/graphql", ["hunt-graphql"]),
    (r"/(login|signin|signup|register|forgot|reset)", ["hunt-auth-bypass", "hunt-ato", "hunt-forgot-password"]),
    (r"/oauth/(authorize|token|callback)", ["hunt-oauth"]),
    (r"/saml/(acs|sso|metadata)", ["hunt-saml"]),
    (r"/_layouts/15/|/_vti_bin/|/_api/(web|contextinfo)", ["hunt-sharepoint"]),
    (r"/(file|upload|attachment|avatar|document|media)", ["hunt-file-upload"]),
    (r"/search\?", ["hunt-xss", "hunt-sqli"]),
    (r"[?&]q=|[?&]query=|[?&]s=", ["hunt-xss"]),
    (r"\.(php|aspx?|cgi|jsp)", ["hunt-rce", "hunt-aspnet"]),
    (r"/(admin|management|debug|test|staging|dev|internal)", ["hunt-auth-bypass"]),
    (r"/jenkins|jnlpJars|/cli", ["hunt-rce"]),
    (r"/functionRouter|/uppercase|/lowercase", ["hunt-rce", "hunt-ssti"]),
    (r"/(2fa|mfa|otp|verify)", ["hunt-mfa-bypass"]),
    (r"/(coupon|promo|cart|checkout)", ["hunt-business-logic", "hunt-race-condition"]),
    (r"/(webhook|callback/event)", ["hunt-business-logic"]),
    (r"/parse-xml|/import-xml|\.xml", ["hunt-xxe"]),
    (r"/(chat|ai|assistant|copilot|llm|completion|generate|rag)", ["hunt-llm-ai", "hunt-rag-vector"]),
    (r"/jwt|eyJ[A-Za-z0-9_-]{8,}", ["hunt-jwt-crypto"]),
    (r"/(ws|socket|websocket)", ["hunt-websocket"]),
]

_WORD = re.compile(r"[a-z0-9]+")
_STOP = {"the", "and", "for", "with", "use", "when", "any", "via", "from", "that",
         "this", "are", "all", "hunting", "skill", "bug", "bounty", "reports"}


@dataclass
class Skill:
    name: str
    description: str
    body: str
    path: Path
    tokens: set[str] = field(default_factory=set)


def _tokens(text: str) -> set[str]:
    return {w for w in _WORD.findall(text.lower()) if len(w) > 2 and w not in _STOP}


@lru_cache(maxsize=1)
def _load() -> dict[str, Skill]:
    skills: dict[str, Skill] = {}
    if not SKILLS_DIR.exists():
        return skills
    for sk in sorted(SKILLS_DIR.iterdir()):
        md = sk / "SKILL.md"
        if not md.exists():
            continue
        text = md.read_text(encoding="utf-8", errors="replace")
        name, desc, body = _parse_frontmatter(text, default_name=sk.name)
        skills[name] = Skill(name=name, description=desc, body=body, path=md,
                             tokens=_tokens(name + " " + desc))
    return skills


def _parse_frontmatter(text: str, default_name: str) -> tuple[str, str, str]:
    name, desc = default_name, ""
    body = text
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            fm = text[3:end]
            body = text[end + 4:].lstrip("\n")
            for line in fm.splitlines():
                if line.startswith("name:"):
                    name = line[5:].strip().strip('"\'')
                elif line.startswith("description:"):
                    desc = line[12:].strip().strip('"\'')
    return name, desc, body


# -- public API ------------------------------------------------------------
def all_skills() -> list[Skill]:
    return list(_load().values())


def get(name: str) -> Skill | None:
    return _load().get(name)


def search(query: str, k: int = 5) -> list[Skill]:
    q = _tokens(query)
    if not q:
        return []
    ql = query.lower()
    scored = []
    for sk in _load().values():
        name_toks = _tokens(sk.name)
        score = len(q & sk.tokens) + 2 * len(q & name_toks)
        # Strong boost when a query word is the skill topic (e.g. "idor" -> hunt-idor).
        topic = sk.name.replace("hunt-", "")
        if topic in ql or any(topic in w or w in topic for w in q if len(w) >= 3):
            score += 5
        if score:
            scored.append((score, sk))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [s for _, s in scored[:k]]


def classify(url: str) -> list[str]:
    hits: list[str] = []
    for pattern, names in CLASSIFY_RULES:
        if re.search(pattern, url, re.IGNORECASE):
            for n in names:
                if n not in hits:
                    hits.append(n)
    return hits


def methodology_for(url: str, limit_chars: int = 2500) -> str:
    """Condensed methodology text for the skills matching a URL — for AI prompts."""
    names = classify(url)
    chunks = []
    for n in names:
        sk = get(n)
        if sk:
            chunks.append(f"### {sk.name}\n{sk.description}")
    return "\n\n".join(chunks)[:limit_chars]
