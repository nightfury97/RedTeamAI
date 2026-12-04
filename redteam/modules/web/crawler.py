"""Lightweight in-scope crawler.

Discovers more endpoints (links, forms, parameterized URLs) so downstream modules
like injection and idor have a real attack surface. Regex-based HTML parsing (no
extra deps). Stays on the target host and obeys the scope guard + rate cap.

Runs in the recon phase and appends to ctx.recon['live_paths'] and
ctx.recon['params'] (URLs that carry query/form parameters).
"""
from __future__ import annotations

import re
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag

from redteam.ai import knowledge
from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register

HREF = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#>]+)["']""", re.I)
FORM = re.compile(r"<form[^>]*>(.*?)</form>", re.I | re.S)
FORM_ACTION = re.compile(r"""action\s*=\s*["']([^"']*)["']""", re.I)
FORM_METHOD = re.compile(r"""method\s*=\s*["']([^"']*)["']""", re.I)
INPUT_NAME = re.compile(r"""<(?:input|textarea|select)[^>]*\bname\s*=\s*["']([^"']+)["']""", re.I)

SKIP_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
            ".woff2", ".ttf", ".pdf", ".zip", ".mp4", ".webp", ".map")

# Never follow links that could change state or end the session — critical when
# crawling authenticated ("deep web") areas with a live login.
DANGEROUS_LINK = re.compile(
    r"(logout|signout|sign-out|log-out|/delete|/remove|/destroy|/drop|/revoke|"
    r"/disable|/deactivate|/reset|/purge|/truncate|/cancel|/archive|"
    r"action=(delete|remove|logout|revoke|disable)|[?&]confirm=)", re.I)


@register
class CrawlerModule(Module):
    name = "crawler"
    category = "recon"
    description = "Crawl the target to discover links, forms and parameterized endpoints."
    technique = "OWASP-WSTG-INFO-Spidering"

    # Tunables (kept modest for politeness).
    max_pages = 60
    max_depth = 3

    def generate_cases(self, target, ctx):
        return [TestCase(module=self.name, name="crawl", technique=self.technique)]

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []
        host = urlparse(target.base_url).hostname
        seen: set[str] = set()
        params: dict[str, dict] = {}
        forms: list[dict] = []
        queue: deque[tuple[str, int]] = deque([(target.base_url + "/", 0)])

        while queue and len(seen) < self.max_pages:
            url, depth = queue.popleft()
            url, _ = urldefrag(url)
            if url in seen or depth > self.max_depth:
                continue
            if urlparse(url).hostname != host:
                continue
            if url.lower().endswith(SKIP_EXT):
                continue
            if DANGEROUS_LINK.search(url):
                ctx.emit("crawl_skip_dangerous", path=urlparse(url).path)
                continue
            seen.add(url)
            try:
                r = ctx.http.get(url)
            except Exception:
                continue
            ctx.emit("crawl_visit", url=urlparse(url).path or "/", status=r.status, seen=len(seen))
            ctype = r.headers.get("content-type", "")
            if "html" not in ctype and "json" not in ctype:
                continue

            # Record parameterized URL.
            if urlparse(url).query:
                params[url] = {"url": url, "method": "GET"}

            if "html" not in ctype:
                continue
            # Extract links.
            for m in HREF.finditer(r.text):
                nxt = urljoin(url, m.group(1).strip())
                if DANGEROUS_LINK.search(nxt):
                    continue
                if urlparse(nxt).hostname == host and nxt not in seen:
                    queue.append((nxt, depth + 1))
                    if urlparse(nxt).query:
                        params[nxt] = {"url": nxt, "method": "GET"}
            # Extract forms.
            for fm in FORM.finditer(r.text):
                block = fm.group(0)
                action = FORM_ACTION.search(block)
                method = (FORM_METHOD.search(block) or [None, "GET"])[1] if FORM_METHOD.search(block) else "GET"
                faction = urljoin(url, action.group(1)) if action and action.group(1) else url
                names = INPUT_NAME.findall(block)
                if urlparse(faction).hostname == host:
                    forms.append({"url": faction, "method": method.upper(), "fields": names})

        # Merge discoveries into recon state for downstream modules.
        live = ctx.recon.setdefault("live_paths", [])
        known = {lp["path"] for lp in live}
        for u in seen:
            p = urlparse(u).path or "/"
            if p not in known:
                live.append({"path": p, "status": 200})
                known.add(p)
        ctx.recon.setdefault("params", []).extend(params.values())
        ctx.recon.setdefault("forms", []).extend(forms)

        # Re-classify newly found parameterized endpoints → skills.
        sugg = ctx.recon.setdefault("skills", {})
        for u in list(params) + [f["url"] for f in forms]:
            sk = knowledge.classify(u)
            if sk:
                sugg[urlparse(u).path or "/"] = sk

        ctx.emit("crawl_done", pages=len(seen), params=len(params), forms=len(forms))
        findings.append(Finding(
            module=self.name, title="Crawl summary", severity=Severity.INFO,
            confidence=Confidence.CONFIRMED, target=target.name,
            description=f"Crawled {len(seen)} pages; found {len(params)} parameterized URLs and {len(forms)} forms.",
            evidence="params: " + ", ".join(sorted({urlparse(p).path for p in params})[:20]),
            technique=self.technique, test_case_id=case.id,
        ))
        return findings
