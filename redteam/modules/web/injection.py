"""Injection signal detection (SQLi / reflected XSS / error-based), safe-mode aware.

This looks for *signals* (error strings, reflections) using benign payloads.
It does not attempt data exfiltration or destructive queries. Operators confirm
findings manually before treating them as exploitable.
"""
from __future__ import annotations

import html
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register

SQL_ERRORS = [
    "sql syntax", "sqlstate", "psql:", "pg_query", "mysql_fetch", "ora-0",
    "odbc", "sqlite_", "unclosed quotation", "quoted string not properly terminated",
]
# Benign, non-destructive probe values.
SQL_PROBES = ["'", "''", "' AND '1'='1", "')--"]
XSS_MARKER = "rtaiXSS7391"
XSS_PROBE = f"<b>{XSS_MARKER}</b>"


@register
class InjectionModule(Module):
    name = "injection"
    category = "web"
    description = "Detect SQLi error signals and reflected-XSS reflection on URL query params."
    technique = "OWASP-A03-Injection"

    def generate_cases(self, target, ctx):
        cases: list[TestCase] = []
        seen = set()
        # Prefer parameterized URLs discovered by the crawler, then live paths.
        candidates = [target.base_url + "/"]
        for pr in ctx.recon.get("params", []):
            candidates.append(pr["url"])
        for lp in ctx.recon.get("live_paths", []):
            candidates.append(target.base_url + lp["path"])
        for url in candidates:
            q = parse_qs(urlparse(url).query)
            if not q:
                continue
            for param in q:
                key = (url, param)
                if key in seen:
                    continue
                seen.add(key)
                cases.append(TestCase(
                    module=self.name, name=f"param:{param}",
                    technique=self.technique, params={"url": url, "param": param},
                ))
        if not cases:
            # Nothing to test without parameters; emit an informational no-op case.
            cases.append(TestCase(module=self.name, name="no-params", technique=self.technique))
        return cases

    def _mutate(self, url: str, param: str, value: str) -> str:
        parts = urlparse(url)
        q = parse_qs(parts.query)
        q[param] = [value]
        new_q = urlencode({k: v[0] for k, v in q.items()})
        return urlunparse(parts._replace(query=new_q))

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []
        if case.name == "no-params":
            return findings
        url, param = case.params["url"], case.params["param"]
        orig = parse_qs(urlparse(url).query).get(param, [""])[0]

        # Baseline (original value) for differential analysis.
        try:
            base = ctx.http.get(url)
        except Exception:
            base = None

        # 1) SQLi error-string signal.
        sqli_found = False
        for probe in SQL_PROBES:
            test_url = self._mutate(url, param, probe)
            try:
                r = ctx.http.get(test_url)
            except Exception:
                continue
            low = r.text.lower()
            hit = next((e for e in SQL_ERRORS if e in low), None)
            if hit:
                findings.append(Finding(
                    module=self.name, title=f"Possible SQL injection in '{param}'",
                    severity=Severity.HIGH, confidence=Confidence.FIRM, target=target.name,
                    description=f"Database error string '{hit}' appeared after injecting into '{param}'.",
                    evidence=f"GET {test_url} -> {r.status}\n...{hit}...",
                    remediation="Use parameterized queries / prepared statements.",
                    technique=self.technique, test_case_id=case.id,
                ))
                sqli_found = True
                break

        # 2) Differential SQLi (no error string leaked): a single quote breaks the
        #    query (2xx -> 5xx) while valid SQL (AND 1=1) behaves like the baseline.
        if not sqli_found and base is not None and base.status < 500:
            try:
                q_break = ctx.http.get(self._mutate(url, param, orig + "'"))
                q_valid = ctx.http.get(self._mutate(url, param, orig + " AND 1=1"))
            except Exception:
                q_break = q_valid = None
            if q_break is not None and q_valid is not None:
                broke = q_break.status >= 500 and base.status < 500
                recovered = q_valid.status < 500
                if broke and recovered:
                    findings.append(Finding(
                        module=self.name, title=f"SQL injection (error-based differential) in '{param}'",
                        severity=Severity.HIGH, confidence=Confidence.FIRM, target=target.name,
                        description=("Chèn dấu nháy đơn làm truy vấn lỗi (HTTP 500) trong khi SQL hợp lệ "
                                     "('AND 1=1') trả về bình thường — tham số được ghép thẳng vào câu lệnh SQL."),
                        evidence=(f"GET {url} -> {base.status}\n"
                                  f"GET {self._mutate(url, param, orig + chr(39))} -> {q_break.status} (lỗi)\n"
                                  f"GET {self._mutate(url, param, orig + ' AND 1=1')} -> {q_valid.status} (bình thường)"),
                        remediation="Dùng truy vấn tham số hóa (prepared statements); không ghép chuỗi vào SQL.",
                        technique=self.technique, test_case_id=case.id,
                    ))

        # Reflected XSS signal
        test_url = self._mutate(url, param, XSS_PROBE)
        try:
            r = ctx.http.get(test_url)
            if XSS_PROBE in r.text and html.escape(XSS_PROBE) not in r.text:
                findings.append(Finding(
                    module=self.name, title=f"Reflected unescaped input in '{param}'",
                    severity=Severity.MEDIUM, confidence=Confidence.TENTATIVE, target=target.name,
                    description=f"Payload reflected without HTML-encoding in '{param}' — potential XSS.",
                    evidence=f"GET {test_url} -> reflected marker {XSS_MARKER} unescaped.",
                    remediation="Context-encode output; apply a strict CSP.",
                    technique=self.technique, test_case_id=case.id,
                ))
        except Exception:
            pass
        ctx.emit("module_done", module=self.name, findings=len(findings))
        return findings
