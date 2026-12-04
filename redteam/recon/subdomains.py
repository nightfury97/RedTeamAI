"""Subdomain enumeration từ domain chính.

Nguồn:
  • Certificate Transparency (crt.sh) — passive, không cần API key, hiệu quả nhất.
  • Brute-force DNS từ wordlist các subdomain phổ biến.

Phân giải DNS (passive) để lọc subdomain sống. HTTP-probe (chủ động) CHỈ áp dụng
cho subdomain nằm trong scope được phép — khám phá không tự động đưa host vào phạm vi.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import httpx

# Wordlist brute-force gọn (phủ các subdomain hay gặp của cơ quan/doanh nghiệp VN).
COMMON_SUBS = [
    "www", "mail", "webmail", "smtp", "pop", "imap", "ns1", "ns2", "dns",
    "api", "api2", "app", "apps", "m", "mobile", "portal", "cong", "dichvucong",
    "admin", "quantri", "cms", "dashboard", "bi", "report", "baocao",
    "dev", "test", "staging", "stg", "uat", "demo", "sandbox", "beta",
    "vpn", "remote", "gateway", "gw", "proxy", "secure", "sso", "auth", "login",
    "booking", "datphong", "dangky", "vemaybay", "ticket", "shop", "store", "pay",
    "cdn", "static", "assets", "img", "media", "upload", "files", "file", "data",
    "db", "sql", "mysql", "phpmyadmin", "pma", "backup", "git", "gitlab", "jenkins",
    "blog", "news", "tin", "forum", "wiki", "docs", "help", "support", "hotro",
    "intranet", "noibo", "erp", "hrm", "crm", "elearning", "lms", "monitor", "grafana",
]


@dataclass
class SubResult:
    host: str
    ips: list[str] = field(default_factory=list)
    source: str = ""              # crt.sh | bruteforce
    alive: bool | None = None     # None = chưa probe (ngoài scope)
    http_status: int | None = None
    in_scope: bool = False

    def resolved(self) -> bool:
        return bool(self.ips)


def from_crtsh(domain: str, timeout: float = 25.0) -> set[str]:
    """Lấy subdomain từ Certificate Transparency qua crt.sh (passive OSINT)."""
    out: set[str] = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = httpx.get(url, timeout=timeout, headers={"User-Agent": "RedTeamAI-recon"})
        if r.status_code != 200:
            return out
        for row in r.json():
            for name in str(row.get("name_value", "")).split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain) and "@" not in name:
                    out.add(name)
    except Exception:
        pass
    return out


def _resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({i[4][0] for i in infos})
    except Exception:
        return []


def enumerate_subdomains(domain: str, *, bruteforce: bool = True,
                         resolve: bool = True, max_workers: int = 40) -> list[SubResult]:
    domain = domain.strip().lower().lstrip(".")
    candidates: dict[str, str] = {}
    for h in from_crtsh(domain):
        candidates.setdefault(h, "crt.sh")
    if bruteforce:
        for w in COMMON_SUBS:
            candidates.setdefault(f"{w}.{domain}", "bruteforce")
    candidates.setdefault(domain, "root")

    results = [SubResult(host=h, source=s) for h, s in sorted(candidates.items())]
    if resolve:
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            for sr, ips in zip(results, ex.map(lambda r: _resolve(r.host), results)):
                sr.ips = ips
        # Chỉ giữ host phân giải được (hoặc đến từ crt.sh — đã từng tồn tại).
        results = [r for r in results if r.resolved() or r.source == "crt.sh"]
    return results


def probe_alive(results: list[SubResult], scope, engine_factory, *, only_in_scope: bool = True):
    """HTTP-probe để xác định subdomain sống. CHỈ probe host trong scope."""
    for sr in results:
        sr.in_scope = scope.in_scope(f"https://{sr.host}/") or scope.in_scope(f"http://{sr.host}/")
        if only_in_scope and not sr.in_scope:
            continue
        if not sr.resolved():
            continue
        for scheme in ("https", "http"):
            try:
                http = engine_factory()
                r = http.get(f"{scheme}://{sr.host}/")
                sr.alive = True
                sr.http_status = r.status
                http.close()
                break
            except Exception:
                sr.alive = sr.alive or False
    return results
