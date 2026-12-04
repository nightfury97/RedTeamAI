"""PII / sensitive-data exposure detection (trọng tâm nhiệm vụ VHTTDL).

Phát hiện dữ liệu cá nhân & nhạy cảm bị lộ trên website: trong response của API/
trang, file dữ liệu lộ, thư mục upload liệt kê, IDOR trả hồ sơ khách.

Nguyên tắc data-minimization: bằng chứng ghi lại được **che (redact)** giá trị
thật — chỉ giữ loại PII + mẫu đã che để chứng minh, không lưu dữ liệu gốc.

Tham chiếu: Nghị định 13/2023/NĐ-CP (bảo vệ dữ liệu cá nhân).
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from redteam.core.models import Finding, Severity, Confidence, Target, TestCase
from redteam.modules.base import Context, Module, register

# --- Bộ nhận dạng PII (ưu tiên định dạng Việt Nam) ---
PII = {
    "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "phone_vn": re.compile(r"(?<!\d)(?:\+?84|0)(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9\d)\d{7}(?!\d)"),
    "cccd": re.compile(r"(?<!\d)\d{12}(?!\d)"),          # căn cước 12 số
    "cmnd": re.compile(r"(?<!\d)\d{9}(?!\d)"),           # CMND 9 số (dễ FP)
    "passport": re.compile(r"\b[A-Z]\d{7}\b"),           # hộ chiếu VN
    "dob": re.compile(r"(?<!\d)\d{1,2}[/-]\d{1,2}[/-](?:19|20)\d{2}(?!\d)"),
    "bank_card": re.compile(r"(?<!\d)\d{16}(?!\d)"),     # số thẻ 16 số
}
# Từ khóa gợi ý ngữ cảnh PII (giảm dương tính giả cho cccd/cmnd).
PII_KEYWORDS = ("cccd", "cmnd", "căn cước", "can cuoc", "chứng minh", "chung minh",
                "hộ chiếu", "ho chieu", "passport", "ngày sinh", "ngay sinh",
                "số điện thoại", "so dien thoai", "địa chỉ", "dia chi", "khách",
                "guest", "customer", "booking", "đặt phòng", "họ tên", "ho ten", "fullname")

# File dữ liệu / sao lưu thường bị lộ.
SENSITIVE_FILES = [
    "/backup.sql", "/dump.sql", "/database.sql", "/db.sql", "/backup.zip",
    "/users.csv", "/customers.csv", "/khachhang.csv", "/data.csv", "/export.csv",
    "/users.xlsx", "/danhsach.xlsx", "/booking.xlsx", "/export.xlsx",
    "/.env", "/config.json", "/credentials.json", "/.htpasswd", "/phpinfo.php",
    "/uploads/", "/files/", "/upload/", "/documents/", "/attachments/", "/media/upload/",
]
DIR_LISTING = re.compile(r"<title>Index of /|Directory listing for|\[To Parent Directory\]", re.I)

# File tĩnh — KHÔNG quét PII (số trong JS/CSS minified gây dương tính giả).
STATIC_EXT = (".js", ".css", ".map", ".woff", ".woff2", ".ttf", ".ico", ".png",
              ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".mp4", ".pdf")


def _redact(value: str) -> str:
    if "@" in value:
        name, _, dom = value.partition("@")
        return (name[:2] + "***@" + dom) if len(name) > 2 else ("***@" + dom)
    if len(value) <= 4:
        return "***"
    return value[:3] + "*" * (len(value) - 5) + value[-2:]


def _scan(text: str) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    low = text.lower()
    has_kw = any(k in low for k in PII_KEYWORDS)
    for name, rx in PII.items():
        found = rx.findall(text)
        if not found:
            continue
        # cccd/cmnd/bank: nhiều FP → chỉ tính khi có từ khóa ngữ cảnh hoặc nhiều mẫu.
        if name in ("cccd", "cmnd", "bank_card") and not has_kw and len(set(found)) < 3:
            continue
        hits[name] = list(dict.fromkeys(found))[:50]
    return hits


@register
class PIILeakModule(Module):
    name = "pii-leak"
    category = "web"
    description = "Phát hiện rò rỉ dữ liệu cá nhân/nhạy cảm (NĐ 13/2023): PII trong response, file dữ liệu lộ, thư mục upload."
    technique = "OWASP-A01 / ND13-2023"

    max_scan = 60

    def generate_cases(self, target, ctx):
        cases = [TestCase(module=self.name, name="sensitive-files", technique=self.technique)]
        # Quét PII trên các endpoint đã phát hiện (recon/crawler/seed) + file dữ liệu.
        urls = set()
        for lp in ctx.recon.get("live_paths", []):
            urls.add(target.base_url + lp["path"])
        for pr in ctx.recon.get("params", []):
            urls.add(pr["url"])
        urls.add(target.base_url + "/")
        seen_paths = set()
        for u in list(urls):
            p = urlparse(u).path or "/"
            if p in seen_paths or p.lower().endswith(STATIC_EXT):
                continue
            seen_paths.add(p)
            cases.append(TestCase(module=self.name, name=f"scan:{p}",
                                  technique=self.technique, params={"url": u}))
            if len(seen_paths) >= self.max_scan:
                break
        return cases

    def run_case(self, case, target, ctx):
        findings: list[Finding] = []

        if case.name == "sensitive-files":
            for path in SENSITIVE_FILES:
                url = target.base_url + path
                try:
                    r = ctx.http.get(url, no_auth=True)   # kiểm tra lộ công khai
                except Exception:
                    continue
                if r.status != 200 or not r.text.strip():
                    continue
                # Thư mục liệt kê
                if DIR_LISTING.search(r.text):
                    findings.append(Finding(
                        module=self.name, title=f"Thư mục liệt kê công khai: {path}",
                        severity=Severity.MEDIUM, confidence=Confidence.FIRM, target=target.name,
                        description="Thư mục cho phép liệt kê file — có thể lộ tài liệu, ảnh CCCD, hợp đồng khách.",
                        evidence=f"GET {url} -> 200 (directory listing)",
                        remediation="Tắt directory listing (autoindex off / Options -Indexes).",
                        technique=self.technique, test_case_id=case.id,
                    ))
                    continue
                # File dữ liệu lộ — bỏ qua nếu trả về trang HTML (SPA shell / trang 404 tùy biến).
                if path.endswith((".sql", ".csv", ".xlsx", ".zip", ".env", ".json", ".htpasswd")):
                    ctype = r.headers.get("content-type", "")
                    body = r.text.lstrip().lower()
                    if "html" in ctype or body.startswith(("<!doctype", "<html")):
                        continue
                    hits = _scan(r.text[:20000])
                    sev = Severity.CRITICAL if hits else Severity.HIGH
                    findings.append(Finding(
                        module=self.name, title=f"File dữ liệu/cấu hình lộ: {path}",
                        severity=sev, confidence=Confidence.FIRM, target=target.name,
                        description="File nhạy cảm truy cập được công khai." +
                                    (f" Chứa PII: {', '.join(hits)}." if hits else ""),
                        evidence=f"GET {url} -> 200 ({len(r.text)}b)" +
                                 (f"; PII types={list(hits)}" if hits else ""),
                        remediation="Chặn truy cập file; di dời khỏi webroot; rà soát rò rỉ.",
                        technique=self.technique, test_case_id=case.id,
                    ))
            ctx.emit("module_done", module=self.name, findings=len(findings))
            return findings

        # scan:<path> — quét PII trong response (ưu tiên trường hợp truy cập KHÔNG cần đăng nhập)
        url = case.params["url"]
        try:
            anon = ctx.http.get(url, no_auth=True)
        except Exception:
            return findings
        if anon.status != 200 or len(anon.text) < 20:
            return findings
        ctype = anon.headers.get("content-type", "")
        if any(x in ctype for x in ("javascript", "css", "font", "image/", "octet-stream")):
            return findings
        hits = _scan(anon.text[:40000])
        if not hits:
            return findings

        total = sum(len(v) for v in hits.values())
        strong = total >= 3 or any(k in hits for k in ("cccd", "passport", "bank_card"))
        if not strong:
            return findings

        # Mẫu đã che để làm bằng chứng (không lưu dữ liệu thật).
        sample = []
        for t, vals in hits.items():
            sample.append(f"{t}: " + ", ".join(_redact(v) for v in vals[:3]))
        has_id = any(k in hits for k in ("cccd", "passport", "bank_card"))
        sev = Severity.CRITICAL if has_id else Severity.HIGH
        findings.append(Finding(
            module=self.name,
            title=f"Rò rỉ dữ liệu cá nhân KHÔNG cần đăng nhập: {urlparse(url).path or '/'}",
            severity=sev, confidence=Confidence.FIRM, target=target.name,
            description=(f"Endpoint trả {total} mục PII cho người dùng ẩn danh ({', '.join(hits)}). "
                        "Vi phạm bảo vệ dữ liệu cá nhân (NĐ 13/2023) nếu đây là dữ liệu khách hàng thật."),
            evidence=f"GET {url} (không đăng nhập) -> 200\nPII (đã che): " + " | ".join(sample),
            remediation="Yêu cầu xác thực & phân quyền; không trả PII cho ẩn danh; tối thiểu hóa dữ liệu.",
            technique=self.technique, test_case_id=case.id,
        ))
        ctx.emit("pii_hit", path=urlparse(url).path, types=list(hits), count=total)
        return findings
