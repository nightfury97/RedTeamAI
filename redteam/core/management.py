"""Target management: tracking metadata + engagement rollup for the monitor UI.

Persists per-target management fields (priority group, data sensitivity,
authorization status, owner, remediation status, SLA deadline, notes) to
config/management.json, and rolls up the latest scan results per target by
reading persisted runs on disk — so the management view survives restarts.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

DEFAULTS = {
    "priority": "P2",            # P1 (cao) | P2 | P3
    "sensitivity": "medium",     # high | medium | low (mức dữ liệu cá nhân)
    "authorized": False,         # đã có ủy quyền bằng văn bản?
    "auth_ref": "",              # số công văn / tham chiếu ủy quyền
    "owner": "",                 # đơn vị/người phụ trách khắc phục
    "status": "chưa quét",       # chưa quét | đang xử lý | đã khắc phục | chấp nhận rủi ro
    "deadline": "",              # hạn khắc phục (SLA)
    "notes": "",
}


class ManagementStore:
    def __init__(self, path: str | Path = "config/management.json", runs_dir: str | Path = "runs"):
        self.path = Path(path)
        self.runs_dir = Path(runs_dir)
        self._lock = threading.Lock()
        self._data: dict[str, dict] = {}
        self._load()

    def _load(self):
        if self.path.exists():
            try:
                self._data = json.loads(self.path.read_text()).get("targets", {})
            except Exception:
                self._data = {}

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"targets": self._data}, indent=2, ensure_ascii=False))

    def get(self, name: str) -> dict:
        with self._lock:
            return {**DEFAULTS, **self._data.get(name, {})}

    def update(self, name: str, fields: dict) -> dict:
        with self._lock:
            cur = {**DEFAULTS, **self._data.get(name, {})}
            for k, v in fields.items():
                if k in DEFAULTS:
                    cur[k] = v
            self._data[name] = cur
            self._save()
            return cur

    # -- rollup from disk runs --------------------------------------------
    def _latest_run_for(self, target_name: str) -> dict | None:
        best = None
        if not self.runs_dir.exists():
            return None
        for d in self.runs_dir.iterdir():
            rj = d / "run.json"
            if not rj.is_file():
                continue
            try:
                data = json.loads(rj.read_text())
            except Exception:
                continue
            if data.get("target") != target_name:
                continue
            ts = data.get("finished_at") or data.get("started_at") or 0
            if best is None or ts > best[0]:
                best = (ts, d, data)
        if not best:
            return None
        _, d, data = best
        # Count PII-specific findings from the run's findings.json.
        pii = 0
        try:
            fs = json.loads((d / "findings.json").read_text())
            pii = sum(1 for f in fs if f.get("module") == "pii-leak")
        except Exception:
            pass
        return {"run_id": data.get("id"), "when": data.get("finished_at") or data.get("started_at"),
                "status": data.get("status"), "counts": data.get("counts", {}),
                "num_findings": data.get("num_findings", 0), "pii_findings": pii,
                "mode": data.get("mode", "engine")}

    def summary(self, targets: list) -> dict:
        """Per-target management + latest-scan rollup, plus engagement KPIs."""
        rows = []
        kpi = {"total": 0, "authorized": 0, "scanned": 0, "pii_leaks": 0,
               "sev": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}}
        for t in targets:
            meta = self.get(t.name)
            latest = self._latest_run_for(t.name)
            kpi["total"] += 1
            if meta["authorized"]:
                kpi["authorized"] += 1
            if latest:
                kpi["scanned"] += 1
                kpi["pii_leaks"] += latest["pii_findings"]
                for s, n in latest["counts"].items():
                    kpi["sev"][s] = kpi["sev"].get(s, 0) + n
            rows.append({
                "name": t.name, "base_url": t.base_url, "kind": t.kind,
                "description": t.description, "tags": t.tags,
                "meta": meta, "latest": latest,
            })
        # Sort: P1 first, then by critical/high count.
        pr = {"P1": 0, "P2": 1, "P3": 2}
        rows.sort(key=lambda r: (pr.get(r["meta"]["priority"], 1),
                                 -((r["latest"] or {}).get("counts", {}).get("CRITICAL", 0)),
                                 -((r["latest"] or {}).get("counts", {}).get("HIGH", 0))))
        return {"kpi": kpi, "targets": rows}
