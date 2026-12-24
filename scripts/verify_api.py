"""Live local HTTP verification of the FastAPI dashboard and API."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import requests

BASE = os.environ.get("SOC_LAB_VERIFY_URL", "http://127.0.0.1:8765")
OUT = Path(__file__).resolve().parents[1] / "evidence" / "api-verification.txt"


def main() -> int:
    lines: list[str] = [
        "Mirage SOC Lab — live local HTTP verification",
        f"Base URL: {BASE}",
        "",
    ]
    failures = 0
    checks = [
        ("/", "SOC Operations Dashboard"),
        ("/alerts", "Alert Queue"),
        ("/mitre", "MITRE ATT&CK Coverage"),
        ("/scenarios", "Reproducible Investigation Scenarios"),
        ("/incidents", "Incident Documentation"),
        ("/events", "Normalized Event Explorer"),
        ("/login", "Local Analyst Login"),
        ("/api/health", '"status":"ok"'),
        ("/api/stats", '"alerts"'),
        ("/api/alerts", '"alerts"'),
        ("/api/mitre", '"coverage"'),
        ("/api/scenarios", '"scenarios"'),
        ("/api/reports/md", "SOC Analyst Investigation Report"),
    ]
    for path, needle in checks:
        try:
            resp = requests.get(BASE + path, timeout=10)
            ok = resp.status_code == 200 and needle in resp.text
            lines.append(f"GET {path:<24} -> HTTP {resp.status_code} | length={len(resp.content)} | "
                         f"expected_content={ok} | {'PASS' if ok else 'FAIL'}")
            if not ok:
                failures += 1
        except requests.RequestException as exc:
            lines.append(f"GET {path:<24} -> ERROR {exc}")
            failures += 1

    alerts = requests.get(BASE + "/api/alerts", timeout=10).json()["alerts"]
    if alerts:
        aid = alerts[0]["id"]
        for path in (f"/alerts/{aid}", f"/api/alerts/{aid}"):
            resp = requests.get(BASE + path, timeout=10)
            ok = resp.status_code == 200
            lines.append(f"GET {path:<24} -> HTTP {resp.status_code} | length={len(resp.content)} | "
                         f"{'PASS' if ok else 'FAIL'}")
            if not ok:
                failures += 1

    unauth = requests.post(BASE + "/api/ingest/file", json={"file": "repeated_failed_auth.jsonl"}, timeout=10)
    ok = unauth.status_code == 401
    lines.append(f"POST /api/ingest/file (no auth) -> HTTP {unauth.status_code} | "
                 f"expected 401 | {'PASS' if ok else 'FAIL'}")
    if not ok:
        failures += 1

    lines.append("")
    lines.append(f"RESULT: {len(checks) + (2 if alerts else 0) + 1 - failures} passed, {failures} failed")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
