"""Input validation and security-focused tests (injection, XSS, traversal, config)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from soc_lab import ingestion, triage
from soc_lab.config import ConfigError, DetectionConfig, Settings, load_detection_config
from soc_lab.storage import Storage

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]


ESCALATION = "severity_escalation:\n  privileged_account_bonus: 1\n  critical_asset_bonus: 1\n  hit_count_threshold: 6\n  hit_count_bonus: 1\n"
SEVERITIES = "severity_order: [LOW, MEDIUM, HIGH, CRITICAL]\n"

@pytest.mark.parametrize("yaml_text,expected", [
    ("version: 2\n", "version"),
    ("version: 1\nseverity_order: [LOW]\n", "severity_order"),
    ("version: 1\n" + SEVERITIES + ESCALATION + "detections:\n  - id: BAD\n    type: unknown_type\n    severity: HIGH\n    mitre_technique: T1110.001\n    threshold: 1\n    window_seconds: 60\n    group_by: [user]\n", "Unknown detection type"),
    ("version: 1\n" + SEVERITIES + ESCALATION + "mitre_attack: {}\ndetections:\n  - id: BAD\n    type: failed_auth_burst\n    severity: HIGH\n    mitre_technique: T9999\n    threshold: 1\n    window_seconds: 60\n    group_by: [user]\n", "Unknown MITRE"),
    ("version: 1\n" + SEVERITIES + ESCALATION
     + "mitre_attack:\n  T1110.001:\n    name: Brute Force\n    tactic: Credential Access\n"
     + "detections:\n  - id: R1\n    type: failed_auth_burst\n    severity: HIGH\n"
       "    mitre_technique: T1110.001\n    threshold: 4\n    window_seconds: 900\n    group_by: [user]\n"
     + "scenarios:\n  - name: 'safe_name'\n    files: ['../escape.jsonl']\n", "Unsafe scenario filename"),
])
def test_config_validation_fails_closed(tmp_path, yaml_text: str, expected: str):
    path = tmp_path / "bad_detections.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    with pytest.raises(ConfigError, match=expected):
        load_detection_config(path)


def test_sql_injection_in_filters_is_parameterized(client: TestClient, admin_headers,
                                                   settings: Settings, storage: Storage,
                                                   detection_config: DetectionConfig):
    ingestion.ingest_file("repeated_failed_auth.jsonl", settings, storage, detection_config)
    payload = "' OR 1=1 --"
    resp = client.get("/api/alerts", params={"status": payload, "severity": payload, "search": payload})
    assert resp.status_code == 200
    assert resp.json()["count"] == 0
    assert storage.count_events() == 10  # tables untouched


def test_html_escaping_in_triage_notes_and_reports(analyst_client, storage: Storage,
                                                   settings: Settings, detection_config: DetectionConfig):
    client, csrf_headers = analyst_client
    ingestion.ingest_file("repeated_failed_auth.jsonl", settings, storage, detection_config)
    alert_id = int(storage.list_alerts()[0]["id"])
    xss = "<script>alert('soc-xss')</script>"
    assert client.post(f"/api/alerts/{alert_id}/notes",
                       json={"note": xss}, headers=csrf_headers).status_code == 200
    html_view = client.get(f"/alerts/{alert_id}")
    assert html_view.status_code == 200
    assert "<script>alert('soc-xss')</script>" not in html_view.text
    assert "&lt;script&gt;" in html_view.text
    report = client.get("/api/reports/html")
    assert "<script>alert('soc-xss')</script>" not in report.text


def test_api_file_ingest_path_traversal(client: TestClient, admin_headers):
    resp = client.post("/api/ingest/file", json={"file": "../../STANDARDS.md"}, headers=admin_headers)
    assert resp.status_code == 400
    assert "traversal" in resp.json()["error"].lower() or "unsafe" in resp.json()["error"].lower()


def test_api_oversized_records_rejected(client: TestClient, admin_headers):
    resp = client.post("/api/ingest", json={"source": "huge.jsonl", "records": [{"x": "y"}] * 2100},
                       headers=admin_headers)
    assert resp.status_code == 400


def test_no_hardcoded_secrets_in_source():
    src_files = list((ROOT / "src").rglob("*.py")) + list((ROOT / "config").rglob("*.yaml"))
    blob = "\n".join(p.read_text(encoding="utf-8") for p in src_files)
    assert "synthetic-unit-test-token" not in blob
    assert "-----BEGIN" not in blob
