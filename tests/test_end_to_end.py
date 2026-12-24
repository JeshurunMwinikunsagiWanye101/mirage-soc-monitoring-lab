"""End-to-end SOC analyst workflow tests: scenario ingestion → alerts → triage → UI → reports."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from soc_lab import ingestion, triage
from soc_lab.config import DetectionConfig, Settings
from soc_lab.reports import generate_reports
from soc_lab.storage import Storage


def test_all_five_scenarios_produce_expected_rules(settings: Settings, storage: Storage,
                                                   detection_config: DetectionConfig):
    assert len(detection_config.scenarios) >= 5
    for sc in detection_config.scenarios:
        stats = [ingestion.ingest_file(f, settings, storage, detection_config) for f in sc.files]
        fired = {r for s in stats for r in s.get("fired_rules", [])}
        assert set(sc.expected_rules) <= fired, f"{sc.name} missing {set(sc.expected_rules) - fired}"
        storage.record_scenario_run(sc.name, {"parsed": sum(s["parsed"] for s in stats)})
    assert storage.count_events() == 36
    assert storage.dashboard_stats()["alerts"] >= 18
    coverage = storage.mitre_coverage(detection_config)
    assert len([c for c in coverage if c["observed"]]) >= 10


def test_full_analyst_workflow_and_live_html(client: TestClient, admin_headers: dict[str, str],
                                             settings: Settings, storage: Storage,
                                             detection_config: DetectionConfig):
    # 1. Collect via API (admin bearer token)
    resp = client.post("/api/scenarios/system_config_change/run", headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["alerts_created"] >= 4
    alert_id = int(storage.list_alerts()[0]["id"])

    # 2. Triage via API
    t = client.post(f"/api/alerts/{alert_id}/triage",
                    json={"status": "IN_REVIEW", "note": "Reviewing synthetic registry telemetry"},
                    headers=admin_headers)
    assert t.status_code == 200 and t.json()["alert"]["status"] == "IN_REVIEW"
    n = client.post(f"/api/alerts/{alert_id}/notes",
                    json={"note": "Confirmed Run key write", "evidence_link": "evidence/soc_investigation_report.md"},
                    headers=admin_headers)
    assert n.status_code == 200

    # 3. Incident documentation
    inc = client.post("/api/incidents",
                      json={"title": "INC: Lab persistence", "summary": "Synthetic Run key detected",
                            "impact": "Lab only", "containment": "Scenario narrative", "alert_ids": [alert_id]},
                      headers=admin_headers)
    assert inc.status_code == 200

    # 4. Live HTML views render from SQLite
    for path, expected in [
        ("/", "SOC Operations Dashboard"),
        ("/alerts", "Alert Queue"),
        (f"/alerts/{alert_id}", "Confirmed Run key write"),
        ("/mitre", "MITRE ATT&CK Coverage"),
        ("/scenarios", "Reproducible Investigation Scenarios"),
        ("/incidents", "INC: Lab persistence"),
        ("/events", "Normalized Event Explorer"),
        ("/login", "Local Analyst Login"),
    ]:
        page = client.get(path)
        assert page.status_code == 200, path
        assert expected in page.text, path

    # 5. Filterable alert view and JSON API
    filtered = client.get("/alerts", params={"severity": "CRITICAL"})
    assert filtered.status_code == 200
    assert "CRITICAL" in filtered.text
    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get(f"/api/alerts/{alert_id}").json()["alert"]["status"] == "IN_REVIEW"

    # 6. Reports generated from real data
    paths = generate_reports(storage, detection_config, settings.report_dir)
    assert "Confirmed Run key write" in paths["markdown"].read_text(encoding="utf-8")
    assert json.loads(paths["json"].read_text(encoding="utf-8"))["stats"]["incidents"] == 1
