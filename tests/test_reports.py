"""Investigation report generation tests using real triaged SQLite data."""

from __future__ import annotations

import json

from soc_lab import ingestion, triage
from soc_lab.config import DetectionConfig, Settings
from soc_lab.reports import (
    build_report_data,
    generate_reports,
    render_html,
    render_json,
    render_markdown,
)
from soc_lab.storage import Storage


def _seed_triage(storage: Storage, settings: Settings, config: DetectionConfig):
    ingestion.ingest_file("system_config_change.jsonl", settings, storage, config)
    alert = storage.list_alerts()[0]
    aid = int(alert["id"])
    triage.transition_alert(storage, aid, "IN_REVIEW", "Analyst L1 (Mirage)", note="Initial review")
    triage.add_investigation_note(storage, aid, "Analyst L1 (Mirage)",
                                  note="Confirmed synthetic Run key write",
                                  evidence_link="evidence/soc_investigation_report.md")
    inc = triage.create_incident_from_alerts(
        storage, "INC: Synthetic persistence", "Run key observed in lab telemetry",
        "Synthetic DC only", "Contained in lab scenario", [aid], "Analyst L1 (Mirage)",
    )
    return aid, inc


def test_reports_contain_real_triage_data(tmp_path, storage: Storage, settings: Settings,
                                          detection_config: DetectionConfig):
    aid, inc = _seed_triage(storage, settings, detection_config)
    data = build_report_data(storage, detection_config)
    md = render_markdown(data)
    html_out = render_html(data)
    json_out = render_json(data)

    assert f"#{aid}" in md
    assert "Confirmed synthetic Run key write" in md
    assert f"INC-{int(inc['id']):03d}" in md
    assert "T1547.001" in md
    assert "Confirmed synthetic Run key write" in html_out
    assert "MITRE ATT&CK Coverage" in html_out
    parsed = json.loads(json_out)
    assert parsed["stats"]["alerts"] == len(storage.list_alerts())
    assert any(n["note"] == "Confirmed synthetic Run key write"
               for a in parsed["alerts"] for n in a["notes"])


def test_generate_report_files_and_incident_filter(tmp_path, storage: Storage, settings: Settings,
                                                   detection_config: DetectionConfig):
    aid, inc = _seed_triage(storage, settings, detection_config)
    paths = generate_reports(storage, detection_config, tmp_path)
    assert set(paths) == {"markdown", "html", "json"}
    assert all(p.is_file() and p.stat().st_size > 500 for p in paths.values())

    inc_paths = generate_reports(storage, detection_config, tmp_path,
                                 prefix="incident_report", incident_id=int(inc["id"]))
    incident_json = json.loads(inc_paths["json"].read_text(encoding="utf-8"))
    assert incident_json["incident_id"] == inc["id"]
    assert [a["id"] for a in incident_json["alerts"]] == [aid]
