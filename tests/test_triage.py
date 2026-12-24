"""Triage state machine, notes, assignment, incident documentation and audit trail."""

from __future__ import annotations

import pytest

from soc_lab import ingestion, triage
from soc_lab.config import DetectionConfig, Settings
from soc_lab.storage import Storage


@pytest.fixture()
def sample_alert(storage: Storage, settings: Settings, detection_config: DetectionConfig) -> int:
    ingestion.ingest_file("system_config_change.jsonl", settings, storage, detection_config)
    alerts = storage.list_alerts()
    registry = next(a for a in alerts if a["rule_id"] == "RULE-END-002")
    return int(registry["id"])


@pytest.mark.parametrize("current,target,is_admin,ok", [
    ("NEW", "IN_REVIEW", False, True),
    ("NEW", "CLOSED", False, False),
    ("IN_REVIEW", "ESCALATED", False, True),
    ("IN_REVIEW", "FALSE_POSITIVE", False, True),
    ("IN_REVIEW", "CLOSED", False, True),
    ("ESCALATED", "IN_REVIEW", False, True),
    ("ESCALATED", "CLOSED", False, True),
    ("FALSE_POSITIVE", "IN_REVIEW", False, True),
    ("CLOSED", "IN_REVIEW", False, False),
    ("CLOSED", "IN_REVIEW", True, True),
    ("NEW", "BOGUS", False, False),
])
def test_transition_matrix(current: str, target: str, is_admin: bool, ok: bool):
    if ok:
        triage.validate_transition(current, target, is_admin)
    else:
        with pytest.raises(triage.TriageError):
            triage.validate_transition(current, target, is_admin)


def test_transition_requires_justification(storage: Storage, sample_alert: int):
    triage.transition_alert(storage, sample_alert, "IN_REVIEW", "Analyst L1", note="Started review")
    with pytest.raises(triage.TriageError, match="justification"):
        triage.transition_alert(storage, sample_alert, "ESCALATED", "Analyst L1", note="")
    escalated = triage.transition_alert(storage, sample_alert, "ESCALATED", "Analyst L1",
                                        note="Confirmed Run key persistence", is_admin=True)
    assert escalated["status"] == "ESCALATED"


def test_notes_assignment_and_audit(storage: Storage, sample_alert: int):
    triage.assign_alert(storage, sample_alert, "Analyst L1 (Mirage)", "system")
    triage.add_investigation_note(
        storage, sample_alert, "Analyst L1 (Mirage)",
        note="Verified Sysmon 13 registry key",
        evidence_link="evidence/soc_investigation_report.md",
    )
    note = storage.get_notes(sample_alert)[0]
    assert note["note"] == "Verified Sysmon 13 registry key"
    assert note["evidence_link"] == "evidence/soc_investigation_report.md"
    assert storage.get_alert(sample_alert)["assigned_to"] == "Analyst L1 (Mirage)"
    audit = storage.list_audit()
    assert any(a["action"] == "alert_assigned" for a in audit)
    assert any(a["action"] == "note_added" for a in audit)


def test_note_validation_rejects_bad_evidence_link(storage: Storage, sample_alert: int):
    with pytest.raises(triage.TriageError, match="Evidence link"):
        triage.add_investigation_note(storage, sample_alert, "Analyst",
                                      note="Valid note body", evidence_link="javascript:alert(1)")
    with pytest.raises(triage.TriageError, match="note"):
        triage.add_investigation_note(storage, sample_alert, "Analyst", note="no")


def test_incident_documentation_from_alerts(storage: Storage, sample_alert: int):
    incident = triage.create_incident_from_alerts(
        storage,
        title="INC: Persistence telemetry on DC-LAB-01",
        summary="Synthetic Run key and service creation observed.",
        impact="Lab domain controller only",
        containment="Isolated in scenario narrative",
        alert_ids=[sample_alert],
        lead_name="Analyst L1 (Mirage)",
    )
    assert incident["severity"] == "CRITICAL"
    assert incident["linked_alerts"] == [sample_alert]
    assert "T1547.001" in incident["mitre_techniques"]
    assert any(a["action"] == "incident_created" for a in storage.list_audit())
    with pytest.raises(triage.TriageError):
        triage.create_incident_from_alerts(storage, "x", "short", "", "", [sample_alert], "Lead")
