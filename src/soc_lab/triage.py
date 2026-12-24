"""SOC L1 alert triage state machine, notes, assignment and incident documentation."""

from __future__ import annotations

from typing import Any

from .models import AlertStatus, Severity
from .storage import Storage

ALLOWED_TRANSITIONS: dict[AlertStatus, set[AlertStatus]] = {
    AlertStatus.NEW: {AlertStatus.IN_REVIEW},
    AlertStatus.IN_REVIEW: {AlertStatus.ESCALATED, AlertStatus.FALSE_POSITIVE, AlertStatus.CLOSED},
    AlertStatus.ESCALATED: {AlertStatus.IN_REVIEW, AlertStatus.FALSE_POSITIVE, AlertStatus.CLOSED},
    AlertStatus.FALSE_POSITIVE: {AlertStatus.IN_REVIEW, AlertStatus.CLOSED},
    AlertStatus.CLOSED: set(),
}
ADMIN_REOPEN_FROM_CLOSED = True
REASON_REQUIRED_FOR = {AlertStatus.ESCALATED, AlertStatus.FALSE_POSITIVE, AlertStatus.CLOSED}


class TriageError(ValueError):
    """Raised on invalid triage transition or insufficient input."""


def validate_transition(current: str, target: str, is_admin: bool = False) -> None:
    try:
        cur = AlertStatus(current.upper())
        tgt = AlertStatus(target.upper())
    except ValueError as exc:
        raise TriageError(f"Unknown status: {current!r} -> {target!r}") from exc
    if cur == tgt:
        return
    if cur == AlertStatus.CLOSED and ADMIN_REOPEN_FROM_CLOSED and is_admin and tgt == AlertStatus.IN_REVIEW:
        return
    if tgt not in ALLOWED_TRANSITIONS[cur]:
        raise TriageError(f"Illegal triage transition: {cur.value} -> {tgt.value}")


def transition_alert(storage: Storage, alert_id: int, target_status: str, actor: str,
                     note: str = "", is_admin: bool = False) -> dict[str, Any]:
    alert = storage.get_alert(alert_id)
    if alert is None:
        raise TriageError("Alert not found")
    current = alert["status"]
    validate_transition(current, target_status, is_admin)
    tgt = AlertStatus(target_status.upper())
    if tgt in REASON_REQUIRED_FOR and len(note.strip()) < 3:
        raise TriageError(f"A justification note (>= 3 chars) is required to set {tgt.value}")
    if current != tgt.value:
        storage.update_alert_status(alert_id, tgt.value, actor, note)
    if note.strip():
        storage.add_note(alert_id, actor, None, note.strip())
    return storage.get_alert(alert_id) or alert


def assign_alert(storage: Storage, alert_id: int, assignee: str, actor: str) -> dict[str, Any]:
    if storage.get_alert(alert_id) is None:
        raise TriageError("Alert not found")
    cleaned = assignee.strip()
    if not 2 <= len(cleaned) <= 64:
        raise TriageError("Assignee must be between 2 and 64 characters")
    storage.assign_alert(alert_id, cleaned, actor)
    return storage.get_alert(alert_id) or {}


def add_investigation_note(storage: Storage, alert_id: int, actor: str, note: str,
                           evidence_link: str = "", analyst_id: int | None = None) -> int:
    if storage.get_alert(alert_id) is None:
        raise TriageError("Alert not found")
    if not 3 <= len(note.strip()) <= 4000:
        raise TriageError("Investigation note must be between 3 and 4000 characters")
    if evidence_link and not (evidence_link.startswith(("evidence/", "http://", "https://", "#"))):
        raise TriageError("Evidence link must be an evidence/ path, http(s) URL or anchor")
    return storage.add_note(alert_id, actor, analyst_id, note.strip(), evidence_link.strip())


def create_incident_from_alerts(storage: Storage, title: str, summary: str, impact: str,
                                containment: str, alert_ids: list[int], lead_name: str,
                                lead_id: int | None = None) -> dict[str, Any]:
    if not 3 <= len(title.strip()) <= 256:
        raise TriageError("Incident title must be between 3 and 256 characters")
    if not 3 <= len(summary.strip()) <= 4000:
        raise TriageError("Incident summary must be between 3 and 4000 characters")
    if not alert_ids:
        raise TriageError("At least one alert must be linked to an incident")
    alerts = [storage.get_alert(int(aid)) for aid in alert_ids[:100]]
    valid = [a for a in alerts if a is not None]
    if not valid:
        raise TriageError("None of the supplied alert IDs exist")
    severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    severity = max((a["severity"] for a in valid), key=lambda s: severity_rank.get(s, 0))
    techniques = sorted({a["mitre_technique"] for a in valid if a["mitre_technique"]})
    incident_id = storage.create_incident(
        title=title.strip(),
        severity=severity,
        lead_name=lead_name,
        lead_id=lead_id,
        summary=summary.strip(),
        impact=impact.strip(),
        containment=containment.strip(),
        mitre_techniques=techniques,
        alert_ids=[int(a["id"]) for a in valid],
    )
    return storage.get_incident(incident_id) or {}


def validate_severity(value: str) -> str:
    try:
        return Severity(value.upper()).value
    except ValueError as exc:
        raise TriageError("Invalid severity") from exc
