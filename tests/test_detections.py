"""Detection rule engine, severity classification, deduplication and allowlist tests."""

from __future__ import annotations

import json

import pytest

from soc_lab import ingestion
from soc_lab.config import DetectionConfig, Settings
from soc_lab.detections import _is_allowlisted
from soc_lab.models import NormalizedEvent, utc_now
from soc_lab.storage import Storage

RULE_SOURCES = {
    "RULE-AUTH-001": ["repeated_failed_auth.jsonl"],
    "RULE-AUTH-002": ["repeated_failed_auth.jsonl"],
    "RULE-AUTH-003": ["unusual_account_activity.jsonl"],
    "RULE-AUTH-004": ["unusual_account_activity.jsonl"],
    "RULE-END-001": ["suspicious_process_execution.jsonl"],
    "RULE-END-002": ["system_config_change.jsonl"],
    "RULE-END-003": ["system_config_change.jsonl"],
    "RULE-END-004": ["unusual_account_activity.jsonl"],
    "RULE-END-005": ["system_config_change.jsonl"],
    "RULE-END-006": ["system_config_change.jsonl"],
    "RULE-NET-001": ["unusual_network_activity.jsonl"],
    "RULE-NET-002": ["unusual_network_activity.jsonl"],
}


@pytest.mark.parametrize("rule_id,files", list(RULE_SOURCES.items()))
def test_every_configured_rule_fires(rule_id: str, files: list[str], storage: Storage,
                                     settings: Settings, detection_config: DetectionConfig):
    assert detection_config.rule_by_id(rule_id) is not None
    for fname in files:
        ingestion.ingest_file(fname, settings, storage, detection_config)
    alerts = storage.list_alerts(limit=500)
    matching = [a for a in alerts if a["rule_id"] == rule_id]
    assert matching, f"Rule {rule_id} did not produce an alert"
    assert matching[0]["mitre_technique"] == detection_config.rule_by_id(rule_id).mitre_technique
    assert matching[0]["status"] == "NEW"
    assert matching[0]["evidence_json"]


def test_dedup_prevents_duplicate_alerts_on_reingest(settings: Settings, storage: Storage,
                                                     detection_config: DetectionConfig):
    ingestion.ingest_file("repeated_failed_auth.jsonl", settings, storage, detection_config)
    first = storage.list_alerts()
    repeat = ingestion.ingest_file("repeated_failed_auth.jsonl", settings, storage, detection_config)
    second = storage.list_alerts()
    assert repeat["alerts_created"] == 0
    assert len(first) == len(second)
    assert len({a["fingerprint"] for a in second}) == len(second)


def test_severity_classification_and_escalation(storage: Storage, settings: Settings,
                                                detection_config: DetectionConfig):
    for fname in ["suspicious_process_execution.jsonl", "system_config_change.jsonl",
                  "unusual_network_activity.jsonl", "unusual_account_activity.jsonl"]:
        ingestion.ingest_file(fname, settings, storage, detection_config)
    alerts = storage.list_alerts(limit=500)
    severities = {a["severity"] for a in alerts}
    assert {"LOW", "MEDIUM", "HIGH", "CRITICAL"} <= severities
    registry = next(a for a in alerts if a["rule_id"] == "RULE-END-002")
    assert registry["severity"] == "CRITICAL"
    scheduled = next(a for a in alerts if a["rule_id"] == "RULE-END-006")
    assert scheduled["severity"] == "LOW"
    # Privileged account / critical asset escalates by at most one level.
    high_base, score = storage.compute_severity("MEDIUM", 1, detection_config,
                                                privileged=True, critical_asset=True)
    assert high_base == "HIGH" and score > 2


def test_allowlist_suppression(storage: Storage, settings: Settings,
                               detection_config: DetectionConfig):
    event = NormalizedEvent(
        event_uid="allowlist-test", occurred_at=utc_now(), ingested_at=utc_now(),
        ingest_source="test", platform="linux", log_source="sshd",
        event_id="sshd_failed_password", event_name="SSH Failed Password",
        host="prod-web-01", user="svc_backup_lab", source_ip="203.0.113.44",
    )
    assert _is_allowlisted(event, detection_config)
    result = ingestion.ingest_file("repeated_failed_auth.jsonl", settings, storage, detection_config)
    assert result["suppressed"] == 1
    assert storage.list_alerts()[0]["rule_id"] in {"RULE-AUTH-001", "RULE-AUTH-002"}


def test_invalid_config_fails_closed(tmp_path):
    from soc_lab.config import ConfigError, load_detection_config

    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nseverity_order: [LOW]\ndetections: []\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_detection_config(bad)
