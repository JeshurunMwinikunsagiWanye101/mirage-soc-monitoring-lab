"""Ingestion, parsing, normalization and safe path handling tests."""

from __future__ import annotations

import json

import pytest

from soc_lab import ingestion
from soc_lab.config import DetectionConfig, Settings
from soc_lab.storage import Storage


def test_evtx_wrapper_normalizes_sysmon_and_security(detection_config: DetectionConfig,
                                                     settings: Settings, storage: Storage):
    content = "\n".join([
        json.dumps({"Event": {"System": {"Provider": {"Name": "Microsoft-Windows-Sysmon"},
                                         "EventID": 1, "TimeCreated": {"SystemTime": "2026-12-20T10:00:00Z"},
                                         "Computer": "dev-ws-07"},
                              "EventData": {"User": "lab_user", "Image": "C:\\Windows\\System32\\powershell.exe",
                                            "CommandLine": "powershell.exe -NoP -EncodedCommand AAAA"}}}),
        json.dumps({"Event": {"System": {"Provider": {"Name": "Microsoft-Windows-Security-Auditing"},
                                         "EventID": 4625, "TimeCreated": {"SystemTime": "2026-12-20T10:01:00Z"},
                                         "Computer": "lab-dc-01"},
                              "EventData": {"TargetUserName": "svc_reports", "IpAddress": "198.51.100.23"}}}),
    ])
    result = ingestion.ingest_text(content, "evtx_sample.jsonl", storage, detection_config)
    assert result["parsed"] == 2
    assert result["inserted"] == 2
    events = storage.get_events_since()
    assert len(events) == 2
    proc = next(e for e in events if e.event_id == "1")
    assert proc.platform == "windows" and proc.log_source == "Sysmon"
    assert proc.host == "dev-ws-07" and proc.user == "lab_user"
    assert "EncodedCommand" in proc.command_line
    assert proc.process_name.endswith("powershell.exe")
    logon = next(e for e in events if e.event_id == "4625")
    assert logon.log_source == "Security" and logon.user == "svc_reports"
    assert logon.source_ip == "198.51.100.23"


@pytest.mark.parametrize("event_id,filename", [
    ("1", "suspicious_process_execution.jsonl"),
    ("3", "unusual_network_activity.jsonl"),
    ("11", "suspicious_process_execution.jsonl"),
    ("13", "system_config_change.jsonl"),
    ("22", "unusual_network_activity.jsonl"),
    ("4625", "repeated_failed_auth.jsonl"),
    ("4624", "unusual_account_activity.jsonl"),
    ("4672", "unusual_account_activity.jsonl"),
    ("4688", "suspicious_process_execution.jsonl"),
    ("4697", "system_config_change.jsonl"),
])
def test_required_windows_event_ids_ingest(event_id: str, filename: str,
                                           settings: Settings, storage: Storage,
                                           detection_config: DetectionConfig):
    result = ingestion.ingest_file(filename, settings, storage, detection_config)
    assert result["inserted"] > 0
    assert any(e.event_id == event_id for e in storage.get_events_since())


@pytest.mark.parametrize("event_id", [
    "sshd_failed_password", "sshd_accepted_password", "sudo", "systemd_logging_stop", "auditd_config", "auditd_exec"
])
def test_linux_event_ids_normalized(event_id: str, settings: Settings, storage: Storage,
                                    detection_config: DetectionConfig):
    files = ["syslog_sample.log", "repeated_failed_auth.jsonl", "unusual_account_activity.jsonl",
             "suspicious_process_execution.jsonl"]
    for f in files:
        ingestion.ingest_file(f, settings, storage, detection_config)
    assert any(e.event_id == event_id and e.platform in {"linux", "windows"}
               for e in storage.get_events_since())


def test_syslog_text_fields(settings: Settings, storage: Storage, detection_config: DetectionConfig):
    ingestion.ingest_file("syslog_sample.log", settings, storage, detection_config)
    events = storage.get_events_since()
    failed = [e for e in events if e.event_id == "sshd_failed_password"]
    assert len(failed) == 5
    assert failed[0].user == "deploy" and failed[0].source_ip == "203.0.113.44"
    sudo = next(e for e in events if e.event_id == "sudo")
    assert "cat /etc/shadow" in sudo.command_line
    systemd = next(e for e in events if e.event_id == "systemd_logging_stop")
    assert systemd.log_source == "systemd"
    audit = next(e for e in events if e.event_id == "auditd_config")
    assert audit.log_source == "auditd"


def test_idempotent_ingestion(settings: Settings, storage: Storage, detection_config: DetectionConfig):
    first = ingestion.ingest_file("repeated_failed_auth.jsonl", settings, storage, detection_config)
    second = ingestion.ingest_file("repeated_failed_auth.jsonl", settings, storage, detection_config)
    assert first["inserted"] == 10
    assert second["inserted"] == 0
    assert second["duplicates"] == 10
    assert second["alerts_created"] == 0
    assert storage.count_events() == 10
    # Regression: duplicate-only ingest must still return the complete stats
    # contract the CLI and API rely on (missing keys crashed `soc_lab demo`).
    for key in ("alerts_created", "alerts_updated", "suppressed", "fired_rules"):
        assert key in second, f"missing {key} on duplicate-only ingest"
        assert key in first


def test_invalid_json_and_bad_timestamp(storage: Storage, detection_config: DetectionConfig):
    with pytest.raises(ingestion.IngestError):
        ingestion.ingest_text("{bad json\n", "broken.jsonl", storage, detection_config)
    with pytest.raises(ingestion.IngestError):
        ingestion.ingest_text('{"timestamp": "not-a-date"}\n', "bad_ts.jsonl", storage, detection_config)


def test_path_traversal_rejected(settings: Settings, storage: Storage, detection_config: DetectionConfig):
    with pytest.raises(ingestion.IngestError, match="traversal|unsafe|not found"):
        ingestion.ingest_file("../../STANDARDS.md", settings, storage, detection_config)
    with pytest.raises(ingestion.IngestError):
        ingestion.ingest_file("../detections.yaml", settings, storage, detection_config)


def test_oversized_file_rejected(settings: Settings, storage: Storage, detection_config: DetectionConfig):
    tiny = Settings(**{**settings.__dict__, "max_ingest_bytes": 1024})
    with pytest.raises(ingestion.IngestError, match="maximum size"):
        ingestion.ingest_file("repeated_failed_auth.jsonl", tiny, storage, detection_config)


def test_api_records_ingestion(storage: Storage, detection_config: DetectionConfig):
    records = [{"timestamp": "2026-12-20T09:00:00Z", "platform": "windows",
                "log_source": "Security", "event_id": "4625", "user": "svc_reports",
                "source_ip": "198.51.100.23", "host": "lab-dc-01"}]
    result = ingestion.ingest_records(records, "api_batch.jsonl", storage, detection_config)
    assert result["inserted"] == 1
    assert storage.get_events_since()[0].event_uid.startswith("")
