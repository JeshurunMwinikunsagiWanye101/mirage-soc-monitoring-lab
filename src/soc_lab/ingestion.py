"""Collection and normalization of synthetic Windows, Linux and application telemetry."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import SAFE_FILENAME, DetectionConfig, Settings
from .models import NormalizedEvent, RawEvent, clamp_text, parse_timestamp, utc_now

MAX_LINE_BYTES = 16_384
MAX_LINES = 20_000

SYSLOG_HEADER = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"|(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})\s+)"
    r"(?P<host>[A-Za-z0-9._-]+)\s+(?P<tag>[A-Za-z0-9_./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
SSH_USER_IP = re.compile(r"(?:invalid user\s+)?(?P<user>[A-Za-z0-9._$-]+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
KV_PAIR = re.compile(r"([A-Za-z0-9_.-]+)=(\"[^\"]*\"|'[^']*'|\S+)")

WINDOWS_EVENT_NAMES = {
    "1": "Process Create (Sysmon)",
    "3": "Network Connection (Sysmon)",
    "11": "File Create (Sysmon)",
    "13": "Registry Value Set (Sysmon)",
    "19": "Service Created (Sysmon)",
    "22": "DNS Query (Sysmon)",
    "4624": "Successful Logon",
    "4625": "Failed Logon",
    "4672": "Special Privileges Assigned",
    "4688": "Process Creation",
    "4697": "Service Installed",
    "4698": "Scheduled Task Created",
    "4719": "System Audit Policy Changed",
    "4720": "Local Account Created",
    "7045": "System Service Installed",
}

FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "occurred_at": ("@timestamp", "timestamp", "TimeCreated", "time", "ts", "event_time", "datetime"),
    "event_id": ("event_id", "EventID", "EventId", "id", "EventCode"),
    "host": ("host", "Computer", "hostname", "computer", "device"),
    "user": ("user", "User", "TargetUserName", "UserName", "SubjectUserName", "account", "username", "Actor"),
    "source_ip": ("source_ip", "IpAddress", "ClientIP", "src_ip", "sourceAddress", "caller_ip"),
    "dest_ip": ("dest_ip", "DestinationIp", "DestinationIP", "dst_ip", "destinationAddress", "remote_ip"),
    "dest_port": ("dest_port", "DestinationPort", "dst_port", "destination_port", "port"),
    "process_name": ("process_name", "Image", "ProcessName", "process", "exe"),
    "command_line": ("command_line", "CommandLine", "cmdline", "command"),
    "geo_location": ("geo_location", "GeoLocation", "Location", "geo", "city"),
    "message": ("message", "Message", "Description", "msg", "summary"),
}


class IngestError(ValueError):
    """Raised on malformed, oversized or unsafe telemetry inputs."""


def detect_format(filename: str, content: str) -> str:
    """Detect telemetry format from extension and content."""
    lower = filename.lower()
    if lower.endswith(".log") or lower.endswith(".txt") or lower.endswith(".syslog"):
        return "syslog-text"
    if lower.endswith(".jsonl") or lower.endswith(".ndjson"):
        return "jsonl"
    if lower.endswith(".json"):
        return "json"
    stripped = content.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "jsonl" if "\n{" in content.strip() else "json"
    return "syslog-text"


def _clean_evt_data(event_data: Any) -> dict[str, Any]:
    """Flatten Windows EVTX EventData (dict or list of Name/#text pairs)."""
    if isinstance(event_data, dict):
        return {str(k): v for k, v in event_data.items()}
    if isinstance(event_data, list):
        out: dict[str, Any] = {}
        for item in event_data:
            if isinstance(item, dict) and "Name" in item:
                out[str(item["Name"])] = item.get("#text", item.get("value", ""))
            elif isinstance(item, dict):
                out.update({str(k): v for k, v in item.items()})
        return out
    return {}


def _flatten_evtx(record: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Convert EVTX-style `Event: {System, EventData}` into flat top-level + extra fields."""
    event = record.get("Event")
    if not isinstance(event, dict):
        return record, {}
    system = event.get("System") if isinstance(event.get("System"), dict) else {}
    extra: dict[str, Any] = {}
    for key, val in system.items():
        if isinstance(val, dict):
            for subkey, subval in val.items():
                if isinstance(subval, (str, int, float)):
                    extra[f"{key}.{subkey}"] = subval
        elif isinstance(val, (str, int, float)):
            extra[key] = val
    data = _clean_evt_data(event.get("EventData", {}))
    extra.update(data)
    user_data = _clean_evt_data(event.get("UserData", {}))
    extra.update(user_data)

    flat = dict(extra)
    flat["EventID"] = system.get("EventID") or extra.get("EventID") or ""
    provider = system.get("Provider", {})
    flat["Provider"] = provider.get("Name", "") if isinstance(provider, dict) else str(provider)
    time_created = system.get("TimeCreated", {})
    flat["TimeCreated"] = time_created.get("SystemTime", "") if isinstance(time_created, dict) else str(time_created)
    flat["Computer"] = system.get("Computer", extra.get("Computer", ""))
    flat["Message"] = event.get("Message", extra.get("Message", extra.get("Description", "")))
    return flat, extra


def _first(mapping: dict[str, Any], aliases: tuple[str, ...], default: Any = "") -> Any:
    for alias in aliases:
        if alias in mapping and mapping[alias] not in (None, ""):
            return mapping[alias]
    return default


def _parse_port(value: Any) -> int | None:
    if value in (None, ""):
        return None
    try:
        port = int(str(value))
        return port if 0 <= port <= 65535 else None
    except (ValueError, TypeError):
        return None


def normalize_record(record: dict[str, Any], ingest_source: str = "api") -> NormalizedEvent:
    """Normalize a flat or EVTX-style JSON record into the common event schema."""
    if not isinstance(record, dict):
        raise IngestError("Telemetry record must be a JSON object")
    flat, extra = _flatten_evtx(record)
    nested_fields = flat.get("fields") or flat.get("EventData") or {}
    if isinstance(nested_fields, dict):
        merged_fields = {**nested_fields, **extra}
    else:
        merged_fields = dict(extra)
    for key, value in flat.items():
        if key not in {"Event", "fields", "EventData"} and key not in merged_fields:
            merged_fields[key] = value
    # Never keep verbose raw fields unbounded.
    merged_fields = {str(k)[:96]: clamp_text(v, 512) for k, v in merged_fields.items()}

    provider = str(flat.get("Provider", flat.get("log_source", flat.get("provider", ""))))
    if "sysmon" in provider.lower():
        log_source, platform = "Sysmon", "windows"
    elif "security-auditing" in provider.lower() or provider.lower() == "security":
        log_source, platform = "Security", "windows"
    elif provider.lower() in {"system", "servicecontrolmanager"}:
        log_source, platform = "System", "windows"
    else:
        log_source = str(flat.get("log_source", provider or "application"))
        platform = str(flat.get("platform", "windows" if log_source in {"Sysmon", "Security", "System"} else "application"))

    event_id = str(_first(flat, FIELD_ALIASES["event_id"]))
    raw_ts = str(_first(flat, FIELD_ALIASES["occurred_at"], utc_now()))
    try:
        occurred_at = parse_timestamp(raw_ts).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise IngestError(f"Invalid event timestamp: {raw_ts[:64]}") from exc

    uid_source = json.dumps(record, sort_keys=True, default=str)[:8192]
    event_uid = hashlib.sha256(f"{ingest_source}|{uid_source}".encode("utf-8")).hexdigest()
    return NormalizedEvent(
        event_uid=event_uid,
        occurred_at=occurred_at,
        ingested_at=utc_now(),
        ingest_source=clamp_text(ingest_source, 256),
        platform=clamp_text(platform, 32).lower(),
        log_source=clamp_text(log_source, 32),
        event_id=clamp_text(event_id, 32),
        event_name=clamp_text(
            flat.get("event_name") or WINDOWS_EVENT_NAMES.get(event_id, f"{log_source} {event_id}"), 128
        ),
        host=clamp_text(_first(flat, FIELD_ALIASES["host"]), 128),
        user=clamp_text(_first(flat, FIELD_ALIASES["user"]), 128),
        source_ip=clamp_text(_first(flat, FIELD_ALIASES["source_ip"]), 64),
        dest_ip=clamp_text(_first(flat, FIELD_ALIASES["dest_ip"]), 64),
        dest_port=_parse_port(_first(flat, FIELD_ALIASES["dest_port"])),
        process_name=clamp_text(_first(flat, FIELD_ALIASES["process_name"]), 128),
        command_line=clamp_text(_first(flat, FIELD_ALIASES["command_line"]), 2048),
        geo_location=clamp_text(_first(flat, FIELD_ALIASES["geo_location"]), 128),
        message=clamp_text(_first(flat, FIELD_ALIASES["message"]), 1024),
        fields=merged_fields,
    )


def normalize_syslog_line(line: str, ingest_source: str, default_year: int | None = None) -> NormalizedEvent:
    """Parse a syslog-like line (ISO-8601 or classic MMM DD HH:MM:SS) into common schema."""
    match = SYSLOG_HEADER.match(line.strip())
    if not match:
        raise IngestError("Unparseable syslog line")
    groups = match.groupdict()
    if groups["iso"]:
        occurred_at = parse_timestamp(groups["iso"]).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        year = default_year or datetime.now(timezone.utc).year
        stamp = f"{year} {groups['mon']} {groups['day']} {groups['clock']}"
        occurred_at = parse_timestamp(stamp).strftime("%Y-%m-%dT%H:%M:%SZ")

    host = groups["host"]
    tag = groups["tag"]
    msg = groups["msg"].strip()
    kv = {k: v.strip('"').strip("'") for k, v in KV_PAIR.findall(msg)}
    fields: dict[str, Any] = {"syslog_tag": tag, "pid": groups["pid"] or ""}
    fields.update({k[:96]: clamp_text(v, 512) for k, v in kv.items()})

    event_id = "syslog_message"
    event_name = "Syslog Message"
    log_source = tag.split("/")[0]
    user, source_ip, dest_ip, command_line, geo = "", "", "", "", ""
    platform = "linux"

    lower_msg = msg.lower()
    if tag.startswith("sshd") or "sshd" in lower_msg[:120]:
        log_source = "sshd"
        ip_match = SSH_USER_IP.search(msg)
        if ip_match:
            user = ip_match.group("user")
            source_ip = ip_match.group("ip")
        geo_match = re.search(r'geo="?([^",]+)', msg, re.IGNORECASE)
        if geo_match:
            geo = geo_match.group(1).strip()
        if "failed password" in lower_msg:
            event_id, event_name = "sshd_failed_password", "SSH Failed Password"
        elif "accepted password" in lower_msg or "accepted publickey" in lower_msg:
            event_id, event_name = "sshd_accepted_password", "SSH Accepted Password"
        else:
            event_id, event_name = "sshd_event", "SSH Event"
    elif tag.startswith("sudo") or "sudo:" in lower_msg[:120]:
        log_source, event_id, event_name = "sudo", "sudo", "Sudo Command Execution"
        command_line = kv.get("COMMAND", "")
        actor_match = re.match(r"^\s*([A-Za-z0-9._-]+)\s*:", msg)
        if actor_match:
            user = actor_match.group(1)
        user = kv.get("USER", user)
    elif tag.startswith("systemd"):
        log_source = "systemd"
        if "logging" in lower_msg and ("stopped" in lower_msg or "failed" in lower_msg):
            event_id, event_name = "systemd_logging_stop", "Logging Service Modified"
        else:
            event_id, event_name = "systemd_event", "Systemd Service Event"
    elif tag.startswith("auditd"):
        log_source = "auditd"
        atype = kv.get("type", "")
        fields["audit_type"] = atype
        if "config" in atype.lower() or "auditctl" in lower_msg:
            event_id, event_name = "auditd_config", "Audit Configuration Change"
        elif atype.lower() in {"user_acct", "user_auth", "user_login"}:
            event_id, event_name = "auditd_account", "Audit Account Event"
        elif "execve" in atype.lower() or "comm=" in lower_msg:
            event_id, event_name = "auditd_exec", "Audit Process Execution"
            command_line = kv.get("cmdline", kv.get("exe", ""))
        else:
            event_id, event_name = "auditd_event", "Audit Event"
        user = kv.get("acct", kv.get("uid", ""))
    else:
        log_source = tag
        event_id = "application_event"

    event_uid = hashlib.sha256(f"{ingest_source}|{line.strip()}".encode("utf-8")).hexdigest()
    return NormalizedEvent(
        event_uid=event_uid,
        occurred_at=occurred_at,
        ingested_at=utc_now(),
        ingest_source=clamp_text(ingest_source, 256),
        platform=platform,
        log_source=clamp_text(log_source, 32),
        event_id=clamp_text(event_id, 32),
        event_name=event_name,
        host=clamp_text(host, 128),
        user=clamp_text(user, 128),
        source_ip=clamp_text(source_ip, 64),
        dest_ip=clamp_text(dest_ip, 64),
        dest_port=_parse_port(kv.get("dport") or kv.get("dest_port")),
        process_name=clamp_text(kv.get("comm", ""), 128),
        command_line=clamp_text(command_line, 2048),
        geo_location=clamp_text(geo, 128),
        message=clamp_text(msg, 1024),
        fields=fields,
    )


def parse_lines(content: str, source_name: str, fmt: str) -> list[tuple[RawEvent, NormalizedEvent]]:
    """Parse file/text content into (RawEvent, NormalizedEvent) pairs."""
    if len(content.encode("utf-8")) > MAX_LINE_BYTES * MAX_LINES:
        raise IngestError("Input content too large")
    parsed: list[tuple[RawEvent, NormalizedEvent]] = []
    lines = content.splitlines()
    if fmt == "syslog-text":
        for idx, raw_line in enumerate(lines[:MAX_LINES], start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if len(line.encode("utf-8")) > MAX_LINE_BYTES:
                raise IngestError(f"Line {idx} exceeds maximum size")
            try:
                event = normalize_syslog_line(line, source_name)
            except (IngestError, ValueError) as exc:
                raise IngestError(f"{source_name}:{idx}: {exc}") from exc
            raw = RawEvent(
                event_uid=event.event_uid,
                source_file=clamp_text(source_name, 256),
                source_format=fmt,
                line_no=idx,
                raw_json=json.dumps({"line": clamp_text(line, 4096)}),
                received_at=utc_now(),
            )
            parsed.append((raw, event))
        return parsed

    # JSON / JSONL
    if fmt == "json":
        try:
            obj = json.loads(content)
        except json.JSONDecodeError as exc:
            raise IngestError(f"Invalid JSON in {source_name}: {exc.msg}") from exc
        records = obj if isinstance(obj, list) else [obj]
        if len(records) > MAX_LINES:
            raise IngestError("Too many JSON records")
        for idx, rec in enumerate(records, start=1):
            event = normalize_record(rec, source_name)
            raw = RawEvent(
                event_uid=event.event_uid,
                source_file=clamp_text(source_name, 256),
                source_format=fmt,
                line_no=idx,
                raw_json=json.dumps(rec, default=str)[:8192],
                received_at=utc_now(),
            )
            parsed.append((raw, event))
        return parsed

    for idx, raw_line in enumerate(lines[:MAX_LINES], start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            raise IngestError(f"Line {idx} exceeds maximum size")
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise IngestError(f"{source_name}:{idx}: invalid JSON line ({exc.msg})") from exc
        event = normalize_record(rec, source_name)
        raw = RawEvent(
            event_uid=event.event_uid,
            source_file=clamp_text(source_name, 256),
            source_format=fmt,
            line_no=idx,
            raw_json=json.dumps(rec, default=str)[:8192],
            received_at=utc_now(),
        )
        parsed.append((raw, event))
    return parsed


def ingest_text(
    content: str,
    source_name: str,
    storage: Any,
    config: DetectionConfig,
    fmt: str | None = None,
    run_detections: bool = True,
) -> dict[str, Any]:
    """Parse text, persist raw + normalized events, and optionally run detections."""
    if not SAFE_FILENAME.match(source_name):
        raise IngestError("Unsafe source name")
    fmt = fmt or detect_format(source_name, content)
    pairs = parse_lines(content, source_name, fmt)
    inserted: list[NormalizedEvent] = []
    for raw, event in pairs:
        if storage.insert_event(raw, event):
            inserted.append(event)
    result: dict[str, Any] = {
        "source": source_name,
        "format": fmt,
        "parsed": len(pairs),
        "inserted": len(inserted),
        "duplicates": len(pairs) - len(inserted),
        "alerts_created": 0,
        "alerts_updated": 0,
    }
    if run_detections and inserted:
        from . import detections  # local import avoids circular dependency

        detection_stats = detections.evaluate(inserted, storage, config)
        result.update(detection_stats)
    return result


def ingest_file(path: Path | str, settings: Settings, storage: Any,
                config: DetectionConfig, run_detections: bool = True) -> dict[str, Any]:
    """Ingest one synthetic log file with strict path and size validation."""
    data_dir = settings.paths_within_root(settings.data_dir)
    candidate = Path(path)
    resolved = (candidate if candidate.is_absolute() else (data_dir / candidate)).resolve()
    if resolved.parent != data_dir and data_dir not in resolved.parents:
        raise IngestError("Path traversal outside synthetic data directory is not allowed")
    if not SAFE_FILENAME.match(resolved.name) or not resolved.is_file():
        raise IngestError("Log file not found or has an unsafe name")
    size = resolved.stat().st_size
    if size > settings.max_ingest_bytes:
        raise IngestError("Log file exceeds configured maximum size")
    content = resolved.read_text(encoding="utf-8", errors="replace")
    return ingest_text(content, resolved.name, storage, config,
                       fmt=detect_format(resolved.name, content), run_detections=run_detections)


def ingest_records(records: list[dict[str, Any]], source_name: str, storage: Any,
                   config: DetectionConfig, run_detections: bool = True) -> dict[str, Any]:
    """Ingest API-supplied JSON records into the same pipeline."""
    if not isinstance(records, list) or len(records) > 2000:
        raise IngestError("Expected a list of at most 2000 event records")
    payload = "\n".join(json.dumps(r, default=str) for r in records)
    return ingest_text(payload, source_name, storage, config, fmt="jsonl", run_detections=run_detections)
