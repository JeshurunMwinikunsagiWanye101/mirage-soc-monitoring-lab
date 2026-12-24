"""Core domain models and validation helpers for the SOC lab."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AlertStatus(str, Enum):
    NEW = "NEW"
    IN_REVIEW = "IN_REVIEW"
    ESCALATED = "ESCALATED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    CLOSED = "CLOSED"


class Role(str, Enum):
    ANALYST = "analyst"
    ADMIN = "admin"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(value: str) -> datetime:
    """Parse ISO-8601 or common syslog timestamps into timezone-aware UTC datetime."""
    raw = str(value).strip()
    if not raw:
        raise ValueError("Empty timestamp")
    cleaned = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%b %d %H:%M:%S"):
            try:
                dt = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"Unsupported timestamp format: {raw[:64]!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def clamp_text(value: Any, limit: int = 2048) -> str:
    """Coerce arbitrary field into a bounded string (prevents oversized DB rows)."""
    if value is None:
        return ""
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…[truncated]"


@dataclass
class NormalizedEvent:
    event_uid: str
    occurred_at: str
    ingested_at: str
    ingest_source: str
    platform: str
    log_source: str
    event_id: str
    event_name: str
    host: str = ""
    user: str = ""
    source_ip: str = ""
    dest_ip: str = ""
    dest_port: int | None = None
    process_name: str = ""
    command_line: str = ""
    geo_location: str = ""
    message: str = ""
    fields: dict[str, Any] = field(default_factory=dict)

    @property
    def dt(self) -> datetime:
        return parse_timestamp(self.occurred_at)

    def field(self, name: str) -> str:
        return clamp_text(self.fields.get(name, ""), 512)

    def as_dict(self) -> dict[str, Any]:
        return {
            "event_uid": self.event_uid,
            "occurred_at": self.occurred_at,
            "ingested_at": self.ingested_at,
            "ingest_source": self.ingest_source,
            "platform": self.platform,
            "log_source": self.log_source,
            "event_id": self.event_id,
            "event_name": self.event_name,
            "host": self.host,
            "user": self.user,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "process_name": self.process_name,
            "command_line": self.command_line,
            "geo_location": self.geo_location,
            "message": self.message,
            "fields": self.fields,
        }


@dataclass
class RawEvent:
    event_uid: str
    source_file: str
    source_format: str
    line_no: int
    raw_json: str
    received_at: str


@dataclass
class AlertCandidate:
    rule_id: str
    rule_name: str
    title: str
    severity: str
    mitre_technique: str
    mitre_tactic: str
    score: int
    fingerprint: str
    first_seen: str
    last_seen: str
    hit_count: int
    summary: str
    evidence_uids: list[str]
    group_values: dict[str, str]
