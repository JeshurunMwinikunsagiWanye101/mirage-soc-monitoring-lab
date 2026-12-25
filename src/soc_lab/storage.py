"""SQLite persistence layer with parameterized queries and append-only audit trail."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .config import DetectionConfig, Settings
from .models import AlertCandidate, NormalizedEvent, RawEvent, clamp_text, utc_now

OPEN_STATUSES = ("NEW", "IN_REVIEW", "ESCALATED")


class Storage:
    """Thread-safe-per-operation SQLite repository for the SOC lab."""

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        schema_path = Path(__file__).with_name("schema.sql")
        with self.connection() as conn:
            conn.executescript(schema_path.read_text(encoding="utf-8"))

    def bootstrap(self, settings: Settings, config: DetectionConfig, auth_module: Any) -> None:
        """Idempotently seed scenario catalog and optional local admin account."""
        with self.connection() as conn:
            for sc in config.scenarios:
                conn.execute(
                    """INSERT INTO scenarios (name, title, description, category, log_files, expected_rules)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(name) DO UPDATE SET
                           title=excluded.title, description=excluded.description,
                           category=excluded.category, log_files=excluded.log_files,
                           expected_rules=excluded.expected_rules""",
                    (
                        sc.name,
                        sc.title,
                        sc.description,
                        sc.category,
                        json.dumps(list(sc.files)),
                        json.dumps(list(sc.expected_rules)),
                    ),
                )
            user = settings.admin_username
            password = settings.admin_password
            if user and password and not user.startswith("replace-with") and not password.startswith("replace-with"):
                existing = conn.execute("SELECT id FROM analysts WHERE username = ?", (user,)).fetchone()
                if existing is None:
                    pw_hash, salt = auth_module.hash_password(password)
                    conn.execute(
                        """INSERT INTO analysts (username, display_name, role, password_hash, password_salt, created_at)
                           VALUES (?, ?, 'admin', ?, ?, ?)""",
                        (clamp_text(user, 64), "Lab Administrator", pw_hash, salt, utc_now()),
                    )
                    conn.execute(
                        "INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                        ("system", "analyst_bootstrap", "analyst", user, "{}", utc_now()),
                    )

    # ------------------------------------------------------------------ events

    def insert_event(self, raw: RawEvent, event: NormalizedEvent) -> bool:
        """Insert raw + normalized event idempotently. Returns True if newly inserted."""
        with self.connection() as conn:
            cur = conn.execute(
                """INSERT OR IGNORE INTO raw_events
                   (event_uid, source_file, source_format, line_no, raw_json, received_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (raw.event_uid, raw.source_file, raw.source_format, raw.line_no, raw.raw_json, raw.received_at),
            )
            if cur.rowcount == 0:
                return False
            conn.execute(
                """INSERT INTO normalized_events
                   (event_uid, occurred_at, ingested_at, ingest_source, platform, log_source,
                    event_id, event_name, host, user, source_ip, dest_ip, dest_port,
                    process_name, command_line, geo_location, message, fields_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    event.event_uid,
                    event.occurred_at,
                    event.ingested_at,
                    clamp_text(event.ingest_source, 256),
                    clamp_text(event.platform, 32),
                    clamp_text(event.log_source, 32),
                    clamp_text(event.event_id, 32),
                    clamp_text(event.event_name, 128),
                    clamp_text(event.host, 128),
                    clamp_text(event.user, 128),
                    clamp_text(event.source_ip, 64),
                    clamp_text(event.dest_ip, 64),
                    event.dest_port,
                    clamp_text(event.process_name, 128),
                    clamp_text(event.command_line, 2048),
                    clamp_text(event.geo_location, 128),
                    clamp_text(event.message, 1024),
                    json.dumps(event.fields, default=str)[:16000],
                ),
            )
            return True

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> NormalizedEvent:
        try:
            fields = json.loads(row["fields_json"] or "{}")
            if not isinstance(fields, dict):
                fields = {}
        except json.JSONDecodeError:
            fields = {}
        return NormalizedEvent(
            event_uid=row["event_uid"],
            occurred_at=row["occurred_at"],
            ingested_at=row["ingested_at"],
            ingest_source=row["ingest_source"],
            platform=row["platform"],
            log_source=row["log_source"],
            event_id=row["event_id"],
            event_name=row["event_name"],
            host=row["host"],
            user=row["user"],
            source_ip=row["source_ip"],
            dest_ip=row["dest_ip"],
            dest_port=row["dest_port"],
            process_name=row["process_name"],
            command_line=row["command_line"],
            geo_location=row["geo_location"],
            message=row["message"],
            fields=fields,
        )

    def get_events_since(self, occurred_after: str | None = None, platform: str | None = None) -> list[NormalizedEvent]:
        sql = "SELECT * FROM normalized_events WHERE 1=1"
        params: list[Any] = []
        if occurred_after:
            sql += " AND occurred_at >= ?"
            params.append(occurred_after)
        if platform:
            sql += " AND platform = ?"
            params.append(platform)
        sql += " ORDER BY occurred_at ASC, id ASC LIMIT 20000"
        with self.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_event(r) for r in rows]

    def list_events(self, limit: int = 100, offset: int = 0, search: str = "") -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 500))
        sql = "SELECT * FROM normalized_events WHERE 1=1"
        params: list[Any] = []
        if search:
            sql += " AND (event_id LIKE ? OR user LIKE ? OR host LIKE ? OR message LIKE ?)"
            like = f"%{search[:100]}%"
            params.extend([like, like, like, like])
        sql += " ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([bounded, max(0, offset)])
        with self.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_events_by_uids(self, uids: list[str]) -> list[dict[str, Any]]:
        if not uids:
            return []
        clean = [str(u) for u in uids[:100]]
        placeholders = ",".join("?" for _ in clean)
        # The f-string below only interpolates internally generated "?"
        # placeholders; all values are bound through parameterized arguments.
        sql = f"SELECT * FROM normalized_events WHERE event_uid IN ({placeholders}) ORDER BY occurred_at ASC"  # nosec B608
        with self.connection() as conn:
            rows = conn.execute(sql, clean).fetchall()
        return [dict(r) for r in rows]

    def count_events(self) -> int:
        with self.connection() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM normalized_events").fetchone()[0])

    # ------------------------------------------------------------------ alerts

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(severity, 1)

    @staticmethod
    def _rank_severity(rank: int) -> str:
        return {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}.get(max(1, min(4, rank)), "LOW")

    def compute_severity(self, base: str, hit_count: int, config: DetectionConfig,
                         privileged: bool = False, critical_asset: bool = False) -> tuple[str, int]:
        esc = config.severity_escalation
        rank = self._severity_rank(base)
        score = rank
        bonus = 0
        if privileged:
            bonus += int(esc.get("privileged_account_bonus", 0))
            score += 1
        if critical_asset:
            bonus += int(esc.get("critical_asset_bonus", 0))
            score += 1
        if hit_count >= int(esc.get("hit_count_threshold", 4)):
            bonus += int(esc.get("hit_count_bonus", 0))
            score += 1
        # At most one severity level of escalation per alert to avoid inflating every hit to CRITICAL.
        rank += min(1, bonus)
        return self._rank_severity(rank), score

    def upsert_alert(self, candidate: AlertCandidate, config: DetectionConfig,
                     privileged: bool = False, critical_asset: bool = False) -> tuple[int, str]:
        """Create a new alert or merge into an open duplicate. Returns (alert_id, 'created'|'updated')."""
        severity, score = self.compute_severity(candidate.severity, candidate.hit_count, config, privileged, critical_asset)
        with self.connection() as conn:
            existing = conn.execute(
                """SELECT * FROM alerts
                   WHERE fingerprint = ? AND status IN ('NEW', 'IN_REVIEW', 'ESCALATED')
                   ORDER BY id DESC LIMIT 1""",
                (candidate.fingerprint,),
            ).fetchone()
            if existing is None:
                cur = conn.execute(
                    """INSERT INTO alerts
                       (fingerprint, rule_id, rule_name, title, severity, status, mitre_technique,
                        mitre_tactic, score, hit_count, first_seen, last_seen, summary, evidence_json)
                       VALUES (?, ?, ?, ?, ?, 'NEW', ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        candidate.fingerprint,
                        candidate.rule_id,
                        candidate.rule_name,
                        clamp_text(candidate.title, 256),
                        severity,
                        candidate.mitre_technique,
                        clamp_text(candidate.mitre_tactic, 256),
                        score,
                        candidate.hit_count,
                        candidate.first_seen,
                        candidate.last_seen,
                        clamp_text(candidate.summary, 1024),
                        json.dumps(candidate.evidence_uids[:100]),
                    ),
                )
                return int(cur.lastrowid), "created"

            try:
                old_evidence = json.loads(existing["evidence_json"] or "[]")
                if not isinstance(old_evidence, list):
                    old_evidence = []
            except json.JSONDecodeError:
                old_evidence = []
            seen = set(old_evidence)
            new_uids = [uid for uid in candidate.evidence_uids if uid not in seen]
            merged_evidence = (old_evidence + new_uids)[:100]
            hit_count = int(existing["hit_count"]) + len(new_uids)
            new_severity, new_score = self.compute_severity(
                candidate.severity, hit_count, config, privileged, critical_asset
            )
            # Severity never decreases when escalating an existing alert.
            if self._severity_rank(new_severity) < self._severity_rank(existing["severity"]):
                new_severity = existing["severity"]
                new_score = max(int(existing["score"]), new_score)
            last_seen = max(str(existing["last_seen"]), candidate.last_seen)
            conn.execute(
                """UPDATE alerts SET hit_count = ?, last_seen = ?, severity = ?, score = ?,
                   summary = ?, evidence_json = ? WHERE id = ?""",
                (
                    hit_count,
                    last_seen,
                    new_severity,
                    max(new_score, int(existing["score"])),
                    clamp_text(candidate.summary, 1024),
                    json.dumps(merged_evidence),
                    int(existing["id"]),
                ),
            )
            return int(existing["id"]), "updated"

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return dict(row) if row else None

    def list_alerts(
        self,
        status: str | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        mitre_technique: str | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if status:
            sql += " AND status = ?"
            params.append(status.upper())
        if severity:
            sql += " AND severity = ?"
            params.append(severity.upper())
        if rule_id:
            sql += " AND rule_id = ?"
            params.append(rule_id)
        if mitre_technique:
            sql += " AND mitre_technique LIKE ?"
            params.append(f"%{mitre_technique[:32]}%")
        if search:
            like = f"%{search[:100]}%"
            sql += " AND (title LIKE ? OR summary LIKE ? OR rule_id LIKE ? OR assigned_to LIKE ? OR evidence_json LIKE ?)"
            params.extend([like] * 5)
        sql += " ORDER BY CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END DESC, first_seen DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        with self.connection() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def dashboard_stats(self) -> dict[str, Any]:
        with self.connection() as conn:
            def scalar(sql: str, *params: Any) -> int:
                return int(conn.execute(sql, params).fetchone()[0])

            sev_rows = conn.execute("SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity").fetchall()
            status_rows = conn.execute("SELECT status, COUNT(*) AS n FROM alerts GROUP BY status").fetchall()
            top_rules = conn.execute(
                "SELECT rule_id, rule_name, mitre_technique, COUNT(*) AS n FROM alerts GROUP BY rule_id ORDER BY n DESC LIMIT 8"
            ).fetchall()
            return {
                "events": scalar("SELECT COUNT(*) FROM normalized_events"),
                "raw_events": scalar("SELECT COUNT(*) FROM raw_events"),
                "alerts": scalar("SELECT COUNT(*) FROM alerts"),
                "open_alerts": scalar("SELECT COUNT(*) FROM alerts WHERE status IN ('NEW','IN_REVIEW','ESCALATED')"),
                "critical": scalar("SELECT COUNT(*) FROM alerts WHERE severity = 'CRITICAL'"),
                "high": scalar("SELECT COUNT(*) FROM alerts WHERE severity = 'HIGH'"),
                "escalated": scalar("SELECT COUNT(*) FROM alerts WHERE status = 'ESCALATED'"),
                "closed": scalar("SELECT COUNT(*) FROM alerts WHERE status IN ('CLOSED','FALSE_POSITIVE')"),
                "incidents": scalar("SELECT COUNT(*) FROM incidents"),
                "notes": scalar("SELECT COUNT(*) FROM triage_notes"),
                "scenario_runs": scalar("SELECT COALESCE(SUM(run_count),0) FROM scenarios"),
                "severity_breakdown": {r["severity"]: r["n"] for r in sev_rows},
                "status_breakdown": {r["status"]: r["n"] for r in status_rows},
                "top_rules": [dict(r) for r in top_rules],
            }

    def mitre_coverage(self, config: DetectionConfig) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                """SELECT mitre_technique, COUNT(*) AS alert_count,
                          SUM(CASE WHEN status IN ('NEW','IN_REVIEW','ESCALATED') THEN 1 ELSE 0 END) AS open_count,
                          SUM(hit_count) AS total_hits
                   FROM alerts GROUP BY mitre_technique"""
            ).fetchall()
        observed = {r["mitre_technique"]: dict(r) for r in rows}
        rules_by_tech: dict[str, list[str]] = {}
        for rule in config.detections:
            rules_by_tech.setdefault(rule.mitre_technique, []).append(rule.id)
        coverage = []
        for tech, info in config.mitre_attack.items():
            data = observed.get(tech, {})
            coverage.append(
                {
                    "technique": tech,
                    "name": info["name"],
                    "tactic": info["tactic"],
                    "rules": rules_by_tech.get(tech, []),
                    "alert_count": int(data.get("alert_count", 0)),
                    "open_count": int(data.get("open_count", 0) or 0),
                    "total_hits": int(data.get("total_hits", 0) or 0),
                    "observed": tech in observed,
                }
            )
        return coverage

    # ------------------------------------------------------------------ triage

    def update_alert_status(self, alert_id: int, status: str, actor: str, note: str = "") -> None:
        with self.connection() as conn:
            conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
            conn.execute(
                "INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (actor, f"status_{status}", "alert", str(alert_id), json.dumps({"note": clamp_text(note, 1000)}), utc_now()),
            )

    def assign_alert(self, alert_id: int, assignee: str, actor: str) -> None:
        with self.connection() as conn:
            conn.execute("UPDATE alerts SET assigned_to = ? WHERE id = ?", (clamp_text(assignee, 64), alert_id))
            conn.execute(
                "INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (actor, "alert_assigned", "alert", str(alert_id), json.dumps({"assignee": clamp_text(assignee, 64)}), utc_now()),
            )

    def add_note(self, alert_id: int, analyst_name: str, analyst_id: int | None,
                 note: str, evidence_link: str = "") -> int:
        with self.connection() as conn:
            cur = conn.execute(
                """INSERT INTO triage_notes (alert_id, analyst_id, analyst_name, note, evidence_link, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (alert_id, analyst_id, clamp_text(analyst_name, 64), clamp_text(note, 4000),
                 clamp_text(evidence_link, 500), utc_now()),
            )
            conn.execute(
                "INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (analyst_name, "note_added", "alert", str(alert_id),
                 json.dumps({"evidence_link": clamp_text(evidence_link, 500)}), utc_now()),
            )
            return int(cur.lastrowid)

    def get_notes(self, alert_id: int) -> list[dict[str, Any]]:
        with self.connection() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM triage_notes WHERE alert_id = ? ORDER BY created_at ASC, id ASC", (alert_id,)
            ).fetchall()]

    def create_incident(self, title: str, severity: str, lead_name: str, lead_id: int | None,
                        summary: str, impact: str, containment: str,
                        mitre_techniques: list[str], alert_ids: list[int]) -> int:
        now = utc_now()
        with self.connection() as conn:
            cur = conn.execute(
                """INSERT INTO incidents
                   (title, severity, status, lead_analyst_id, lead_analyst_name, summary, impact,
                    containment, mitre_techniques, created_at, updated_at)
                   VALUES (?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?, ?)""",
                (clamp_text(title, 256), severity, lead_id, clamp_text(lead_name, 64),
                 clamp_text(summary, 4000), clamp_text(impact, 4000), clamp_text(containment, 4000),
                 json.dumps(mitre_techniques[:32]), now, now),
            )
            incident_id = int(cur.lastrowid)
            for aid in alert_ids[:100]:
                conn.execute(
                    "INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
                    (incident_id, int(aid)),
                )
            conn.execute(
                "INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (lead_name, "incident_created", "incident", str(incident_id),
                 json.dumps({"alert_ids": alert_ids[:100]}), now),
            )
            return incident_id

    def list_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC, id DESC LIMIT ?", (max(1, min(limit, 500)),)).fetchall()
            result = []
            for r in rows:
                item = dict(r)
                item["linked_alerts"] = [int(x[0]) for x in conn.execute(
                    "SELECT alert_id FROM incident_alerts WHERE incident_id = ?", (item["id"],)
                ).fetchall()]
                result.append(item)
            return result

    def get_incident(self, incident_id: int) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            item = dict(row)
            item["linked_alerts"] = [int(x[0]) for x in conn.execute(
                "SELECT alert_id FROM incident_alerts WHERE incident_id = ?", (incident_id,)
            ).fetchall()]
            return item

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connection() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC, id DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()]

    # ------------------------------------------------------------------ analysts & scenarios

    def get_analyst(self, username: str) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM analysts WHERE username = ? AND active = 1", (username,)).fetchone()
            return dict(row) if row else None

    def get_analyst_by_id(self, analyst_id: int) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM analysts WHERE id = ? AND active = 1", (analyst_id,)).fetchone()
            return dict(row) if row else None

    def create_analyst(self, username: str, display_name: str, role: str,
                       pw_hash: str, salt: str, actor: str) -> int:
        with self.connection() as conn:
            cur = conn.execute(
                """INSERT INTO analysts (username, display_name, role, password_hash, password_salt, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (clamp_text(username, 64), clamp_text(display_name, 128), role, pw_hash, salt, utc_now()),
            )
            conn.execute(
                "INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (actor, "analyst_created", "analyst", clamp_text(username, 64), json.dumps({"role": role}), utc_now()),
            )
            return int(cur.lastrowid)

    def list_analysts(self) -> list[dict[str, Any]]:
        with self.connection() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id, username, display_name, role, created_at, active FROM analysts ORDER BY id"
            ).fetchall()]

    def list_scenarios(self) -> list[dict[str, Any]]:
        with self.connection() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM scenarios ORDER BY id").fetchall()]

    def get_scenario(self, name: str) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM scenarios WHERE name = ?", (name,)).fetchone()
            return dict(row) if row else None

    def record_scenario_run(self, name: str, stats: dict[str, Any]) -> None:
        with self.connection() as conn:
            conn.execute(
                "UPDATE scenarios SET last_run_at = ?, run_count = run_count + 1 WHERE name = ?",
                (utc_now(), name),
            )
            conn.execute(
                "INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                ("system", "scenario_run", "scenario", name, json.dumps(stats, default=str)[:4000], utc_now()),
            )

    def log_action(self, actor: str, action: str, target_type: str, target_id: str,
                   detail: dict[str, Any] | None = None) -> None:
        with self.connection() as conn:
            conn.execute(
                "INSERT INTO audit_log (actor, action, target_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (clamp_text(actor, 128), clamp_text(action, 128), clamp_text(target_type, 64),
                 clamp_text(target_id, 128), json.dumps(detail or {}, default=str)[:4000], utc_now()),
            )
