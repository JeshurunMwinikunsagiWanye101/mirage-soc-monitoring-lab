-- Mirage SOC Lab — SQLite schema (initialized idempotently by storage.py)
-- All application queries use bound parameters; no string concatenation of user input.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS analysts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL UNIQUE,
    display_name   TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('analyst', 'admin')),
    password_hash  TEXT NOT NULL,
    password_salt  TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    active         INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS scenarios (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL UNIQUE,
    title          TEXT NOT NULL,
    description    TEXT NOT NULL,
    category       TEXT NOT NULL DEFAULT '',
    log_files      TEXT NOT NULL,
    expected_rules TEXT NOT NULL,
    last_run_at    TEXT,
    run_count      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS raw_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid      TEXT NOT NULL UNIQUE,
    source_file    TEXT NOT NULL,
    source_format  TEXT NOT NULL,
    line_no        INTEGER NOT NULL DEFAULT 0,
    raw_json       TEXT NOT NULL,
    received_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS normalized_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid      TEXT NOT NULL UNIQUE REFERENCES raw_events(event_uid) ON DELETE CASCADE,
    occurred_at    TEXT NOT NULL,
    ingested_at    TEXT NOT NULL,
    ingest_source  TEXT NOT NULL,
    platform       TEXT NOT NULL,
    log_source     TEXT NOT NULL,
    event_id       TEXT NOT NULL,
    event_name     TEXT NOT NULL,
    host           TEXT NOT NULL DEFAULT '',
    user           TEXT NOT NULL DEFAULT '',
    source_ip      TEXT NOT NULL DEFAULT '',
    dest_ip        TEXT NOT NULL DEFAULT '',
    dest_port      INTEGER,
    process_name   TEXT NOT NULL DEFAULT '',
    command_line   TEXT NOT NULL DEFAULT '',
    geo_location   TEXT NOT NULL DEFAULT '',
    message        TEXT NOT NULL DEFAULT '',
    fields_json    TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS alerts (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint       TEXT NOT NULL,
    rule_id           TEXT NOT NULL,
    rule_name         TEXT NOT NULL,
    title             TEXT NOT NULL,
    severity          TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status            TEXT NOT NULL CHECK (status IN ('NEW', 'IN_REVIEW', 'ESCALATED', 'FALSE_POSITIVE', 'CLOSED')),
    mitre_technique   TEXT NOT NULL DEFAULT '',
    mitre_tactic      TEXT NOT NULL DEFAULT '',
    score             INTEGER NOT NULL DEFAULT 1,
    hit_count         INTEGER NOT NULL DEFAULT 1,
    first_seen        TEXT NOT NULL,
    last_seen         TEXT NOT NULL,
    assigned_to       TEXT NOT NULL DEFAULT '',
    summary           TEXT NOT NULL DEFAULT '',
    evidence_json     TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS triage_notes (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id       INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    analyst_id     INTEGER REFERENCES analysts(id) ON DELETE SET NULL,
    analyst_name   TEXT NOT NULL DEFAULT 'system',
    note           TEXT NOT NULL,
    evidence_link  TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    title              TEXT NOT NULL,
    severity           TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status             TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'CONTAINED', 'CLOSED')),
    lead_analyst_id    INTEGER REFERENCES analysts(id) ON DELETE SET NULL,
    lead_analyst_name  TEXT NOT NULL DEFAULT '',
    summary            TEXT NOT NULL DEFAULT '',
    impact             TEXT NOT NULL DEFAULT '',
    containment        TEXT NOT NULL DEFAULT '',
    mitre_techniques   TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id    INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id       INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    actor          TEXT NOT NULL,
    action         TEXT NOT NULL,
    target_type    TEXT NOT NULL DEFAULT '',
    target_id      TEXT NOT NULL DEFAULT '',
    detail_json    TEXT NOT NULL DEFAULT '{}',
    created_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_norm_occurred ON normalized_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_norm_event_id ON normalized_events(event_id, user);
CREATE INDEX IF NOT EXISTS idx_alerts_status_sev ON alerts(status, severity, first_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint, status);
CREATE INDEX IF NOT EXISTS idx_notes_alert ON triage_notes(alert_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
