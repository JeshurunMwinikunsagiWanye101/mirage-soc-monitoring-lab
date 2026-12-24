# Design Document — Project 01: Enterprise SOC Monitoring and Detection Lab

**Author:** Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security
**Status:** Design baseline (written before implementation)
**Date:** 2026-12-24
**Scope:** Synthetic, local-only SOC lab. No real telemetry, no real credentials, no malware, no unauthorized scanning.

---

## 1. Problem Statement

Junior SOC analysts and cybersecurity students often learn detection in isolated pieces: a log parser here, a Sigma rule there, a dashboard screenshot elsewhere. What is missing is an **end-to-end, reproducible analyst workflow** that connects raw endpoint telemetry to a documented investigation:

`collect → normalize → detect → score/classify → deduplicate → triage → document → report → map to MITRE ATT&CK`

Enterprise platforms (Wazuh, Splunk, Elastic Security) obscure these steps behind large installations and licensed tiers. This lab implements the workflow transparently with Python 3.11, SQLite, YAML detections, and a server-rendered FastAPI UI, using synthetic Windows Sysmon/Security, Linux auth/syslog, and application telemetry.

## 2. Users & Roles

| Persona | Goal | Permissions |
|---|---|---|
| SOC L1 / junior analyst (role `analyst`) | Review alert queue, assign alerts, add investigation notes, link evidence, close or escalate with justification, export investigation reports | Read all views; triage notes/status/assignment |
| SOC lead / lab admin (role `admin`) | Ingest telemetry, run scenarios, manage incident records, configure detection thresholds, bootstrap accounts | All analyst permissions + ingestion, scenario execution, incident creation |
| Reviewer / visitor | Inspect dashboard and read-only views | Read-only GET routes (no mutation) |

Local analyst accounts use PBKDF2-HMAC-SHA256 salted password hashes. API mutating endpoints also accept a bearer token from `SOC_LAB_API_TOKEN` for CLI/automation use; no token is hardcoded in source.

## 3. Functional Requirements

| ID | Requirement |
|---|---|
| FR-1 | Centralized ingestion via CLI and HTTP API from JSONL (EVTX-style JSON wrapper or plain records) and syslog-like text, with bounded file size and safe path resolution. |
| FR-2 | Normalization into a single common event schema retaining source, host, timestamps, event ID/name, actor/account, source IP, target, process, command line, and extra structured fields. |
| FR-3 | Windows coverage: Sysmon IDs 1 (process create), 3 (network connect), 11 (file create), 13 (registry value set), 22 (DNS query); Security IDs 4624, 4625, 4672, 4688, 4697, 4698, 4700, 4720 and related audit events. |
| FR-4 | Linux coverage: `sshd` failed/accepted password, `sudo`, `systemd`, and `auditd`-like records; application JSON telemetry. |
| FR-5 | Authentication detections: brute force, password spraying, odd-hour login, impossible travel (synthetic geo fields). |
| FR-6 | Endpoint detections: suspicious process/command line, registry Run-key persistence, service creation/persistence, privileged-account use, suspicious outbound network activity, system config change. |
| FR-7 | Severity classification (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), rule-configured base severity with escalation, allowlist suppression, and deterministic alert deduplication within a configurable window. |
| FR-8 | MITRE ATT&CK technique mapping on every alert (e.g. T1110.001, T1110.003, T1078, T1059.001, T1547.001, T1543.003, T1041, T1098) plus a coverage view. |
| FR-9 | Triage state machine: `NEW → IN_REVIEW → ESCALATED | FALSE_POSITIVE | CLOSED`, with analyst assignment, freeform notes, evidence links, and a complete audit log. |
| FR-10 | Incident documentation created from triaged alerts and exported as Markdown, HTML, and JSON reports generated from real SQLite data. |
| FR-11 | Server-rendered HTML dashboard with live KPIs, severity breakdown, filterable alert queue, triage detail page, MITRE coverage view, scenario catalog, and incident list. |
| FR-12 | At least 5 safe reproducible scenarios with synthetic logs and a runner producing real alerts. |
| FR-13 | Detection configuration loaded from `config/detections.yaml` (thresholds, windows, allowlists, severity rules, MITRE map, scenario definitions), validated at startup. |
| FR-14 | Docker Compose reference stack (Wazuh / OpenSearch-style components + lab API) authored and statically validated; container builds explicitly **not executed locally** because the Docker daemon is not running. |

## 4. Non-Functional Requirements

- **NFR-1 (Portability):** Python 3.11 standard library + bounded dependencies (`fastapi`, `uvicorn`, `jinja2`, `pyyaml`, `httpx` for tests); SQLite file persistence, no external DB required.
- **NFR-2 (Security):** Parameterized SQL everywhere; Jinja2 autoescaping; PBKDF2 password hashes; bearer token or signed/csrf-protected session auth for mutations; role-based access control; path traversal protection; bounded ingest size; no secrets in source or committed `.env`.
- **NFR-3 (Observability):** structured stderr logging with timestamps; no logging of passwords, tokens, or full sensitive command payloads.
- **NFR-4 (Testability):** deterministic seeded/dated synthetic fixtures; unit + integration + API + security tests runnable via `python -m pytest -q`.
- **NFR-5 (Honesty):** All telemetry is synthetic and fabricated for education; no claims of live container builds, real customer detections, or certifications awarded.

## 5. Dependencies & Environment

- Python 3.11.9, `pytest` 9.2.0, `fastapi` 0.168.4, `uvicorn` 0.58.0, `pyyaml`, `requests`; `jinja2` 3.1.6 and `httpx` 0.29.0 installed via pip for template rendering and `fastapi.testclient`.
- Docker CLI present but **daemon not running** → compose file is a static orchestration reference only.
- No `gh`, `trivy`, `bandit`, `ruff` preinstalled.

## 6. Data Model (SQLite)

Schema is defined in `src/soc_lab/schema.sql` and initialized idempotently with `CREATE TABLE IF NOT EXISTS`.

| Table | Purpose | Key columns |
|---|---|---|
| `analysts` | Local analyst accounts | `id`, `username` UNIQUE, `display_name`, `role` (`analyst`/`admin`), `password_hash`, `password_salt`, `created_at`, `active` |
| `scenarios` | Scenario catalog and run history | `id`, `name` UNIQUE, `title`, `description`, `log_files`, `expected_rules`, `last_run_at`, `run_count` |
| `raw_events` | Immutable original lines/records | `id`, `event_uid` UNIQUE, `source_file`, `source_format`, `line_no`, `raw_json`, `received_at` |
| `normalized_events` | Common event schema | `id`, `event_uid` UNIQUE FK, `occurred_at`, `ingested_at`, `ingest_source`, `platform`, `log_source`, `event_id`, `event_name`, `host`, `user`, `source_ip`, `dest_ip`, `dest_port`, `process_name`, `command_line`, `geo_location`, `message`, `fields_json` |
| `alerts` | Generated detections | `id`, `fingerprint`, `rule_id`, `rule_name`, `title`, `severity`, `status`, `mitre_technique`, `mitre_tactic`, `score`, `hit_count`, `first_seen`, `last_seen`, `assigned_to`, `summary`, `evidence_json` |
| `triage_notes` | Investigation notes and evidence links | `id`, `alert_id` FK, `analyst_id` FK, `note`, `evidence_link`, `created_at` |
| `incidents` | Incident documentation | `id`, `title`, `severity`, `status`, `lead_analyst_id`, `summary`, `impact`, `containment`, `mitre_techniques`, `created_at`, `updated_at` |
| `incident_alerts` | Join table linking alerts to incidents | `incident_id`, `alert_id` (composite PK) |
| `audit_log` | Append-only action trail | `id`, `actor`, `action`, `target_type`, `target_id`, `detail_json`, `created_at` |

Indexes: `normalized_events(occurred_at, event_id, user)`, `alerts(status, severity, first_seen)`, `alerts(fingerprint)`, `audit_log(created_at)`.

## 7. Detection & Severity Design

1. All rules are declarative entries in `config/detections.yaml` with `id`, `name`, `type`, `threshold`, `window_seconds`, `severity`, `mitre_technique`, `mitre_tactic`, `group_by`, and `match` criteria.
2. `detections.evaluate(events, config, storage)` evaluates each enabled rule against events in the ingestion batch **and** recent persisted events inside the rule window (so cross-batch bursts still fire).
3. **Allowlists** (trusted internal hosts/accounts/IPs, configurable) suppress hits before scoring; a `suppressed` counter is recorded in ingestion stats.
4. **Severity scoring:** base rule severity rank (`LOW=1 … CRITICAL=4`) + escalation when `hit_count >= escalation_threshold`, or actor is in `privileged_accounts`, or host is in `critical_assets`, clamped to the 4 levels.
5. **Deduplication:** `fingerprint = sha256(rule_id | group_by values | window bucket)`. If an open (`NEW`/`IN_REVIEW`/`ESCALATED`) alert with the same fingerprint exists, `hit_count` increments, `last_seen` advances, severity may escalate, and evidence event UIDs are appended instead of creating a duplicate row.

## 8. Triage State Machine

```
NEW --start--> IN_REVIEW
IN_REVIEW --escalate--> ESCALATED
IN_REVIEW --resolve--> CLOSED
IN_REVIEW --dismiss--> FALSE_POSITIVE
ESCALATED --reopen--> IN_REVIEW
ESCALATED --resolve--> CLOSED
ESCALATED --dismiss--> FALSE_POSITIVE
FALSE_POSITIVE --reopen--> IN_REVIEW   (analyst)
FALSE_POSITIVE --close--> CLOSED
CLOSED --reopen--> IN_REVIEW           (admin only)
```
Every transition, assignment, note, and incident link writes an `audit_log` row with the authenticated actor. Transitions require a reason/note of at least 3 characters for `ESCALATED`, `FALSE_POSITIVE`, and `CLOSED`.

## 9. Security Requirements

- Threat model: untrusted log payloads (oversized lines, malformed JSON, injection strings, path traversal in filenames), unauthorized API mutation, privilege escalation from analyst to admin, browser XSS via unescaped log fields, SQL injection via filter parameters.
- Controls: parameterized SQL; JSON parsing with size caps; filename allowlist (`[A-Za-z0-9._-]`) + `Path.resolve()` containment inside `data/synthetic_logs` for file ingestion; Jinja2 autoescape; PBKDF2-HMAC-SHA256 (210,000 iterations, random 16-byte salt); constant-time token comparison (`hmac.compare_digest`); `SameSite=Lax` session cookies + CSRF token header for cookie-authenticated mutations; role checks on every mutating endpoint; generic error responses (no stack traces).
- Authorized use: synthetic data only, localhost lab, no active scanning/exploitation/malware.

## 10. Acceptance Criteria

1. `python -m pytest -q` passes with tests covering ingestion/normalization, every detection rule, severity, dedup, triage state machine, notes/audit, auth/RBAC, validation/security, report generation, and end-to-end scenarios.
2. `python -m soc_lab.cli demo` ingests all 5+ scenarios and produces real alerts, triage actions, and exported reports.
3. FastAPI dashboard renders live SQLite-backed HTML (`GET /`, `/alerts`, `/alerts/{id}`, `/mitre`, `/scenarios`, `/incidents`) with verified HTTP 200 and real content.
4. Compose YAML statically validated; container execution labelled not performed locally.
5. Documentation, synthetic data, evidence transcripts, MIT license, and clean git history on `main`.

## 11. Implementation Plan

1. Write `docs/DESIGN.md` and `docs/ARCHITECTURE.md` (this step).
2. Create package skeleton, `schema.sql`, `config.py`, `models.py`, `storage.py`.
3. Implement `ingestion.py` and `detections.py` + `config/detections.yaml`.
4. Implement `triage.py`, `reports.py`, `api.py`, templates, `cli.py`.
5. Author synthetic datasets, scenario definitions, Docker reference files.
6. Write pytest suite, execute, save evidence.
7. Run demo + local API verification, generate reports, save transcripts.
8. Write README/SETUP/SECURITY/LIMITATIONS/CONTRIBUTING/LICENSE/.env.example/.gitignore, commit on `main`.
