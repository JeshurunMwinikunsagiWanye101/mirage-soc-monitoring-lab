# Architecture — Enterprise SOC Monitoring and Detection Lab

**Author:** Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security

## 1. High-Level Architecture

```mermaid
flowchart TB
    subgraph Sources["Synthetic Telemetry Sources (local lab only)"]
        W["Windows Endpoint<br/>Sysmon 1,3,11,13,22<br/>Security 4624/4625/4672/4688/4697"]
        L["Linux Endpoint<br/>sshd / sudo / systemd / auditd-like"]
        A["Application Telemetry<br/>JSONL events"]
    end

    subgraph Collection["Collection & Normalization (src/soc_lab/)"]
        CLI["cli.py / scripts/run_demo.py"]
        API["api.py (FastAPI + Jinja2 UI)"]
        ING["ingestion.py<br/>JSONL + EVTX-style JSON + syslog text parsers<br/>path/size validation"]
        CFG["config.py + config/detections.yaml<br/>thresholds, allowlists, MITRE map"]
    end

    subgraph Core["Detection & Triage Engine"]
        NORM["Common Event Schema<br/>normalized_events"]
        DET["detections.py<br/>rule engine, severity scoring,<br/>deduplication, ATT&CK mapping"]
        TRI["triage.py<br/>state machine, notes, assignment,<br/>incident documentation"]
        REP["reports.py<br/>Markdown / HTML / JSON exports"]
    end

    subgraph Storage["Persistence (SQLite, parameterized SQL)"]
        DB[("soc_lab.db<br/>raw_events, normalized_events, alerts,<br/>triage_notes, incidents, incident_alerts,<br/>audit_log, analysts, scenarios")]
    end

    subgraph Consumers["Analyst Workflow Views"]
        DASH["Server-rendered HTML Dashboard<br/>KPIs, severity breakdown, alert queue"]
        DETAIL["Triage Detail Page<br/>notes, evidence, state controls"]
        MITRE["MITRE ATT&CK Coverage View"]
        INCREP["Investigation Reports (evidence/)"]
    end

    W --> CLI
    W --> API
    L --> CLI
    L --> API
    A --> CLI
    A --> API
    CLI --> ING
    API --> ING
    CFG --> ING
    CFG --> DET
    ING --> DB
    ING --> NORM
    NORM --> DET
    DB --> DET
    DET --> DB
    DB --> TRI
    TRI --> DB
    DB --> REP
    TRI --> REP
    DB --> DASH
    DB --> DETAIL
    DB --> MITRE
    REP --> INCREP
```

## 2. Data Flow — One Scenario Run

1. `cli demo` (or `POST /api/scenarios/{name}/run` as admin) resolves scenario log files strictly inside `data/synthetic_logs/`.
2. Each file is parsed by format (`jsonl`, `evtx-json`, `syslog-text`) into `raw_events` with an immutable `event_uid` (SHA-256 of source + line + content). Duplicate re-ingestion is idempotent via `INSERT OR IGNORE`.
3. Parser-specific normalizers map Windows Sysmon / Security and Linux `sshd`, `sudo`, `systemd`, `auditd`, plus generic application events to the common schema in `normalized_events`.
4. `detections.evaluate()` loads enabled rules and allowlists from `config/detections.yaml`, evaluates each rule over the new batch plus recent stored events within its `window_seconds`, applies allowlist suppression, computes severity (base + escalation), deduplicates by fingerprint, and writes/updates `alerts`.
5. The demo/runtime triage step exercises the state machine (`NEW → IN_REVIEW → ESCALATED/CLOSED/FALSE_POSITIVE`), records notes, evidence links, an incident, and writes `audit_log` entries.
6. `reports.py` reads real SQLite rows and emits Markdown, HTML, and JSON investigation reports; the FastAPI HTML views render from the same tables in real time.

## 3. Common Normalized Event Schema

| Field | Type | Description |
|---|---|---|
| `event_uid` | str | SHA-256 unique key for raw record |
| `occurred_at` | ISO-8601 UTC | Event timestamp as reported by source |
| `ingested_at` | ISO-8601 UTC | Local ingestion time |
| `ingest_source` | str | Synthetic source file / API label |
| `platform` | str | `windows`, `linux`, `application` |
| `log_source` | str | `Sysmon`, `Security`, `sshd`, `sudo`, `systemd`, `auditd`, `application` |
| `event_id` | str | Sysmon/Security numeric ID or symbolic log ID |
| `event_name` | str | Human-readable event name |
| `host` | str | Hostname |
| `user` | str | Account / subject username |
| `source_ip` | str | Source or client IP |
| `dest_ip`, `dest_port` | str, int | Destination network fields |
| `process_name`, `command_line` | str | Process telemetry |
| `geo_location` | str | Synthetic geo label for impossible-travel detection |
| `message` | str | Short sanitized description |
| `fields_json` | str | Full structured extra fields (bounded) |

## 4. Trust Boundaries

| Boundary | Control |
|---|---|
| Untrusted telemetry file / HTTP ingest payload → parser | File size cap (`SOC_LAB_MAX_INGEST_BYTES`, default 2 MiB), filename allowlist + resolved-path containment under `data/synthetic_logs`, JSON depth/size limits, no deserialization of Python objects |
| Parser → SQLite | 100% parameterized queries; all values coerced to bounded strings/ints |
| Browser → HTML views | Jinja2 autoescaping; `SameSite=Lax`; read-only GET views require no credentials |
| Browser/CLI → mutating API | Bearer token (`hmac.compare_digest`) OR signed session cookie + `X-CSRF-Token` double-submit check; RBAC (`analyst` vs `admin`) |
| Analyst → triage state machine | Explicit allowed-transition table + audit logging; admin-only reopen of `CLOSED` |
| Source code → secrets | No hardcoded credentials; `.env.example` placeholders only; generated bootstrap token printed once to stderr when unset |

## 5. Reference Orchestration (not executed locally)

`docker-compose.yml` and `Dockerfile` describe an enterprise-style reference stack:
- `wazuh-indexer` (OpenSearch-compatible store)
- `wazuh-manager` (collector + detection manager)
- `wazuh-dashboard` (web UI)
- `soc-lab-api` (this Python lab UI/API container)

The Docker daemon is **not running** in the build environment, so no image was built and no container was started. `docker-compose.yml` is statically validated with PyYAML and documented as an architecture reference / future deployment target, not as verified runtime evidence.

## 6. Extensibility

New detections are added as YAML rule entries without code changes where rule types (`failed_auth_burst`, `password_spraying`, `odd_hour_login`, `impossible_travel`, `command_line_match`, `registry_persistence`, `service_creation`, `network_destination`, `security_event_match`) suffice. Custom parsers plug into `ingestion.PARSERS` by format name. Reports and dashboard views consume the same storage layer, so triage state is immediately reflected everywhere.
