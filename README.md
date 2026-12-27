# Project 01 — Enterprise SOC Monitoring and Detection Lab

[![CI](https://github.com/JeshurunMwinikunsagiWanye101/mirage-soc-monitoring-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/JeshurunMwinikunsagiWanye101/mirage-soc-monitoring-lab/actions/workflows/ci.yml)

> **Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security**
> Cyber Security student at the University of Mines and Technology (UMaT), Ghana; completed cybersecurity practical labs; **awaiting** NextPath Ghana certificate (not awarded).

![Status](https://img.shields.io/badge/status-implemented%20%7C%20local%20lab%20verified-10b981)
![Python](https://img.shields.io/badge/python-3.11-3776AB)
![Tests](https://img.shields.io/badge/pytest-75%20passed%2C%200%20failed-10b981)
![Data](https://img.shields.io/badge/telemetry-synthetic%20only-38bdf8)

---

## 1. Overview / Problem Statement / Why It Matters

Junior SOC analysts often study log parsing, detection rules and dashboards in isolation, without practicing the complete end-to-end investigation workflow. This lab provides a **safe, reproducible enterprise-style SOC environment** that walks through:

`collect → normalize → detect → score/classify → deduplicate → triage → document → report → map to MITRE ATT&CK`

Using fabricated Windows Sysmon/Security, Linux `sshd`/`sudo`/`systemd`/`auditd`, and application telemetry, an analyst can reproduce real SOC L1 decisions (escalate, dismiss as false positive, close with notes, document an incident) and immediately see how those decisions flow into live KPIs and exported investigation reports. All data is synthetic and local; no real credentials, customer data, malware or unauthorized scanning are involved.

## 2. Features

- **Centralized ingestion (CLI + API):** JSONL, EVTX-style JSON `Event/System/EventData` wrappers, JSON arrays and syslog-like text; bounded file sizes and safe path containment.
- **Common normalized event schema** spanning Windows Sysmon IDs **1, 3, 11, 13, 19, 22**, Security **4624, 4625, 4672, 4688, 4697, 4698, 4719, 4720**, System **7045**, Linux `sshd`, `sudo`, `systemd`, `auditd`-like and application telemetry.
- **12 declarative detection rules** in `config/detections.yaml`: brute force (T1110.001), password spraying (T1110.003), odd-hour login and impossible travel (T1078), suspicious command line (T1059.001), Run-key persistence (T1547.001), service creation (T1543.003), privileged/account changes (T1098), scheduled task (T1053.005), defense/logging tampering (T1562.001), suspicious outbound network (T1041) and DNS beaconing (T1071.004).
- **Severity classification** (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) with allowlist suppression, bounded escalation for privileged accounts/critical assets/high hit counts, and deterministic fingerprint deduplication.
- **SOC L1 triage state machine:** `NEW → IN_REVIEW → ESCALATED | FALSE_POSITIVE | CLOSED`, analyst assignment, investigation notes, evidence links, incident documentation and append-only `audit_log`.
- **Live server-rendered HTML dashboard:** KPIs, severity breakdown, filterable alert queue, triage detail page with evidence table, MITRE coverage view, scenario catalog, incident list and normalized event explorer — all rendered from SQLite on every request.
- **5 reproducible investigation scenarios** with synthetic log files under `data/synthetic_logs/` and a demo runner (`python -m soc_lab.cli demo` or `scripts/run_demo.py`).
- **Investigation reports** exported as Markdown, HTML and JSON from real triaged SQLite data (`evidence/soc_investigation_report.*`).
- **Auth & RBAC:** PBKDF2-HMAC-SHA256 local analyst accounts, HMAC-signed session cookies + CSRF header, bearer token for automation, `analyst` vs `admin` role separation.

## 3. Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.11 (type hints, stdlib `sqlite3`, `hashlib.pbkdf2_hmac`, `argparse`) |
| Web/UI | FastAPI 0.168.4, Uvicorn 0.58.0, Jinja2 3.1.6 (server-rendered HTML, autoescaped) |
| Configuration | PyYAML (`config/detections.yaml`), environment variables (`.env.example`) |
| Persistence | SQLite with documented schema (`src/soc_lab/schema.sql`), parameterized queries |
| Testing | pytest 9.2.0, `fastapi.testclient` (httpx 0.29.0) |
| Reference orchestration | `Dockerfile` + `docker-compose.yml` (Wazuh/OpenSearch-style; static validation only) |

## 4. Architecture

```mermaid
flowchart TB
    subgraph Sources["Synthetic Telemetry (local lab only)"]
        W["Windows: Sysmon 1,3,11,13,19,22<br/>Security 4624/4625/4672/4688/4697/4698/4719"]
        L["Linux: sshd, sudo, systemd, auditd-like"]
        A["Application JSONL telemetry"]
    end
    subgraph Collection["Collection & Normalization"]
        CLI["cli.py / run_demo.py"]
        API["FastAPI + Jinja2 UI"]
        ING["ingestion.py<br/>JSONL / EVTX-style / syslog parsers"]
        CFG["config.py + config/detections.yaml"]
    end
    subgraph Engine["Detection, Severity & Triage"]
        DET["detections.py<br/>12 rules, allowlists, dedup, ATT&CK map"]
        TRI["triage.py<br/>state machine, notes, assignment, incidents"]
        REP["reports.py<br/>Markdown / HTML / JSON"]
    end
    DB[("SQLite: raw_events, normalized_events,<br/>alerts, triage_notes, incidents,<br/>audit_log, analysts, scenarios")]
    VIEWS["Live HTML Dashboard &amp; Report Exports"]

    W --> CLI --> ING
    W --> API --> ING
    L --> CLI
    L --> API
    A --> CLI
    A --> API
    CFG --> ING
    CFG --> DET
    ING --> DB
    ING --> DET --> DB
    DB --> TRI --> DB
    TRI --> REP
    DB --> VIEWS
```

Full trust boundaries, data flow and schema details: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** and **[docs/DESIGN.md](docs/DESIGN.md)**.

## 5. Installation & Configuration

See **[docs/SETUP.md](docs/SETUP.md)** for verified step-by-step setup. Quickstart:

```powershell
python -m pip install -r requirements.txt
Copy-Item .env.example .env
$env:PYTHONPATH="src"
python -m soc_lab.cli init
python -m soc_lab.cli demo
python -m soc_lab.cli serve --host 127.0.0.1 --port 8765
```

Configuration is loaded from environment variables (`.env`) and `config/detections.yaml` with validation and fail-closed errors. If `SOC_LAB_API_TOKEN` is unset or a placeholder, an ephemeral random token is generated for that process only.

## 6. Usage & Reproducible Demonstration

```powershell
$env:PYTHONPATH="src"
python -m soc_lab.cli demo          # full 5-scenario analyst workflow
python -m soc_lab.cli ingest repeated_failed_auth.jsonl
python -m soc_lab.cli stats
python -m soc_lab.cli report
python -m soc_lab.cli users l1_analyst analyst
```

The recorded demo (`evidence/demo-transcript.txt`) ingested **36 normalized events** from 5 scenarios, generated **18 alerts** across all four severity levels (`CRITICAL 10, HIGH 5, MEDIUM 2, LOW 1`), verified idempotent re-ingestion (`inserted=0, alerts_created=0`), exercised triage actions and incident documentation (**11 notes, 1 incident**), observed **11/12** mapped MITRE techniques, and generated Markdown/HTML/JSON reports under `evidence/`.

Live HTTP verification (`python scripts/verify_api.py`, saved in `evidence/api-verification.txt`): **16/16 checks passed** against `http://127.0.0.1:8765`, including HTML dashboard, alert queue, triage detail, MITRE coverage, scenarios, incidents, events, API JSON and 401 on unauthenticated mutation.

Compose validation: `python scripts/validate_compose.py` **OK** (4 services). Runtime-verified 2026-12-27: `soc-lab-api` image builds and serves (health/dashboard 200, restart-safe); Wazuh indexer exits in security-SSL init in this Docker Desktop environment — exact evidence in `evidence/runtime-verification.txt`.

### Screenshot — live SOC dashboard (container-verified)

![SOC Operations Dashboard — KPIs, priority alert queue and severity breakdown rendered live from SQLite (36 events, 18 alerts)](docs/screenshots/soc-dashboard.png)

*Genuine capture from the running `soc-lab-api` container after the demo scenario ingest (synthetic lab telemetry). Full evidence: `evidence/api-verification.txt`.*

## 7. Testing

```powershell
$env:PYTHONPATH="src"
python -m pytest -q
```

**Actual result (`evidence/test-results.txt`): `75 passed, 1 warning in 17.32s`, exit code 0; 0 failed.** Coverage includes ingestion/normalization of every required Windows/Linux event ID, each of the 12 detection rules, severity and escalation, deduplication/idempotency, allowlists, triage state machine and justification rules, notes/assignment/audit, PBKDF2/session/CSRF/RBAC auth, config validation, SQL-injection and XSS security tests, path traversal, report generation and full end-to-end scenario + live HTML workflow.

## 8. Security Considerations & Authorized Use

All telemetry is **synthetic, fabricated, local lab data**. No real credentials, customer/banking data, malware, credential harvesting or unauthorized scanning. Controls include parameterized SQL, Jinja2 autoescaping, `html.escape` in report HTML, path/size validation, PBKDF2-HMAC-SHA256 (210k iterations), HMAC-signed sessions with CSRF protection, bearer-token auth and analyst/admin RBAC. See **[docs/SECURITY.md](docs/SECURITY.md)**.

## 9. Skills Demonstrated

SOC L1 alert triage and escalation · Windows Sysmon & Security Event log analysis · Linux auth/syslog analysis · Log normalization and schema design · Detection engineering with YAML rules · MITRE ATT&CK mapping · Alert deduplication and severity scoring · Incident documentation · Python/FastAPI/Jinja2 server-rendered UI · SQLite schema and parameterized queries · PBKDF2 authentication, sessions, CSRF and RBAC · pytest test engineering · DevSecOps reference orchestration with Docker Compose.

## 10. Limitations & Future Improvements

The `soc-lab-api` container runtime is verified (build/run/health/dashboard/restart; see `evidence/runtime-verification.txt` and the screenshot above), but the full Wazuh stack does not start in this Docker Desktop environment (indexer security-SSL `AccessControlException` on its generated cert, dashboard cascading) — `docker-compose.yml` remains a lab reference. No binary `.evtx` parsing, live agents, streaming correlation worker, IdP/MFA or real geolocation enrichment. Full details: **[docs/LIMITATIONS.md](docs/LIMITATIONS.md)**.

## 11. Screenshots & Demonstration Evidence

| Evidence | Description |
|---|---|
| [evidence/demo-transcript.txt](evidence/demo-transcript.txt) | Real CLI output of the full 5-scenario analyst workflow |
| [evidence/test-results.txt](evidence/test-results.txt) | Exact `python -m pytest -q` output (75 passed, 0 failed) |
| [evidence/api-verification.txt](evidence/api-verification.txt) | Live HTTP status/content verification of dashboard and API (16/16 pass) |
| [evidence/soc_investigation_report.md](evidence/soc_investigation_report.md) | Generated Markdown SOC investigation report |
| [evidence/soc_investigation_report.html](evidence/soc_investigation_report.html) | Generated HTML SOC investigation report |
| [evidence/soc_investigation_report.json](evidence/soc_investigation_report.json) | Generated JSON report snapshot |

## 12. License & Contribution Guidance

MIT License — see [LICENSE](LICENSE). Contributions must remain synthetic-only, tested and documented; see [CONTRIBUTING.md](CONTRIBUTING.md).
