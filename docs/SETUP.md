# Setup & Reproduction Guide — Mirage SOC Monitoring Lab

**Verified environment:** Windows 11 / PowerShell, Python 3.11.9, `pytest` 9.2.0, `fastapi` 0.168.4, `uvicorn` 0.58.0, `jinja2` 3.1.6, `httpx` 0.29.0, `PyYAML` 6.x, `requests` 2.x.

All commands below are run from the repository root (`mirage-soc-monitoring-lab`).

## 1. Install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Required packages are pinned by lower/upper bounds in `requirements.txt`. No Docker daemon, external database, web server or cloud account is required for local operation.

## 2. Configure environment

```powershell
Copy-Item .env.example .env
```

Edit `.env` for local lab-only values:
- `SOC_LAB_DB_PATH` — SQLite file (default `data/soc_lab.db`)
- `SOC_LAB_CONFIG_PATH` — detection rules YAML (default `config/detections.yaml`)
- `SOC_LAB_DATA_DIR` — synthetic log directory (default `data/synthetic_logs`)
- `SOC_LAB_REPORT_DIR` — generated report destination (default `evidence`)
- `SOC_LAB_API_TOKEN` — bearer token for mutating API automation. If unset or still a placeholder, an ephemeral random token is generated per process (printed once to stderr) and never persisted.
- `SOC_LAB_ADMIN_USERNAME` / `SOC_LAB_ADMIN_PASSWORD` — optional bootstrap local admin account created on `init` when both are set. **Use only synthetic lab values; never real credentials.**
- `SOC_LAB_MAX_INGEST_BYTES` — per-file ingest cap (default 2 MiB)
- `SOC_LAB_HOST`, `SOC_LAB_PORT`, `SOC_LAB_LOG_LEVEL`

To create additional local analyst accounts interactively (PBKDF2 hashed, no password on command line):

```powershell
$env:PYTHONPATH="src"
python -m soc_lab.cli users l1_analyst analyst --display-name "Analyst L1"
```

## 3. Initialize and run the reproducible demo

```powershell
$env:PYTHONPATH="src"
python -m soc_lab.cli init
python -m soc_lab.cli demo
# or: python scripts/run_demo.py
```

`demo` ingests all 5 synthetic scenarios (Windows Sysmon/Security, Linux syslog, application JSONL), runs all 12 detection rules, demonstrates idempotent re-ingestion, exercises the SOC L1 triage state machine, creates an incident, and writes Markdown/HTML/JSON reports under `evidence/`. The real output is saved in `evidence/demo-transcript.txt`.

To ingest a single synthetic file:

```powershell
python -m soc_lab.cli ingest repeated_failed_auth.jsonl
```

## 4. Run the dashboard/API locally

```powershell
$env:PYTHONPATH="src"
python -m soc_lab.cli serve --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765/` for the live SQLite-backed dashboard:
- `/` — KPIs, severity breakdown, priority queue, top rules, scenario runs
- `/alerts` — filterable queue (`?status=NEW&severity=HIGH&mitre=T1110&q=...`)
- `/alerts/{id}` — triage detail page with evidence, notes, assignment and incident creation (sign in via `/login` to unlock controls)
- `/mitre` — MITRE ATT&CK coverage matrix
- `/scenarios`, `/incidents`, `/events` — catalog, incident documentation and normalized event explorer
- `/docs` — OpenAPI interactive docs
- `/api/reports/md`, `/api/reports/html`, `/api/reports/json` — live exports

Verifying HTTP rendering with `requests` (as recorded in `evidence/api-verification.txt`):

```powershell
python scripts/verify_api.py
```

## 5. Authenticated API examples

```powershell
$token = $env:SOC_LAB_API_TOKEN
$h = @{ Authorization = "Bearer $token" }

# Run a scenario (admin token required)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8765/api/scenarios/repeated_failed_auth/run" -Headers $h

# Triage an alert (analyst/admin; session requests require X-CSRF-Token from soc_csrf cookie)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8765/api/alerts/1/triage" -Headers $h `
  -ContentType "application/json" -Body '{"status":"IN_REVIEW","note":"Reviewed synthetic brute force"}'
```

Session login (`POST /login` form) sets an HMAC-signed `soc_session` cookie (HttpOnly, SameSite=Lax) plus a readable `soc_csrf` cookie; JS mutating calls send `X-CSRF-Token`. RBAC: `analyst` may triage, add notes/assign and document incidents; `admin` additionally may ingest telemetry, run scenarios and create analysts.

## 6. Run tests

```powershell
$env:PYTHONPATH="src"
python -m pytest -q
```

Exact recorded execution is in `evidence/test-results.txt`.

## 7. Docker Compose reference (NOT executed locally)

`docker-compose.yml` and `Dockerfile` provide an enterprise-style lab orchestration reference (Wazuh indexer/manager/dashboard + `soc-lab-api`). Statically validate the YAML without a daemon:

```powershell
python scripts/validate_compose.py
```

The Docker daemon was **not running** in the build environment (`npipe:////./pipe/dockerDesktopLinuxEngine` unavailable); no images were built and no containers were started. See `docs/LIMITATIONS.md`.
