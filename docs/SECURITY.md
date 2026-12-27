# Security & Authorized Use — Mirage SOC Monitoring Lab

**Identity:** Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security

## Authorized-Use Statement

This repository is an **educational, local-only SOC lab**. Every event, hostname, account, IP address and log line under `data/synthetic_logs/` is fabricated synthetic telemetry. Documentation-range IPs (`198.51.100.0/24`, `203.0.113.0/24`) and private lab ranges (`10.10.0.0/24`) are used. There are:

- **No real credentials** (passwords are never present in telemetry; local analyst accounts use PBKDF2 hashes and lab-only placeholder values in `.env.example`).
- **No real customer, banking or production data.**
- **No malware, exploit code, credential harvesting, unauthorized scanning or persistence/evasion tooling.** Registry Run keys, services and encoded PowerShell strings appear only as inert text in synthetic logs to illustrate detection of such indicators.

Use this software only on systems you own or are explicitly authorized to operate.

## Threat Model & Controls

| Threat / attack surface | Control implemented |
|---|---|
| SQL injection via API filters (`status`, `severity`, `search`, `mitre`) | 100% parameterized `sqlite3` queries; no string interpolation of user values into SQL (tested in `tests/test_validation_security.py`). |
| Path traversal via file ingest | `SAFE_FILENAME` allowlist plus `Path.resolve()` containment under `SOC_LAB_DATA_DIR`; both CLI and API reject `../` (tested). |
| Oversized / malformed telemetry DoS | `SOC_LAB_MAX_INGEST_BYTES` file cap, 16 KiB line cap, 20,000 line cap, 2,000-record API batch cap; structured `IngestError` with generic 400 responses. |
| Stored XSS via attacker-controlled log fields or triage notes | Jinja2 autoescaping in all templates; `html.escape` in report HTML renderer; evidence-link allowlist (`evidence/`, `http(s)://`, `#`); tested with `<script>` payloads. |
| Unauthorized API mutation | Bearer token verified with `hmac.compare_digest` OR HMAC-signed session cookie; 401 on missing/invalid credentials. |
| Analyst privilege escalation | RBAC requires `admin` for ingestion, scenario execution and analyst management; 403 for `analyst` role (tested). |
| CSRF on cookie-authenticated mutations | `SameSite=Lax` cookies, `Origin` check on login, `X-CSRF-Token` double-submit header bound to the signed session claim; token-authenticated requests exempt. |
| Weak password storage | PBKDF2-HMAC-SHA256, 210,000 iterations, random 16-byte salt, constant-time verification; passwords only accepted interactively or via local env bootstrap. |
| Secret leakage | No hardcoded secrets in source; `.env` ignored by git; ephemeral random token generated if `SOC_LAB_API_TOKEN` is unset; logs contain no tokens or passwords. |
| Stack-trace disclosure | Domain `ValueError`/`IngestError`/`TriageError` handlers return concise JSON error messages; no debug tracebacks in user-facing responses. |

## Logging & Audit Integrity

`audit_log` is append-only from the application layer (no UPDATE/DELETE routes exist) and records scenario runs, ingestion actions, status transitions, assignments, notes, incident creation and analyst creation. Reports include the most recent 25 audit entries.

## Operational Security Notes

- Bind to `127.0.0.1` for local lab use (`SOC_LAB_HOST`). Do not expose this lab directly to the internet.
- Rotate `SOC_LAB_API_TOKEN` and bootstrap credentials if you ever copy `.env` to another machine; never commit `.env`.
- The `docker-compose.yml` stack is a static reference authored for enterprise architecture discussion; it has **not** been deployed, scanned or hardened in a running container environment because the Docker daemon was unavailable. Do not treat it as a production-ready deployment.

## Post-audit compose hardening (SEC-05)

The reference docker-compose.yml is scoped for the single-node lab: the indexer port is not published and host ports bind to 127.0.0.1 only. Runtime-verified 2026-12-27 (`evidence/runtime-verification.txt`): the indexer security plugin must stay enabled for entrypoint cert provisioning (env-disable crashes init); it then fails reading its generated `indexer.pem` (`AccessControlException`) in this Docker Desktop environment — reproduced on fresh volumes. Treat the stack as a lab reference, not a production configuration; rotate the lab-only admin password before any shared use.

