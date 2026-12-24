# Known Limitations & Future Improvements — Mirage SOC Monitoring Lab

## Honest Environment & Execution Limitations

1. **Docker daemon not running:** Docker CLI is installed, but the Linux engine named pipe was unavailable in the build environment. `Dockerfile` and `docker-compose.yml` (Wazuh/Elasticsearch/OpenSearch-style reference stack) were authored and **statically validated** with `python scripts/validate_compose.py`; **no container images were built and no containers were executed locally**. All runtime evidence comes from direct Python 3.11 + SQLite + FastAPI execution on Windows.
2. **No external SIEM/EDR integration:** Telemetry is synthetic JSONL / EVTX-style JSON / syslog-like text; there is no live Windows agent, Sysmon driver, Wazuh manager or syslog receiver. Parsers emulate common field names rather than handling binary `.evtx` files.
3. **No real threat intelligence or geolocation DB:** "Impossible travel" uses a synthetic `geo_location` string in local telemetry, not MaxMind/ASN enrichment or real VPN detection.
4. **No scheduled correlation engine:** Detections run at ingestion time over each batch plus recent historical context from SQLite; there is no background scheduler or streaming queue (e.g. Kafka/Celery).
5. **Single-process local auth:** Analyst accounts are stored in the same SQLite database; session signing derives its key from `SOC_LAB_API_TOKEN`. There is no LDAP/OAuth/IdP integration, password rotation, MFA or account lockout.
6. **SQLite concurrency:** Intended for a single local analyst/browser session. Write contention under many concurrent ingest requests is possible; a PostgreSQL/OpenSearch backend would be needed for enterprise scale.
7. **Static Docker reference images:** `wazuh/*` image tags are written as architecture reference values and have not been pulled or verified; credentials and TLS in the compose stack are deliberately minimal and not production-hardened.
8. **No screenshots:** No genuine UI screenshot was captured; live HTML rendering is verified by HTTP status and content assertions recorded in `evidence/api-verification.txt`. Screenshots are intentionally omitted rather than fabricated.
9. **No `gh`, `trivy`, `bandit` or `ruff`:** These tools were not preinstalled; static checks performed here are PyYAML validation, pytest security tests, and manual secret grep. No SAST/container-image scan results are claimed.

## Functional Limitations

- Deduplication groups alerts by rule + group values + time bucket (`dedup_window_seconds`); a high-volume burst may be represented as one alert with an incremented `hit_count` rather than one row per event (intentional SOC L1 queue design).
- Severity escalation applies at most one level increase per alert (privileged account, critical asset or sustained hits); the cap prevents every event being classified CRITICAL but is simpler than a full risk-scoring model.
- Detection rules are single-host/local-time-window correlations; multi-stage attack chains across days or multiple tenants are not modeled.
- Reports are generated on demand; there is no PDF export or email notification integration.

## Future Improvements

- Add a background worker + queue for continuous correlation and scheduled rule re-evaluation.
- Support binary EVTX parsing via `python-evtx` and native BSD/Linux audit log formats.
- Add Sigma rule import/export and unit-test coverage for rule conversions.
- Add MFA, IdP (OIDC) login, per-role audit export and secure session key storage.
- Replace SQLite with PostgreSQL + OpenSearch behind the same repository interface for multi-analyst deployments.
- Implement evidence file attachment hashing (SHA-256 manifest) and chain-of-custody export for digital forensics workflows.
- Add Wazuh agent simulation and validated, hardened compose deployment once a Docker daemon is available.
