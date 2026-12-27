# Known Limitations & Future Improvements — Mirage SOC Monitoring Lab

## Honest Environment & Execution Limitations

1. **Docker runtime partially verified (2026-12-27):** the `soc-lab-api` image builds and runs (health + dashboard 200, restart-safe — see `evidence/runtime-verification.txt`). The full Wazuh stack does **not** start in this Docker Desktop environment: `wazuh-indexer` exits in security-plugin SSL init (`AccessControlException` reading `/etc/wazuh-indexer/certs/indexer.pem`), reproducibly on fresh volumes, with the dashboard cascading down. Manager + API stay up. All other runtime evidence comes from direct Python 3.11 + SQLite + FastAPI execution.
2. **No external SIEM/EDR integration:** Telemetry is synthetic JSONL / EVTX-style JSON / syslog-like text; there is no live Windows agent, Sysmon driver, Wazuh manager or syslog receiver. Parsers emulate common field names rather than handling binary `.evtx` files.
3. **No real threat intelligence or geolocation DB:** "Impossible travel" uses a synthetic `geo_location` string in local telemetry, not MaxMind/ASN enrichment or real VPN detection.
4. **No scheduled correlation engine:** Detections run at ingestion time over each batch plus recent historical context from SQLite; there is no background scheduler or streaming queue (e.g. Kafka/Celery).
5. **Single-process local auth:** Analyst accounts are stored in the same SQLite database; session signing derives its key from `SOC_LAB_API_TOKEN`. There is no LDAP/OAuth/IdP integration, password rotation, MFA or account lockout.
6. **SQLite concurrency:** Intended for a single local analyst/browser session. Write contention under many concurrent ingest requests is possible; a PostgreSQL/OpenSearch backend would be needed for enterprise scale.
7. **Wazuh images pulled, indexer startup blocked:** `wazuh/*:4.9.2` images pull successfully, but the indexer cannot initialise its security SSL layer in this environment (exact error in `evidence/runtime-verification.txt`). The compose stack remains a lab reference with deliberately minimal credentials/TLS provisioning — not production-hardened.
8. **Screenshots:** a genuine SOC dashboard screenshot captured from the running API container is in `docs/screenshots/soc-dashboard.png`; live HTML rendering is additionally verified by HTTP assertions in `evidence/api-verification.txt`.
9. **Tooling scope:** PyYAML compose validation, pytest security tests, Bandit (`src`) and Ruff are run and recorded (see `evidence/`); no SAST/container-image scan is claimed for this repo (the portfolio's Trivy evidence lives in P04).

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
