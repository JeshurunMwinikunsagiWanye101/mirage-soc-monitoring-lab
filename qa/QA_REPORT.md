# QA & Security Review — Mirage SOC Monitoring and Detection Lab (P01)

**Reviewer:** Portfolio Director (main session) performing the QA checklist directly.
**Delegation limitation:** An independent QA subagent was launched but the platform returned “Free usage limit reached” before it could run. This review is therefore **not independent-subagent QA**; it is a separate verification pass performed after the builder finished, with builder claims re-executed rather than accepted. This limitation is recorded in the programme master report.
**Date:** 2026-12-25
**Target:** `mirage-soc-monitoring-lab`

## Commands executed by reviewer

| Check | Command | Result |
|---|---|---|
| Tests (initial) | `python -m pytest -q` | FAIL at collection: pytest picked up UTF-16 `evidence/test-results.txt` and errored |
| Tests (after fix) | `python -m pytest -q` | **75 passed, 0 failed** (exit 0), saved in `evidence/test-results.txt` |
| Lint (initial) | `ruff check src tests` | 41 errors (exit 1) |
| Lint (after fix) | `ruff check src tests` | **All checks passed** (exit 0), saved in `evidence/lint-results.txt` |
| Bandit (initial) | `bandit -r src -q` | 1 × B608 Medium at `storage.py` (`IN (...)` f-string) |
| Bandit (after review) | `bandit -r src -q` | exit 0; single B608 suppressed with inline justification (only generated `?` placeholders are interpolated; all values are bound parameters) |
| Demo (initial, 2nd run) | `python -m soc_lab.cli demo` (twice) | **CRASH** on re-run: `KeyError: 'suppressed'` in `cli.py:93` because `ingest_text` omitted detection stats on duplicate-only ingest |
| Demo (after fix) | fresh DB → `demo`, then `demo` again | Both exit 0; second run idempotent (36 events, 18 alerts unchanged). Transcript in `evidence/demo-transcript.txt` |
| Live HTTP | `scripts/verify_api.py` against local Uvicorn on 127.0.0.1:8765 | **16 passed, 0 failed** (exit 0), saved in `evidence/api-verification.txt` |
| Compose | `python scripts/validate_compose.py` | Statically valid; 4 services. Docker daemon not running — containers NOT built/started (documented honestly) |
| Secrets | `git grep --cached` for token/key/private-key patterns (excluding evidence/`.env.example`) | No matches |
| Git | `git status`, `git log --oneline` | Meaningful history; tree clean after fix commit |

## Findings

### F-01 — HIGH — Demo crashed on re-run (fixed)
- `src/soc_lab/cli.py:93` read `st["suppressed"]`, but `ingestion.ingest_text` only merged detection stats when new events were inserted. Re-running the documented demo (the idempotency scenario) crashed.
- **Fix:** `ingest_text` now always returns `alerts_created`, `alerts_updated`, `suppressed`, and `fired_rules` (defaulting to 0/`[]`). Regression assertions added to `test_idempotent_ingestion`.

### F-02 — MEDIUM — Bare pytest run collected evidence files (fixed)
- No `pytest.ini` existed, so `python -m pytest -q` from the root collected `evidence/test-results.txt` (UTF-16 with BOM) and failed collection.
- **Fix:** added `pytest.ini` with `testpaths = tests`; converted the two UTF-16 evidence files to UTF-8.

### F-03 — MEDIUM — Lint gate failing (fixed)
- 41 ruff errors across `src/` and `tests/` (unused imports, implicit string concatenation, perf/simplify suggestions).
- **Fix:** safe auto-fixes plus reviewed unsafe fixes; final `ruff check src tests` is clean and all 75 tests still pass.

### F-04 — LOW — Bandit B608 on parameterized placeholder construction (accepted, justified)
- `storage.get_events_by_uids` builds `IN (?, ?, …)` via an f-string. Review confirmed only internally generated `?` placeholders are interpolated and every value is passed as a bound parameter, so it is not injectable.
- **Fix:** single-line `# nosec B608` with explanatory comment; bandit exits 0.

## Gate decisions

| Gate | Decision | Evidence |
|---|---|---|
| G1 Requirements | PASS | `docs/DESIGN.md`, `docs/ARCHITECTURE.md` written before code |
| G2 Implementation | PASS | Real FastAPI/SQLite app; 12 detection rules; 5 scenarios; triage workflow; reports |
| G3 Testing | PASS | 75 passed, executed by reviewer; `evidence/test-results.txt` |
| G4 Security review | PASS (with F-04 note) | Auth enforced (401 unauthenticated mutation verified live); bandit clean after justified suppression |
| G5 Documentation | PASS | README/docs complete; SETUP verified by reviewer commands |
| G6 Independent QA | CONDITIONAL | Performed by Director after builder; independent subagent unavailable (platform limit) — disclosed, not concealed |
| G7 Publication readiness | PASS (pending final master verification) | Clean tree after fix commit; no secrets |

## Decision

**CONDITIONAL PASS** — all functional, security, test, and documentation gates pass on re-execution; the only condition is the disclosed delegation limitation on G6. No CRITICAL or open HIGH findings remain.

## Addendum — Post-audit remediation (2026-12-27)

- SEC-03: fixed all 3 Ruff findings in scripts/ (unused imports/noqa); ruff now clean over src tests scripts.
- SEC-05: docker-compose.yml — documented why plugins.security.disabled=true exists (zero-config single-node lab only), bound published dashboard/API ports to 127.0.0.1, indexer port remains unpublished. Compose still statically valid; Python lab path unchanged (75 tests pass).
- Verification: pytest 75 passed; ruff clean (src tests scripts); bandit -r src clean; validate_compose OK. Docker runtime remains NOT VERIFIED (daemon unavailable) as originally disclosed.

