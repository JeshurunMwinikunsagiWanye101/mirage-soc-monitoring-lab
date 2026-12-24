"""Command-line interface for the Mirage SOC Monitoring and Detection Lab."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import sys
from pathlib import Path
from typing import Any

from . import auth, ingestion, triage
from .config import load_detection_config, load_settings
from .reports import generate_reports
from .storage import Storage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("soc_lab.cli")


def _context(args: argparse.Namespace) -> tuple[Any, Any, Storage]:
    overrides: dict[str, str] = {}
    if getattr(args, "db", None):
        overrides["SOC_LAB_DB_PATH"] = args.db
    if getattr(args, "config", None):
        overrides["SOC_LAB_CONFIG_PATH"] = args.config
    settings = load_settings(overrides)
    config = load_detection_config(settings.config_path)
    storage = Storage(settings.db_path)
    storage.init_schema()
    storage.bootstrap(settings, config, auth)
    return settings, config, storage


def cmd_init(args: argparse.Namespace) -> int:
    settings, config, storage = _context(args)
    stats = storage.dashboard_stats()
    print("Mirage SOC Lab — initialization complete")
    print(f"  DB path:            {settings.db_path}")
    print(f"  Detection config:   {settings.config_path}")
    print(f"  Synthetic data dir: {settings.data_dir}")
    print(f"  Rules loaded:       {len(config.detections)}")
    print(f"  Scenarios catalog:  {len(config.scenarios)}")
    print(f"  Existing events:    {stats['events']} / alerts: {stats['alerts']}")
    if settings.token_is_ephemeral:
        print("  API token:          ephemeral (set SOC_LAB_API_TOKEN for persistent automation)")
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    settings, config, storage = _context(args)
    try:
        result = ingestion.ingest_file(args.path, settings, storage, config)
    except (ingestion.IngestError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


def _first_alert_by_rule(storage: Storage, rule_id: str) -> dict[str, Any] | None:
    return next((a for a in storage.list_alerts(limit=500) if a["rule_id"] == rule_id), None)


def cmd_demo(args: argparse.Namespace) -> int:
    """Reproducible SOC L1 analyst workflow demonstration on synthetic telemetry."""
    settings, config, storage = _context(args)
    print("=" * 78)
    print("MIRAGE SOC MONITORING & DETECTION LAB — REPRODUCIBLE ANALYST WORKFLOW DEMO")
    print("Identity: Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics |")
    print("          Detection Engineering | DevSecOps | Application Security")
    print("Scope:    Synthetic local lab telemetry ONLY (no real data, credentials or malware)")
    print("=" * 78)
    print(f"Database: {settings.db_path}")
    print(f"Detection config: {settings.config_path} ({len(config.detections)} rules)")
    print()

    total_parsed = total_inserted = total_created = total_updated = 0
    for sc in config.scenarios:
        print(f"--- Scenario: {sc.name} ({sc.title}) [{sc.category}]")
        print(f"    Description: {sc.description}")
        file_stats = []
        for fname in sc.files:
            st = ingestion.ingest_file(fname, settings, storage, config)
            file_stats.append(st)
            print(f"    Ingest {fname}: format={st['format']} parsed={st['parsed']} "
                  f"inserted={st['inserted']} duplicates={st['duplicates']} "
                  f"alerts_created={st['alerts_created']} alerts_updated={st['alerts_updated']} "
                  f"suppressed={st['suppressed']}")
        parsed = sum(s["parsed"] for s in file_stats)
        inserted = sum(s["inserted"] for s in file_stats)
        created = sum(s["alerts_created"] for s in file_stats)
        updated = sum(s["alerts_updated"] for s in file_stats)
        total_parsed += parsed
        total_inserted += inserted
        total_created += created
        total_updated += updated
        fired = sorted({r for s in file_stats for r in s.get("fired_rules", [])})
        print(f"    Rules fired: {', '.join(fired) or 'none'}")
        print(f"    Expected:    {', '.join(sc.expected_rules)}")
        storage.record_scenario_run(sc.name, {"parsed": parsed, "inserted": inserted,
                                              "alerts_created": created, "alerts_updated": updated,
                                              "fired_rules": fired})
    print()
    print(f"Scenario ingestion totals: parsed={total_parsed} inserted={total_inserted} "
          f"alerts_created={total_created} alerts_updated={total_updated}")
    print()

    # Idempotency check: re-ingest one file and verify no duplicate inserts or duplicate alerts.
    repeat = ingestion.ingest_file(config.scenarios[0].files[0], settings, storage, config)
    print(f"Idempotency re-ingest ({config.scenarios[0].files[0]}): "
          f"parsed={repeat['parsed']} inserted={repeat['inserted']} "
          f"duplicates={repeat['duplicates']} alerts_created={repeat['alerts_created']} "
          f"alerts_updated={repeat['alerts_updated']}")
    print()

    alerts = storage.list_alerts(limit=500)
    print(f"ALERT QUEUE ({len(alerts)} alerts, sorted by severity):")
    for a in alerts:
        print(f"  #{a['id']:>3} {a['severity']:<8} {a['status']:<14} {a['rule_id']:<15} "
              f"{a['mitre_technique']:<10} hits={a['hit_count']:<2} {a['title']}")
    print()

    # ------------------------------------------------------ SOC L1 triage workflow
    print("--- SOC L1 TRIAGE WORKFLOW")
    triage_plan = [
        ("RULE-AUTH-001", "IN_REVIEW", "Analyst L1 (Mirage)",
         "Verified 5 failed logons for svc_reports from 198.51.100.23 within 9 minutes; "
         "correlated with sshd failures. Escalating credential access attempt.",
         "evidence/soc_investigation_report.md"),
        ("RULE-END-002", "ESCALATED", "Analyst L1 (Mirage)",
         "Sysmon 13 registry Run key write to HKCU\\...\\Run\\UpdateAgent confirmed on DC-LAB-01; "
         "persistence indicator. Escalated to L2 for containment review.",
         "evidence/soc_investigation_report.md"),
        ("RULE-END-001", "IN_REVIEW", "Analyst L1 (Mirage)",
         "Encoded PowerShell command line observed via Sysmon 1 and Security 4688 on dev-ws-07. "
         "Reviewed process tree and parent; elevated to L2.",
         "evidence/soc_investigation_report.md"),
        ("RULE-NET-001", "FALSE_POSITIVE", "Analyst L1 (Mirage)",
         "Outbound connection to 10.10.0.10 on 8443 matched lab telemetry allowlist candidate; "
         "confirmed sanctioned internal lab service, classified false positive.",
         "evidence/soc_investigation_report.md"),
    ]
    touched_ids: list[int] = []
    for rule_id, status, actor, note, link in triage_plan:
        alert = _first_alert_by_rule(storage, rule_id)
        if alert is None:
            print(f"  SKIP {rule_id}: no alert generated")
            continue
        aid = int(alert["id"])
        try:
            triage.transition_alert(storage, aid, "IN_REVIEW", actor,
                                    note="Initial triage started for " + rule_id)
            triage.assign_alert(storage, aid, "Analyst L1 (Mirage)", actor)
            triage.add_investigation_note(storage, aid, actor, note, link)
            if status != "IN_REVIEW":
                triage.transition_alert(storage, aid, status, actor, note=note, is_admin=True)
            if status == "ESCALATED":
                triage.transition_alert(storage, aid, "CLOSED", "SOC Lead (Mirage)",
                                        note="L2 reviewed evidence; synthetic lab incident contained and closed.",
                                        is_admin=True)
            touched_ids.append(aid)
            current = storage.get_alert(aid) or {}
            print(f"  Alert #{aid} ({rule_id}) -> {current.get('status')} | "
                  f"assigned={current.get('assigned_to')} | notes={len(storage.get_notes(aid))}")
        except triage.TriageError as exc:
            print(f"  WARNING triage {rule_id}: {exc}")
    print()

    # ------------------------------------------------------ incident documentation
    print("--- INCIDENT DOCUMENTATION")
    primary = _first_alert_by_rule(storage, "RULE-END-002")
    if primary:
        inc = triage.create_incident_from_alerts(
            storage,
            title="INC: Synthetic registry Run-key persistence on DC-LAB-01",
            summary="Controlled synthetic telemetry showed Sysmon 13 registry Run key modification "
                    "and subsequent service/audit changes on DC-LAB-01. Correlated with suspicious "
                    "PowerShell execution and outbound beacon telemetry in the lab dataset.",
            impact="Synthetic lab domain controller flagged for persistence-like activity; no real systems affected.",
            containment="Lab endpoint isolated in scenario narrative; alert escalated to L2 and closed after review.",
            alert_ids=touched_ids[:6],
            lead_name="Analyst L1 (Mirage)",
        )
        print(f"  Created INC-{int(inc['id']):03d} '{inc['title']}' severity={inc['severity']} "
              f"linked_alerts={inc['linked_alerts']} mitre={inc['mitre_techniques']}")
    else:
        print("  No primary persistence alert found; skipping incident creation")
    print()

    # ------------------------------------------------------ reports
    print("--- INVESTIGATION REPORT GENERATION (from live SQLite data)")
    paths = generate_reports(storage, config, settings.report_dir)
    for key, path in paths.items():
        print(f"  {key:<9}: {path} ({path.stat().st_size} bytes)")
    print()

    # ------------------------------------------------------ MITRE coverage & final stats
    coverage = storage.mitre_coverage(config)
    observed = [c for c in coverage if c["observed"]]
    print(f"--- MITRE ATT&CK COVERAGE: {len(observed)}/{len(coverage)} mapped techniques observed")
    for c in observed:
        print(f"  {c['technique']:<10} {c['name']:<52} alerts={c['alert_count']} hits={c['total_hits']}")
    print()
    stats = storage.dashboard_stats()
    print("--- FINAL LAB STATE")
    print(f"  Normalized events: {stats['events']} | Raw records: {stats['raw_events']}")
    print(f"  Alerts: {stats['alerts']} | Open: {stats['open_alerts']} | "
          f"Escalated: {stats['escalated']} | Closed/FP: {stats['closed']}")
    print(f"  Severity: {stats['severity_breakdown']}")
    print(f"  Triage notes: {stats['notes']} | Incidents: {stats['incidents']} | "
          f"Scenario runs: {stats['scenario_runs']}")
    print("=" * 78)
    print("DEMO COMPLETE — all telemetry was synthetic and locally generated")
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    _, _, storage = _context(args)
    try:
        alert = triage.transition_alert(storage, args.alert_id, args.status, args.actor,
                                        note=args.note, is_admin=args.as_admin)
    except triage.TriageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(alert, indent=2))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    settings, config, storage = _context(args)
    paths = generate_reports(storage, config, settings.report_dir, incident_id=args.incident)
    for key, path in paths.items():
        print(f"{key}: {path}")
    return 0


def cmd_users(args: argparse.Namespace) -> int:
    _, _, storage = _context(args)
    username = args.username.strip()
    role = args.role.lower()
    if role not in {"analyst", "admin"} or not 3 <= len(username) <= 64:
        print("ERROR: username >=3 chars; role must be analyst or admin", file=sys.stderr)
        return 2
    if storage.get_analyst(username):
        print("ERROR: username already exists", file=sys.stderr)
        return 2
    password = getpass.getpass("New local lab password (>=8 chars): ")
    try:
        pw_hash, salt = auth.hash_password(password)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    analyst_id = storage.create_analyst(username, args.display_name or username, role,
                                        pw_hash, salt, "cli")
    print(f"Created local analyst id={analyst_id} username={username} role={role}")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    _, _, storage = _context(args)
    print(json.dumps(storage.dashboard_stats(), indent=2))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    settings, _, _ = _context(args)
    print(f"Starting Mirage SOC Lab UI on http://{settings.host}:{settings.port}")
    from .api import create_app
    uvicorn.run(create_app(settings), host=args.host or settings.host, port=args.port or settings.port,
                log_level=settings.log_level.lower())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc_lab", description="Mirage SOC Monitoring & Detection Lab CLI")
    parser.add_argument("--db", help="Override SQLite database path")
    parser.add_argument("--config", help="Override detection YAML path")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Initialize SQLite schema and bootstrap").set_defaults(func=cmd_init)
    p_ing = sub.add_parser("ingest", help="Ingest one synthetic log file")
    p_ing.add_argument("path", help="Filename inside data/synthetic_logs or absolute path inside project")
    p_ing.set_defaults(func=cmd_ingest)
    sub.add_parser("demo", help="Run full reproducible SOC analyst workflow").set_defaults(func=cmd_demo)
    p_tri = sub.add_parser("triage", help="Transition an alert status")
    p_tri.add_argument("alert_id", type=int)
    p_tri.add_argument("status", choices=["NEW", "IN_REVIEW", "ESCALATED", "FALSE_POSITIVE", "CLOSED"])
    p_tri.add_argument("--note", default="", help="Justification note")
    p_tri.add_argument("--actor", default="Local Operator")
    p_tri.add_argument("--as-admin", action="store_true", help="Allow admin-only transitions (e.g. reopen CLOSED)")
    p_tri.set_defaults(func=cmd_triage)
    p_rep = sub.add_parser("report", help="Generate Markdown/HTML/JSON investigation reports")
    p_rep.add_argument("--incident", type=int, help="Limit report to one incident ID")
    p_rep.set_defaults(func=cmd_report)
    p_usr = sub.add_parser("users", help="Create a local PBKDF2 analyst account (interactive password)")
    p_usr.add_argument("username")
    p_usr.add_argument("role", choices=["analyst", "admin"])
    p_usr.add_argument("--display-name", default="")
    p_usr.set_defaults(func=cmd_users)
    sub.add_parser("stats", help="Print live dashboard statistics as JSON").set_defaults(func=cmd_stats)
    p_srv = sub.add_parser("serve", help="Run the FastAPI dashboard locally")
    p_srv.add_argument("--host", default="")
    p_srv.add_argument("--port", type=int, default=0)
    p_srv.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
