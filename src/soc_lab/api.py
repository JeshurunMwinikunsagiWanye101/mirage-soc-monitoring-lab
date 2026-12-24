"""FastAPI application: JSON API and live server-rendered SOC analyst dashboard."""

from __future__ import annotations

import hashlib
import hmac
import logging
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from . import auth, ingestion, triage
from .config import DetectionConfig, Settings, load_detection_config, load_settings
from .models import utc_now
from .reports import generate_reports
from .storage import Storage

logger = logging.getLogger("soc_lab.api")
TEMPLATES_DIR = Path(__file__).with_name("templates")


def create_app(settings: Settings | None = None, config: DetectionConfig | None = None,
               storage: Storage | None = None) -> FastAPI:
    settings = settings or load_settings()
    config = config or load_detection_config(settings.config_path)
    storage = storage or Storage(settings.db_path)
    storage.init_schema()
    storage.bootstrap(settings, config, auth)

    app = FastAPI(title="Mirage SOC Monitoring Lab", version="1.0.0", docs_url="/docs", redoc_url=None)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    app.state.settings = settings
    app.state.config = config
    app.state.storage = storage

    # -------------------------------------------------------------- helpers

    def principal_of(request: Request) -> auth.Principal | None:
        authorization = request.headers.get("authorization", "")
        if authorization:
            if auth.verify_bearer(authorization, settings):
                return auth.Principal("api_token", "API Automation", "admin", "token")
            return None
        token = request.cookies.get(auth.COOKIE_NAME, "")
        return auth.verify_session(token, settings)

    def csrf_ok(request: Request, principal: auth.Principal) -> bool:
        if principal.via == "token":
            return True
        expected = request.cookies.get(auth.CSRF_COOKIE_NAME, "")
        supplied = request.headers.get(auth.CSRF_HEADER, "")
        return bool(expected) and bool(supplied) and hmac.compare_digest(expected, supplied)

    def require(request: Request, admin: bool = False) -> auth.Principal:
        principal = principal_of(request)
        if principal is None:
            raise HTTPException(status_code=401, detail="Authentication required (Bearer token or session)")
        if not csrf_ok(request, principal):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")
        if admin and not principal.is_admin:
            raise HTTPException(status_code=403, detail="Administrator role required")
        return principal

    def base_context(request: Request, **extra: Any) -> dict[str, Any]:
        principal = principal_of(request)
        return {
            "request": request,
            "principal": principal,
            "csrf_token": request.cookies.get(auth.CSRF_COOKIE_NAME, ""),
            "identity": "Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security",
            **extra,
        }

    @app.exception_handler(ingestion.IngestError)
    @app.exception_handler(triage.TriageError)
    async def domain_error_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.warning("Rejected input: %s", exc)
        return JSONResponse(status_code=400, content={"error": str(exc)})

    @app.exception_handler(ValueError)
    async def value_error_handler(request: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": "Invalid request input"})

    # -------------------------------------------------------------- read API

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        return {"status": "ok", "service": "mirage-soc-monitoring-lab", "time": utc_now(),
                "events": storage.count_events(), "alerts": len(storage.list_alerts())}

    @app.get("/api/stats")
    def api_stats() -> dict[str, Any]:
        return storage.dashboard_stats()

    @app.get("/api/events")
    def api_events(limit: int = 100, offset: int = 0, search: str = "") -> dict[str, Any]:
        return {"events": storage.list_events(limit=limit, offset=offset, search=search),
                "total": storage.count_events()}

    @app.get("/api/alerts")
    def api_alerts(status: str | None = None, severity: str | None = None,
                   rule_id: str | None = None, mitre: str | None = None,
                   search: str | None = None, limit: int = 200) -> dict[str, Any]:
        alerts = storage.list_alerts(status=status, severity=severity, rule_id=rule_id,
                                     mitre_technique=mitre, search=search, limit=limit)
        return {"count": len(alerts), "alerts": alerts}

    @app.get("/api/alerts/{alert_id}")
    def api_alert(alert_id: int) -> dict[str, Any]:
        alert = storage.get_alert(alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        import json
        try:
            uids = json.loads(alert["evidence_json"] or "[]")
        except json.JSONDecodeError:
            uids = []
        return {"alert": alert, "notes": storage.get_notes(alert_id),
                "evidence_events": storage.get_events_by_uids(uids if isinstance(uids, list) else []),
                "mitre": config.technique_info(alert["mitre_technique"])}

    @app.get("/api/mitre")
    def api_mitre() -> dict[str, Any]:
        return {"coverage": storage.mitre_coverage(config)}

    @app.get("/api/scenarios")
    def api_scenarios() -> dict[str, Any]:
        return {"scenarios": storage.list_scenarios()}

    @app.get("/api/incidents")
    def api_incidents() -> dict[str, Any]:
        return {"incidents": storage.list_incidents()}

    @app.get("/api/audit")
    def api_audit(limit: int = 100) -> dict[str, Any]:
        return {"entries": storage.list_audit(limit=limit)}

    @app.get("/api/config")
    def api_config() -> dict[str, Any]:
        return {"version": config.version, "detection_rules": [r.as_dict() for r in config.detections],
                "allowlists": config.allowlists, "mitre_attack": config.mitre_attack,
                "settings": config.settings}

    @app.get("/api/reports/{fmt}")
    def api_report(fmt: str) -> Response:
        fmt = fmt.lower()
        if fmt not in {"md", "markdown", "html", "json"}:
            raise HTTPException(status_code=400, detail="Report format must be md, html or json")
        data = __import__("soc_lab.reports", fromlist=["build_report_data"]).build_report_data(storage, config)
        if fmt in {"md", "markdown"}:
            from .reports import render_markdown
            return Response(render_markdown(data), media_type="text/markdown")
        if fmt == "html":
            from .reports import render_html
            return HTMLResponse(render_html(data))
        from .reports import render_json
        return Response(render_json(data), media_type="application/json")

    # -------------------------------------------------------------- mutating API

    @app.post("/api/ingest")
    async def api_ingest(request: Request) -> dict[str, Any]:
        principal = require(request, admin=True)
        body = await request.json()
        if isinstance(body, dict):
            source = str(body.get("source", "api_upload.jsonl"))
            records = body.get("records")
        elif isinstance(body, list):
            source = "api_upload.jsonl"
            records = body
        else:
            raise ingestion.IngestError("Expected JSON object with records or a JSON list")
        stats = ingestion.ingest_records(records, source, storage, config)
        storage.log_action(principal.username, "api_ingest", "source", source, stats)
        return stats

    @app.post("/api/ingest/file")
    async def api_ingest_file(request: Request) -> dict[str, Any]:
        principal = require(request, admin=True)
        body = await request.json()
        filename = body.get("file") if isinstance(body, dict) else None
        if not isinstance(filename, str) or not filename:
            raise ingestion.IngestError("Missing 'file' field")
        stats = ingestion.ingest_file(filename, settings, storage, config)
        storage.log_action(principal.username, "api_ingest_file", "source", filename, stats)
        return stats

    @app.post("/api/scenarios/{name}/run")
    def api_run_scenario(name: str, request: Request) -> dict[str, Any]:
        principal = require(request, admin=True)
        spec = config.scenario_by_name(name)
        if spec is None:
            raise HTTPException(status_code=404, detail="Scenario not found")
        files_stats = [ingestion.ingest_file(f, settings, storage, config) for f in spec.files]
        aggregated = {
            "scenario": name,
            "title": spec.title,
            "parsed": sum(s["parsed"] for s in files_stats),
            "inserted": sum(s["inserted"] for s in files_stats),
            "duplicates": sum(s["duplicates"] for s in files_stats),
            "alerts_created": sum(s["alerts_created"] for s in files_stats),
            "alerts_updated": sum(s["alerts_updated"] for s in files_stats),
            "fired_rules": sorted({r for s in files_stats for r in s.get("fired_rules", [])}),
            "expected_rules": list(spec.expected_rules),
            "files": files_stats,
        }
        storage.record_scenario_run(name, aggregated)
        storage.log_action(principal.username, "scenario_run", "scenario", name, aggregated)
        return aggregated

    @app.post("/api/alerts/{alert_id}/triage")
    async def api_triage(alert_id: int, request: Request) -> dict[str, Any]:
        principal = require(request, admin=False)
        body = await request.json()
        if not isinstance(body, dict) or "status" not in body:
            raise triage.TriageError("Expected JSON object with 'status'")
        alert = triage.transition_alert(
            storage, alert_id, str(body["status"]), principal.display_name,
            note=str(body.get("note", "")), is_admin=principal.is_admin,
        )
        if body.get("assignee"):
            alert = triage.assign_alert(storage, alert_id, str(body["assignee"]), principal.display_name)
        return {"alert": alert}

    @app.post("/api/alerts/{alert_id}/notes")
    async def api_note(alert_id: int, request: Request) -> dict[str, Any]:
        principal = require(request, admin=False)
        body = await request.json()
        if not isinstance(body, dict):
            raise triage.TriageError("Expected JSON object")
        note_id = triage.add_investigation_note(
            storage, alert_id, principal.display_name, str(body.get("note", "")),
            evidence_link=str(body.get("evidence_link", "")),
        )
        return {"id": note_id, "notes": storage.get_notes(alert_id)}

    @app.post("/api/alerts/{alert_id}/assign")
    async def api_assign(alert_id: int, request: Request) -> dict[str, Any]:
        principal = require(request, admin=False)
        body = await request.json()
        assignee = str(body.get("assignee", "")) if isinstance(body, dict) else ""
        return {"alert": triage.assign_alert(storage, alert_id, assignee, principal.display_name)}

    @app.post("/api/incidents")
    async def api_incident(request: Request) -> dict[str, Any]:
        principal = require(request, admin=False)
        body = await request.json()
        if not isinstance(body, dict):
            raise triage.TriageError("Expected JSON object")
        ids = body.get("alert_ids", [])
        if not isinstance(ids, list):
            raise triage.TriageError("alert_ids must be a list")
        incident = triage.create_incident_from_alerts(
            storage, str(body.get("title", "")), str(body.get("summary", "")),
            str(body.get("impact", "")), str(body.get("containment", "")),
            [int(x) for x in ids], principal.display_name,
        )
        return {"incident": incident}

    @app.post("/api/analysts")
    async def api_create_analyst(request: Request) -> dict[str, Any]:
        principal = require(request, admin=True)
        body = await request.json()
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Expected JSON object")
        username = str(body.get("username", "")).strip()
        role = str(body.get("role", "analyst")).strip().lower()
        password = str(body.get("password", ""))
        if not 3 <= len(username) <= 64 or role not in {"analyst", "admin"}:
            raise HTTPException(status_code=400, detail="Invalid username or role")
        if storage.get_analyst(username):
            raise HTTPException(status_code=409, detail="Username already exists")
        pw_hash, salt = auth.hash_password(password)
        analyst_id = storage.create_analyst(username, str(body.get("display_name", username)), role,
                                            pw_hash, salt, principal.username)
        return {"id": analyst_id, "username": username, "role": role}

    @app.get("/api/analysts")
    def api_list_analysts(request: Request) -> dict[str, Any]:
        require(request, admin=True)
        return {"analysts": storage.list_analysts()}

    # -------------------------------------------------------------- session auth

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "login.html", base_context(request))

    @app.post("/login")
    async def login(request: Request) -> Response:
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != str(request.base_url).rstrip("/"):
            raise HTTPException(status_code=403, detail="Cross-origin login rejected")
        form = await request.form()
        username = str(form.get("username", "")).strip()
        password = str(form.get("password", ""))
        row = storage.get_analyst(username)
        if row is None or not auth.verify_password(password, row["password_hash"], row["password_salt"]):
            return templates.TemplateResponse(request, "login.html",
                                              base_context(request, error="Invalid credentials"),
                                              status_code=401)
        token, csrf = auth.create_session(row["username"], row["display_name"], row["role"], settings)
        response = templates.TemplateResponse(request, "redirect.html", base_context(request, target="/"))
        response.set_cookie(auth.COOKIE_NAME, token, httponly=True, samesite="lax",
                            secure=str(request.url).startswith("https://"), max_age=auth.SESSION_TTL_SECONDS)
        response.set_cookie(auth.CSRF_COOKIE_NAME, csrf, httponly=False, samesite="lax",
                            secure=str(request.url).startswith("https://"), max_age=auth.SESSION_TTL_SECONDS)
        return response

    @app.post("/logout")
    def logout(request: Request) -> Response:
        principal = principal_of(request)
        if principal and principal.via == "session" and not csrf_ok(request, principal):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")
        response = JSONResponse({"ok": True})
        response.delete_cookie(auth.COOKIE_NAME)
        response.delete_cookie(auth.CSRF_COOKIE_NAME)
        return response

    # -------------------------------------------------------------- HTML views

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "dashboard.html", base_context(
            request, stats=storage.dashboard_stats(), alerts=storage.list_alerts(limit=8),
            scenarios=storage.list_scenarios(), incidents=storage.list_incidents(limit=5),
        ))

    @app.get("/alerts", response_class=HTMLResponse)
    def alerts_page(request: Request, status: str = "", severity: str = "",
                    mitre: str = "", q: str = "") -> HTMLResponse:
        alerts = storage.list_alerts(status=status or None, severity=severity or None,
                                     mitre_technique=mitre or None, search=q or None, limit=300)
        return templates.TemplateResponse(request, "alerts.html", base_context(
            request, alerts=alerts, status=status, severity=severity, mitre=mitre, q=q,
            stats=storage.dashboard_stats(),
        ))

    @app.get("/alerts/{alert_id}", response_class=HTMLResponse)
    def alert_detail(request: Request, alert_id: int) -> HTMLResponse:
        alert = storage.get_alert(alert_id)
        if alert is None:
            return templates.TemplateResponse(request, "error.html", base_context(
                request, message="Alert not found", code=404), status_code=404)
        import json
        try:
            uids = json.loads(alert["evidence_json"] or "[]")
        except json.JSONDecodeError:
            uids = []
        return templates.TemplateResponse(request, "triage.html", base_context(
            request, alert=alert, notes=storage.get_notes(alert_id),
            evidence_events=storage.get_events_by_uids(uids if isinstance(uids, list) else []),
            mitre=config.technique_info(alert["mitre_technique"]),
            analysts=storage.list_analysts(),
        ))

    @app.get("/mitre", response_class=HTMLResponse)
    def mitre_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "mitre.html", base_context(
            request, coverage=storage.mitre_coverage(config), stats=storage.dashboard_stats()))

    @app.get("/scenarios", response_class=HTMLResponse)
    def scenarios_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "scenarios.html", base_context(
            request, scenarios=storage.list_scenarios(), audit=storage.list_audit(limit=15)))

    @app.get("/incidents", response_class=HTMLResponse)
    def incidents_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "incidents.html", base_context(
            request, incidents=storage.list_incidents(), alerts=storage.list_alerts(limit=200)))

    @app.get("/events", response_class=HTMLResponse)
    def events_page(request: Request, q: str = "") -> HTMLResponse:
        return templates.TemplateResponse(request, "events.html", base_context(
            request, events=storage.list_events(limit=150, search=q), q=q,
            total=storage.count_events()))

    return app


app = create_app()
