"""SOC investigation report generation from real SQLite triage data."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .config import DetectionConfig
from .models import utc_now
from .storage import Storage

IDENTITY = "Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security"


def build_report_data(storage: Storage, config: DetectionConfig, incident_id: int | None = None) -> dict[str, Any]:
    """Collect a consistent snapshot of alerts, notes, incidents and coverage."""
    incidents = storage.list_incidents()
    if incident_id is not None:
        incident = storage.get_incident(incident_id)
        if incident is None:
            raise ValueError(f"Incident {incident_id} not found")
        incidents = [incident]
        alerts = []
        for aid in incident["linked_alerts"]:
            alert = storage.get_alert(aid)
            if alert:
                alerts.append(alert)
    else:
        alerts = storage.list_alerts(limit=500)
    for alert in alerts:
        alert["notes"] = storage.get_notes(int(alert["id"]))
    return {
        "generated_at": utc_now(),
        "analyst_identity": IDENTITY,
        "scope": "Synthetic local lab telemetry only — no real customer or production data",
        "incident_id": incident_id,
        "stats": storage.dashboard_stats(),
        "alerts": alerts,
        "incidents": incidents,
        "mitre_coverage": storage.mitre_coverage(config),
        "audit_tail": storage.list_audit(limit=25),
        "detection_rule_count": len(config.detections),
    }


def render_markdown(data: dict[str, Any]) -> str:
    stats = data["stats"]
    lines = [
        "# SOC Analyst Investigation Report",
        "",
        f"**Generated:** {data['generated_at']}  ",
        f"**Author:** {data['analyst_identity']}  ",
        f"**Scope:** {data['scope']}  ",
        f"**Incident filter:** {data['incident_id'] if data['incident_id'] else 'All triaged activity'}",
        "",
        "## 1. Executive Summary",
        "",
        f"- Normalized events ingested: **{stats['events']}** (raw records: {stats['raw_events']})",
        f"- Alerts generated: **{stats['alerts']}** (open: {stats['open_alerts']}, escalated: {stats['escalated']}, closed/false positive: {stats['closed']})",
        (f"- Severity breakdown: CRITICAL {stats['severity_breakdown'].get('CRITICAL', 0)}, "
        f"HIGH {stats['severity_breakdown'].get('HIGH', 0)}, "
        f"MEDIUM {stats['severity_breakdown'].get('MEDIUM', 0)}, "
        f"LOW {stats['severity_breakdown'].get('LOW', 0)}"),
        f"- Triage notes recorded: **{stats['notes']}**; incident records: **{stats['incidents']}**",
        f"- Detection rules configured: **{data['detection_rule_count']}**",
        "",
        "## 2. Alert Queue & Analyst Triage",
        "",
        "| ID | Severity | Status | Rule | MITRE | Hits | Assigned | Title |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for a in data["alerts"]:
        lines.append(
            f"| {a['id']} | {a['severity']} | {a['status']} | `{a['rule_id']}` | "
            f"{a['mitre_technique']} | {a['hit_count']} | {a['assigned_to'] or '—'} | "
            f"{str(a['title']).replace('|', '/')} |"
        )
    lines.append("")
    lines.append("## 3. Investigation Notes & Evidence")
    lines.append("")
    for a in data["alerts"]:
        lines.append(f"### Alert #{a['id']} — {a['title']}")
        lines.append("")
        lines.append(f"- **Rule:** `{a['rule_id']}` | **Severity:** {a['severity']} | **Status:** {a['status']}")
        lines.append(f"- **MITRE ATT&CK:** {a['mitre_technique']} ({a['mitre_tactic']})")
        lines.append(f"- **Window:** {a['first_seen']} → {a['last_seen']} | **Hits:** {a['hit_count']} | **Score:** {a['score']}")
        lines.append(f"- **Summary:** {a['summary']}")
        try:
            evidence = json.loads(a["evidence_json"] or "[]")
        except json.JSONDecodeError:
            evidence = []
        lines.append(f"- **Evidence UIDs:** {', '.join(str(x)[:12] for x in evidence[:8]) or 'none'}")
        if a["notes"]:
            for n in a["notes"]:
                link = f" ([evidence]({n['evidence_link']}))" if n["evidence_link"] else ""
                lines.append(f"- **Note** ({n['created_at']}, {n['analyst_name']}): {n['note']}{link}")
        else:
            lines.append("- **Note:** no analyst notes recorded yet")
        lines.append("")
    lines.append("## 4. Incident Documentation")
    lines.append("")
    if not data["incidents"]:
        lines.append("_No incidents documented._")
    for inc in data["incidents"]:
        lines.append(f"### INC-{inc['id']:03d} — {inc['title']}")
        lines.append("")
        lines.append(f"- **Severity:** {inc['severity']} | **Status:** {inc['status']} | **Lead:** {inc['lead_analyst_name'] or 'unassigned'}")
        lines.append(f"- **Linked alerts:** {', '.join('#' + str(x) for x in inc['linked_alerts']) or 'none'}")
        lines.append(f"- **MITRE techniques:** {', '.join(json.loads(inc['mitre_techniques'] or '[]')) or 'none'}")
        lines.append(f"- **Summary:** {inc['summary']}")
        lines.append(f"- **Impact:** {inc['impact'] or 'not recorded'}")
        lines.append(f"- **Containment:** {inc['containment'] or 'not recorded'}")
        lines.append("")
    lines.append("## 5. MITRE ATT&CK Coverage")
    lines.append("")
    lines.append("| Technique | Name | Tactic | Rules | Alerts | Observed |")
    lines.append("|---|---|---|---|---|---|")
    for row in data["mitre_coverage"]:
        lines.append(
            f"| {row['technique']} | {row['name']} | {row['tactic']} | "
            f"{', '.join(row['rules']) or '—'} | {row['alert_count']} | {'Yes' if row['observed'] else 'No'} |"
        )
    lines.append("")
    lines.append("## 6. Audit Trail (most recent 25 actions)")
    lines.append("")
    lines.append("| Timestamp | Actor | Action | Target |")
    lines.append("|---|---|---|---|")
    for entry in data["audit_tail"]:
        lines.append(f"| {entry['created_at']} | {entry['actor']} | {entry['action']} | {entry['target_type']}:{entry['target_id']} |")
    lines.append("")
    lines.append("---")
    lines.append("_Synthetic local lab report. No unauthorized scanning, real credentials or malware involved._")
    return "\n".join(lines) + "\n"


def render_html(data: dict[str, Any]) -> str:
    esc = html.escape
    stats = data["stats"]
    sev_rows = "".join(
        f"<tr><td>{esc(sev)}</td><td>{stats['severity_breakdown'].get(sev, 0)}</td></tr>"
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )
    alert_rows = "".join(
        f"<tr><td>#{a['id']}</td><td>{esc(a['severity'])}</td><td>{esc(a['status'])}</td>"
        f"<td><code>{esc(a['rule_id'])}</code></td><td>{esc(a['mitre_technique'])}</td>"
        f"<td>{a['hit_count']}</td><td>{esc(a['assigned_to'] or '—')}</td><td>{esc(a['title'])}</td></tr>"
        for a in data["alerts"]
    )
    note_blocks = []
    for a in data["alerts"]:
        items = "".join(
            f"<li><em>{esc(n['created_at'])} — {esc(n['analyst_name'])}</em>: {esc(n['note'])}"
            + (f" <a href='{esc(n['evidence_link'])}'>[evidence]</a>" if n["evidence_link"] else "")
            + "</li>"
            for n in a["notes"]
        )
        note_blocks.append(
            f"<h3>Alert #{a['id']} — {esc(a['title'])}</h3>"
            f"<p>{esc(a['summary'])}</p>"
            f"<ul>{items or '<li>No analyst notes recorded</li>'}</ul>"
        )
    mitre_rows = "".join(
        f"<tr><td>{esc(r['technique'])}</td><td>{esc(r['name'])}</td><td>{esc(r['tactic'])}</td>"
        f"<td>{esc(', '.join(r['rules']) or '—')}</td><td>{r['alert_count']}</td></tr>"
        for r in data["mitre_coverage"]
    )
    incident_blocks = "".join(
        f"<h3>INC-{i['id']:03d} — {esc(i['title'])} ({esc(i['severity'])} / {esc(i['status'])})</h3>"
        f"<p>{esc(i['summary'])}</p>"
        f"<p><strong>Impact:</strong> {esc(i['impact'] or 'not recorded')}<br>"
        f"<strong>Containment:</strong> {esc(i['containment'] or 'not recorded')}<br>"
        f"<strong>Linked alerts:</strong> {esc(', '.join('#' + str(x) for x in i['linked_alerts']) or 'none')}</p>"
        for i in data["incidents"]
    ) or "<p>No incidents documented.</p>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SOC Investigation Report</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1c2430}}
table{{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.9rem}}
th,td{{border:1px solid #cbd5e1;padding:.45rem .6rem;text-align:left}}
th{{background:#eef2f7}}h1,h2,h3{{color:#0f172a}}.meta{{color:#475569;font-size:.9rem}}
code{{background:#f1f5f9;padding:.1rem .3rem}}</style></head><body>
<h1>SOC Analyst Investigation Report</h1>
<p class="meta">Generated {esc(data['generated_at'])} · {esc(data['analyst_identity'])}<br>
{esc(data['scope'])}</p>
<h2>1. Executive Summary</h2>
<p>Normalized events: <strong>{stats['events']}</strong> · Alerts: <strong>{stats['alerts']}</strong>
(open {stats['open_alerts']}, escalated {stats['escalated']}, closed/false positive {stats['closed']}) ·
Notes: <strong>{stats['notes']}</strong> · Incidents: <strong>{stats['incidents']}</strong></p>
<table><thead><tr><th>Severity</th><th>Alerts</th></tr></thead><tbody>{sev_rows}</tbody></table>
<h2>2. Alert Queue</h2>
<table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Rule</th><th>MITRE</th><th>Hits</th><th>Assigned</th><th>Title</th></tr></thead>
<tbody>{alert_rows}</tbody></table>
<h2>3. Investigation Notes &amp; Evidence</h2>
{''.join(note_blocks)}
<h2>4. Incident Documentation</h2>
{incident_blocks}
<h2>5. MITRE ATT&CK Coverage</h2>
<table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th><th>Rules</th><th>Alerts</th></tr></thead>
<tbody>{mitre_rows}</tbody></table>
</body></html>
"""


def render_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, default=str) + "\n"


def generate_reports(storage: Storage, config: DetectionConfig, output_dir: Path | str,
                     prefix: str = "soc_investigation_report", incident_id: int | None = None) -> dict[str, Path]:
    """Write Markdown, HTML and JSON report files from real storage data."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    data = build_report_data(storage, config, incident_id=incident_id)
    suffix = f"_incident_{incident_id}" if incident_id is not None else ""
    paths = {
        "markdown": out / f"{prefix}{suffix}.md",
        "html": out / f"{prefix}{suffix}.html",
        "json": out / f"{prefix}{suffix}.json",
    }
    paths["markdown"].write_text(render_markdown(data), encoding="utf-8")
    paths["html"].write_text(render_html(data), encoding="utf-8")
    paths["json"].write_text(render_json(data), encoding="utf-8")
    return paths
