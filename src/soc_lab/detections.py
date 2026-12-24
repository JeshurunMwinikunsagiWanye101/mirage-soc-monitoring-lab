"""Declarative detection rule engine with allowlists, severity and deduplication."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from typing import Any

from .config import DetectionConfig, DetectionRule
from .models import AlertCandidate, NormalizedEvent, parse_timestamp

RuleHits = list[tuple[NormalizedEvent, list[NormalizedEvent]]]


def _allowed_by_rule(rule: DetectionRule, event: NormalizedEvent) -> bool:
    match = rule.match
    platforms = match.get("platforms")
    if platforms and event.platform not in [str(p).lower() for p in platforms]:
        return False
    event_ids = match.get("event_ids")
    if event_ids and event.event_id not in [str(e) for e in event_ids]:
        return False
    return True


def _is_allowlisted(event: NormalizedEvent, config: DetectionConfig) -> bool:
    allow = config.allowlists
    if event.user and event.user in allow.get("trusted_users", []):
        return True
    if event.host and event.host in allow.get("trusted_hosts", []):
        return True
    if event.source_ip and event.source_ip in allow.get("trusted_source_ips", []):
        return True
    if event.dest_ip and event.dest_ip in allow.get("trusted_dest_ips", []):
        return True
    cmd = event.command_line.lower()
    for pattern in allow.get("trusted_command_patterns", []):
        if str(pattern).lower() in cmd:
            return True
    return False


def _group_key(event: NormalizedEvent, fields: tuple[str, ...]) -> str:
    values = {
        "user": event.user,
        "host": event.host,
        "source_ip": event.source_ip,
        "dest_ip": event.dest_ip,
        "account": event.user,
    }
    return "|".join(values.get(f, event.field(f)) for f in fields)


def _fingerprint(rule: DetectionRule, group_key: str, anchor_dt: Any, dedup_seconds: int) -> str:
    bucket = int(anchor_dt.timestamp()) // max(60, dedup_seconds)
    raw = f"{rule.id}|{group_key}|{bucket}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _candidate_for_hits(
    rule: DetectionRule,
    config: DetectionConfig,
    hits: RuleHits,
    group_values: dict[str, str],
    anchor: NormalizedEvent,
) -> AlertCandidate:
    evidence = [anchor] + [e for e, _ in hits]
    unique_uids = list(dict.fromkeys(e.event_uid for e in evidence))
    matched_events = [anchor] + [e for e, _ in hits]
    dt = parse_timestamp(anchor.occurred_at)
    fingerprint = _fingerprint(rule, "|".join(group_values.values()), dt,
                               int(config.settings.get("dedup_window_seconds", 3600)))
    geos = sorted({e.geo_location for e in matched_events if e.geo_location})
    title = rule.name
    summary_parts = [rule.description or rule.name]
    if group_values:
        summary_parts.append("Entities: " + ", ".join(f"{k}={v}" for k, v in group_values.items() if v))
    if geos:
        summary_parts.append("Geos: " + ", ".join(geos))
    tech_info = config.technique_info(rule.mitre_technique)
    summary = " | ".join(part for part in summary_parts if part)
    return AlertCandidate(
        rule_id=rule.id,
        rule_name=rule.name,
        title=title,
        severity=rule.severity,
        mitre_technique=rule.mitre_technique,
        mitre_tactic=str(rule.match.get("mitre_tactic") or tech_info["tactic"]),
        score=0,
        fingerprint=fingerprint,
        first_seen=min(e.occurred_at for e in matched_events),
        last_seen=max(e.occurred_at for e in matched_events),
        hit_count=len(unique_uids),
        summary=summary[:1024],
        evidence_uids=unique_uids[:100],
        group_values=group_values,
    )


def _sliding_windows(
    rule: DetectionRule,
    config: DetectionConfig,
    new_events: list[NormalizedEvent],
    pool: list[NormalizedEvent],
    group_fn: Any,
    predicate: Any,
) -> list[tuple[NormalizedEvent, RuleHits]]:
    """For each new event, collect matching pool events inside its lookback window."""
    window = int(rule.window_seconds)
    results: list[tuple[NormalizedEvent, RuleHits]] = []
    by_group: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in pool:
        if _allowed_by_rule(rule, e) and not _is_allowlisted(e, config):
            by_group[group_fn(e)].append(e)
    for anchor in new_events:
        if not _allowed_by_rule(rule, anchor) or _is_allowlisted(anchor, config):
            continue
        gkey = group_fn(anchor)
        anchor_dt = parse_timestamp(anchor.occurred_at)
        window_hits: RuleHits = []
        for e in by_group.get(gkey, []):
            delta = (anchor_dt - parse_timestamp(e.occurred_at)).total_seconds()
            if 0 <= delta <= window and e.event_uid != anchor.event_uid and predicate(anchor, e):
                window_hits.append((e, []))
        if len(window_hits) + 1 >= rule.threshold:
            results.append((anchor, window_hits))
    return results


def _command_patterns(rule: DetectionRule) -> list[str]:
    return [str(p).lower() for p in rule.match.get("command_patterns", [])]


def _evaluate_rule(
    rule: DetectionRule,
    config: DetectionConfig,
    new_events: list[NormalizedEvent],
    pool: list[NormalizedEvent],
) -> list[AlertCandidate]:
    # Attach config only for internal helper convenience (rule is frozen; use closure instead below).
    candidates: list[AlertCandidate] = []

    def allow(e: NormalizedEvent) -> bool:
        return _allowed_by_rule(rule, e) and not _is_allowlisted(e, config)

    rtype = rule.type
    new_allowed = [e for e in new_events if allow(e)]
    pool_allowed = [e for e in pool if allow(e)]
    grouped_new: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in new_allowed:
        grouped_new[_group_key(e, rule.group_by)].append(e)

    if rtype == "failed_auth_burst":
        for anchor, hits in _sliding_windows(
            rule, config, new_allowed, pool_allowed,
            lambda e: _group_key(e, rule.group_by),
            lambda a, e: True,
        ):
            gv = {f: (anchor.user if f in ("user", "account") else
                      anchor.source_ip if f == "source_ip" else
                      anchor.host if f == "host" else anchor.field(f)) for f in rule.group_by}
            candidates.append(_candidate_for_hits(rule, config, hits, gv, anchor))
        return candidates

    if rtype == "password_spraying":
        for anchor, hits in _sliding_windows(
            rule, config, new_allowed, pool_allowed,
            lambda e: _group_key(e, rule.group_by),
            lambda a, e: e.user != a.user,
        ):
            distinct_users = {anchor.user} | {e.user for e, _ in hits if e.user}
            if len(distinct_users) >= rule.threshold:
                gv = {"source_ip": anchor.source_ip, "host": anchor.host, "distinct_accounts": str(len(distinct_users))}
                candidates.append(_candidate_for_hits(rule, config, hits, gv, anchor))
        return candidates

    if rtype == "odd_hour_login":
        odd_hours = {int(h) for h in rule.match.get("odd_hours", [])}
        for gkey, events in grouped_new.items():
            hits = [(e, []) for e in events if parse_timestamp(e.occurred_at).hour in odd_hours]
            if len(hits) >= rule.threshold:
                anchor = hits[-1][0]
                candidates.append(_candidate_for_hits(rule, config, hits[:-1],
                                                      {"user": anchor.user, "host": anchor.host}, anchor))
        return candidates

    if rtype == "impossible_travel":
        for anchor in new_allowed:
            if not anchor.geo_location:
                continue
            anchor_dt = parse_timestamp(anchor.occurred_at)
            diffs = [
                (e, []) for e in pool_allowed
                if e.user == anchor.user and e.geo_location
                and e.geo_location != anchor.geo_location
                and e.event_uid != anchor.event_uid
                and 0 <= (anchor_dt - parse_timestamp(e.occurred_at)).total_seconds() <= rule.window_seconds
            ]
            if len(diffs) + 1 >= rule.threshold:
                candidates.append(_candidate_for_hits(rule, config, diffs,
                                                      {"user": anchor.user, "geo": anchor.geo_location}, anchor))
        return candidates

    if rtype == "command_line_match":
        patterns = _command_patterns(rule)
        for gkey, events in grouped_new.items():
            hits = [(e, []) for e in events if e.command_line and any(p in e.command_line.lower() for p in patterns)]
            if hits:
                anchor = hits[-1][0]
                candidates.append(_candidate_for_hits(rule, config, hits[:-1],
                                                      {"host": anchor.host, "user": anchor.user}, anchor))
        return candidates

    if rtype == "registry_persistence":
        patterns = [str(p).lower() for p in rule.match.get("registry_patterns", [])]
        for gkey, events in grouped_new.items():
            hits = []
            for e in events:
                blob = (e.field("TargetObject") + " " + e.field("Details") + " " + e.command_line).lower()
                if any(p in blob for p in patterns):
                    hits.append((e, []))
            if hits:
                anchor = hits[-1][0]
                candidates.append(_candidate_for_hits(rule, config, hits[:-1],
                                                      {"host": anchor.host, "user": anchor.user}, anchor))
        return candidates

    if rtype == "service_creation":
        for gkey, events in grouped_new.items():
            hits = [(e, []) for e in events]
            anchor = hits[-1][0]
            svc = anchor.field("ServiceName") or anchor.field("ImagePath") or anchor.process_name
            gv = {"host": anchor.host, "user": anchor.user}
            if svc:
                gv["service"] = svc
            candidates.append(_candidate_for_hits(rule, config, hits[:-1], gv, anchor))
        return candidates

    if rtype == "security_event_match":
        patterns = [str(p).lower() for p in rule.match.get("field_patterns", [])]
        for gkey, events in grouped_new.items():
            hits = []
            for e in events:
                blob = (e.message + " " + e.command_line + " " + json.dumps(e.fields, default=str)).lower()
                if not patterns or any(p in blob for p in patterns):
                    hits.append((e, []))
            if hits:
                anchor = hits[-1][0]
                candidates.append(_candidate_for_hits(rule, config, hits[:-1],
                                                      {"host": anchor.host, "user": anchor.user}, anchor))
        return candidates

    if rtype == "network_destination":
        bad_ips = {str(x) for x in rule.match.get("suspicious_ips", [])}
        bad_ports = {int(x) for x in rule.match.get("suspicious_ports", [])}
        for gkey, events in grouped_new.items():
            hits = [
                (e, []) for e in events
                if e.dest_ip in bad_ips or (e.dest_port is not None and e.dest_port in bad_ports)
            ]
            if hits:
                anchor = hits[-1][0]
                gv = {"host": anchor.host, "user": anchor.user or "n/a", "dest_ip": anchor.dest_ip,
                      "dest_port": str(anchor.dest_port or "")}
                candidates.append(_candidate_for_hits(rule, config, hits[:-1], gv, anchor))
        return candidates

    if rtype == "dns_query_match":
        patterns = [str(p).lower() for p in rule.match.get("domain_patterns", [])]
        for gkey, events in grouped_new.items():
            hits = []
            for e in events:
                blob = (e.field("QueryName") + " " + e.message + " " + json.dumps(e.fields, default=str)).lower()
                if any(p in blob for p in patterns):
                    hits.append((e, []))
            if hits:
                anchor = hits[-1][0]
                gv = {"host": anchor.host, "user": anchor.user or "n/a", "query": anchor.field("QueryName")}
                candidates.append(_candidate_for_hits(rule, config, hits[:-1], gv, anchor))
        return candidates

    return candidates


def evaluate(new_events: list[NormalizedEvent], storage: Any, config: DetectionConfig) -> dict[str, Any]:
    """Run all enabled rules over new events with historical context, persisting alerts."""
    if not new_events:
        return {"alerts_created": 0, "alerts_updated": 0, "suppressed": 0, "alert_ids": [], "matches": 0}
    max_window = max((int(r.window_seconds) for r in config.detections if r.enabled), default=3600)
    oldest = min(parse_timestamp(e.occurred_at) for e in new_events)
    since = oldest.replace(microsecond=0)
    from datetime import timedelta
    pool = storage.get_events_since((since - timedelta(seconds=max_window + 60)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    known = {e.event_uid for e in pool}
    merged = pool + [e for e in new_events if e.event_uid not in known]
    merged.sort(key=lambda e: (e.occurred_at, e.event_uid))

    created = updated = 0
    alert_ids: list[int] = []
    fired_rules: set[str] = set()
    for rule in config.detections:
        if not rule.enabled:
            continue
        for candidate in _evaluate_rule(rule, config, new_events, merged):
            evidence_events = [e for e in merged if e.event_uid in candidate.evidence_uids]
            privileged = any(e.user in config.privileged_accounts for e in evidence_events)
            critical_asset = any(e.host in config.critical_assets for e in evidence_events)
            alert_id, action = storage.upsert_alert(candidate, config, privileged, critical_asset)
            if action == "created":
                created += 1
            else:
                updated += 1
            alert_ids.append(alert_id)
            fired_rules.add(rule.id)
    suppressed = sum(1 for e in new_events if _is_allowlisted(e, config))
    return {
        "alerts_created": created,
        "alerts_updated": updated,
        "suppressed": suppressed,
        "alert_ids": sorted(set(alert_ids)),
        "fired_rules": sorted(fired_rules),
        "evaluated_events": len(new_events),
        "matched_rule_events": sum(
            1 for e in new_events
            if any(_allowed_by_rule(r, e) and not _is_allowlisted(e, config) for r in config.detections if r.enabled)
        ),
    }
