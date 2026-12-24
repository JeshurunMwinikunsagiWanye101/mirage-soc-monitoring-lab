"""Environment and YAML configuration loading with strict validation."""

from __future__ import annotations

import logging
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger("soc_lab.config")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
VALID_RULE_TYPES = frozenset(
    {
        "failed_auth_burst",
        "password_spraying",
        "odd_hour_login",
        "impossible_travel",
        "command_line_match",
        "registry_persistence",
        "service_creation",
        "security_event_match",
        "network_destination",
        "dns_query_match",
    }
)
SAFE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ConfigError(ValueError):
    """Raised when configuration is missing, malformed or unsafe."""


@dataclass(frozen=True)
class Settings:
    """Runtime settings derived from environment variables with local defaults."""

    project_root: Path
    db_path: Path
    config_path: Path
    data_dir: Path
    report_dir: Path
    host: str
    port: int
    log_level: str
    max_ingest_bytes: int
    api_token: str
    admin_username: str
    admin_password: str
    token_is_ephemeral: bool = False

    def paths_within_root(self, path: Path) -> Path:
        """Resolve a path and ensure it stays inside the project root."""
        resolved = path.resolve()
        root = self.project_root.resolve()
        if resolved != root and root not in resolved.parents:
            raise ConfigError("Configured path escapes the project root")
        return resolved


def _load_dotenv(root: Path) -> dict[str, str]:
    """Minimal .env reader: KEY=VALUE lines, comments ignored; never overrides real env."""
    values: dict[str, str] = {}
    env_file = root / ".env"
    if not env_file.is_file():
        return values
    for line in env_file.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and not any(ch.isspace() for ch in key):
            values[key] = val
    return values


def load_settings(env: dict[str, str] | None = None) -> Settings:
    """Load settings from os.environ (or supplied mapping) with safe local defaults."""
    root = PROJECT_ROOT
    dotenv = _load_dotenv(root)
    merged = {**dotenv, **os.environ}
    if env is not None:
        merged = {**merged, **env}

    def get(name: str, default: str) -> str:
        return str(merged.get(name, default)).strip()

    def resolve(name: str, default: str) -> Path:
        raw = Path(get(name, default))
        return raw if raw.is_absolute() else (root / raw)

    try:
        port = int(get("SOC_LAB_PORT", "8000"))
        max_bytes = int(get("SOC_LAB_MAX_INGEST_BYTES", "2097152"))
    except ValueError as exc:
        raise ConfigError("SOC_LAB_PORT and SOC_LAB_MAX_INGEST_BYTES must be integers") from exc
    if not 1 <= port <= 65535:
        raise ConfigError("SOC_LAB_PORT must be between 1 and 65535")
    if not 1024 <= max_bytes <= 50_000_000:
        raise ConfigError("SOC_LAB_MAX_INGEST_BYTES must be between 1024 and 50,000,000")

    log_level = get("SOC_LAB_LOG_LEVEL", "INFO").upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigError("SOC_LAB_LOG_LEVEL must be a standard logging level")

    token = get("SOC_LAB_API_TOKEN", "")
    ephemeral = False
    if not token or token.startswith("replace-with"):
        token = secrets.token_urlsafe(32)
        ephemeral = True
        logger.warning("SOC_LAB_API_TOKEN not configured; generated ephemeral token for this process only")

    settings = Settings(
        project_root=root,
        db_path=resolve("SOC_LAB_DB_PATH", "data/soc_lab.db"),
        config_path=resolve("SOC_LAB_CONFIG_PATH", "config/detections.yaml"),
        data_dir=resolve("SOC_LAB_DATA_DIR", "data/synthetic_logs"),
        report_dir=resolve("SOC_LAB_REPORT_DIR", "evidence"),
        host=get("SOC_LAB_HOST", "127.0.0.1"),
        port=port,
        log_level=log_level,
        max_ingest_bytes=max_bytes,
        api_token=token,
        admin_username=get("SOC_LAB_ADMIN_USERNAME", ""),
        admin_password=get("SOC_LAB_ADMIN_PASSWORD", ""),
        token_is_ephemeral=ephemeral,
    )
    for path in (settings.db_path, settings.config_path, settings.data_dir, settings.report_dir):
        settings.paths_within_root(path)
    return settings


@dataclass(frozen=True)
class DetectionRule:
    id: str
    name: str
    type: str
    enabled: bool
    threshold: int
    window_seconds: int
    group_by: tuple[str, ...]
    severity: str
    mitre_technique: str
    description: str
    match: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "enabled": self.enabled,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "group_by": list(self.group_by),
            "severity": self.severity,
            "mitre_technique": self.mitre_technique,
            "description": self.description,
            "match": self.match,
        }


@dataclass(frozen=True)
class ScenarioSpec:
    name: str
    title: str
    description: str
    files: tuple[str, ...]
    expected_rules: tuple[str, ...]
    category: str


@dataclass(frozen=True)
class DetectionConfig:
    version: int
    settings: dict[str, Any]
    severity_order: tuple[str, ...]
    severity_escalation: dict[str, int]
    allowlists: dict[str, list[str]]
    privileged_accounts: tuple[str, ...]
    critical_assets: tuple[str, ...]
    mitre_attack: dict[str, dict[str, str]]
    detections: tuple[DetectionRule, ...] = field(default_factory=tuple)
    scenarios: tuple[ScenarioSpec, ...] = field(default_factory=tuple)

    def rule_by_id(self, rule_id: str) -> DetectionRule | None:
        return next((r for r in self.detections if r.id == rule_id), None)

    def scenario_by_name(self, name: str) -> ScenarioSpec | None:
        return next((s for s in self.scenarios if s.name == name), None)

    def technique_info(self, technique: str) -> dict[str, str]:
        return self.mitre_attack.get(technique, {"name": technique, "tactic": "Unknown"})


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{label} must be a mapping")
    return value


def _require_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ConfigError(f"{label} must be a list")
    return value


def load_detection_config(path: Path | str | None = None) -> DetectionConfig:
    """Parse and validate config/detections.yaml; fail closed on malformed config."""
    cfg_path = Path(path) if path is not None else load_settings().config_path
    if not cfg_path.is_file():
        raise ConfigError(f"Detection config not found: {cfg_path}")
    try:
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Unable to load detection config: {exc}") from exc

    data = _require_mapping(raw, "Root config")
    if data.get("version") != 1:
        raise ConfigError("Unsupported detection config version (expected 1)")

    settings = _require_mapping(data.get("settings", {}), "settings")
    severity_order = tuple(_require_list(data.get("severity_order"), "severity_order"))
    if set(severity_order) != set(VALID_SEVERITIES):
        raise ConfigError("severity_order must contain exactly LOW, MEDIUM, HIGH, CRITICAL")

    escalation = _require_mapping(data.get("severity_escalation", {}), "severity_escalation")
    for key in ("privileged_account_bonus", "critical_asset_bonus", "hit_count_threshold", "hit_count_bonus"):
        if not isinstance(escalation.get(key), int) or escalation[key] < 0:
            raise ConfigError(f"severity_escalation.{key} must be a non-negative integer")

    allowlists_raw = _require_mapping(data.get("allowlists", {}), "allowlists")
    allowlists: dict[str, list[str]] = {}
    for key, vals in allowlists_raw.items():
        _require_list(vals, f"allowlists.{key}")
        allowlists[key] = [str(v) for v in vals]

    mitre_raw = _require_mapping(data.get("mitre_attack", {}), "mitre_attack")
    mitre: dict[str, dict[str, str]] = {}
    for technique, info in mitre_raw.items():
        info_map = _require_mapping(info, f"mitre_attack.{technique}")
        if "name" not in info_map or "tactic" not in info_map:
            raise ConfigError(f"mitre_attack.{technique} needs name and tactic")
        mitre[str(technique)] = {"name": str(info_map["name"]), "tactic": str(info_map["tactic"])}

    rules: list[DetectionRule] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(_require_list(data.get("detections"), "detections")):
        rule = _require_mapping(item, f"detections[{idx}]")
        rule_id = str(rule.get("id", ""))
        if not SAFE_FILENAME.match(rule_id) or rule_id in seen_ids:
            raise ConfigError(f"Invalid or duplicate detection id: {rule_id!r}")
        seen_ids.add(rule_id)
        rule_type = str(rule.get("type", ""))
        if rule_type not in VALID_RULE_TYPES:
            raise ConfigError(f"Unknown detection type {rule_type!r} in {rule_id}")
        severity = str(rule.get("severity", ""))
        if severity not in VALID_SEVERITIES:
            raise ConfigError(f"Invalid severity {severity!r} in {rule_id}")
        technique = str(rule.get("mitre_technique", ""))
        if technique not in mitre:
            raise ConfigError(f"Unknown MITRE technique {technique!r} in {rule_id}")
        try:
            threshold = int(rule.get("threshold", 1))
            window = int(rule.get("window_seconds", 3600))
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Invalid threshold/window in {rule_id}") from exc
        if threshold < 1 or window < 1:
            raise ConfigError(f"threshold and window_seconds must be positive in {rule_id}")
        group_by = tuple(str(g) for g in _require_list(rule.get("group_by", []), f"{rule_id}.group_by"))
        match = _require_mapping(rule.get("match", {}), f"{rule_id}.match")
        rules.append(
            DetectionRule(
                id=rule_id,
                name=str(rule.get("name", rule_id)),
                type=rule_type,
                enabled=bool(rule.get("enabled", True)),
                threshold=threshold,
                window_seconds=window,
                group_by=group_by,
                severity=severity,
                mitre_technique=technique,
                description=str(rule.get("description", "")),
                match=match,
            )
        )
    if not rules:
        raise ConfigError("At least one detection rule is required")

    scenarios: list[ScenarioSpec] = []
    seen_scenarios: set[str] = set()
    for idx, item in enumerate(_require_list(data.get("scenarios", []), "scenarios")):
        sc = _require_mapping(item, f"scenarios[{idx}]")
        name = str(sc.get("name", ""))
        if not SAFE_FILENAME.match(name) or name in seen_scenarios:
            raise ConfigError(f"Invalid or duplicate scenario name: {name!r}")
        seen_scenarios.add(name)
        files = tuple(str(f) for f in _require_list(sc.get("files"), f"scenarios[{idx}].files"))
        for fname in files:
            if not SAFE_FILENAME.match(fname):
                raise ConfigError(f"Unsafe scenario filename: {fname!r}")
        scenarios.append(
            ScenarioSpec(
                name=name,
                title=str(sc.get("title", name)),
                description=str(sc.get("description", "")),
                files=files,
                expected_rules=tuple(str(r) for r in sc.get("expected_rules", [])),
                category=str(sc.get("category", "")),
            )
        )

    return DetectionConfig(
        version=1,
        settings=settings,
        severity_order=severity_order,
        severity_escalation=escalation,
        allowlists=allowlists,
        privileged_accounts=tuple(str(a) for a in data.get("privileged_accounts", [])),
        critical_assets=tuple(str(a) for a in data.get("critical_assets", [])),
        mitre_attack=mitre,
        detections=tuple(rules),
        scenarios=tuple(scenarios),
    )
