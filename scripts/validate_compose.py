"""Static YAML validation for the Docker Compose reference stack (no daemon required)."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def validate() -> int:
    compose_path = ROOT / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    # Modern Compose spec: top-level `version` is obsolete/ignored; require a
    # mapping root (and reject a stale/incorrect version value if present).
    if not isinstance(data, dict) or data.get("version", "3.9") != "3.9":
        print("FAIL: invalid compose root/version")
        return 1
    services = data.get("services")
    if not isinstance(services, dict) or not {"wazuh-indexer", "wazuh-manager", "wazuh-dashboard", "soc-lab-api"} <= set(services):
        print("FAIL: expected reference services missing")
        return 1
    for name, cfg in services.items():
        if not isinstance(cfg, dict) or "image" not in cfg and "build" not in cfg:
            print(f"FAIL: service {name} has no image or build section")
            return 1
    print(f"OK: {compose_path.name} statically valid ({len(services)} services: {', '.join(sorted(services))})")
    print("NOTE: static validation only — see evidence/runtime-verification.txt for the 2026-12-27 runtime attempt.")
    return 0


if __name__ == "__main__":
    raise SystemExit(validate())
