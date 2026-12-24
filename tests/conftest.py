"""Shared pytest fixtures using isolated temporary SQLite databases."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_lab import auth  # noqa: E402
from soc_lab.api import create_app  # noqa: E402
from soc_lab.config import DetectionConfig, Settings, load_detection_config  # noqa: E402
from soc_lab.storage import Storage  # noqa: E402


@pytest.fixture()
def detection_config() -> DetectionConfig:
    return load_detection_config(ROOT / "config" / "detections.yaml")


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings(
        project_root=ROOT,
        db_path=tmp_path / "test_soc.db",
        config_path=ROOT / "config" / "detections.yaml",
        data_dir=ROOT / "data" / "synthetic_logs",
        report_dir=tmp_path / "evidence",
        host="127.0.0.1",
        port=8000,
        log_level="WARNING",
        max_ingest_bytes=2_000_000,
        api_token="synthetic-unit-test-token-not-a-real-secret",
        admin_username="",
        admin_password="",
    )


@pytest.fixture()
def storage(settings: Settings, detection_config: DetectionConfig) -> Storage:
    store = Storage(settings.db_path)
    store.init_schema()
    store.bootstrap(settings, detection_config, auth)
    return store


@pytest.fixture()
def app(settings: Settings, detection_config: DetectionConfig, storage: Storage):
    return create_app(settings=settings, config=detection_config, storage=storage)


@pytest.fixture()
def client(app) -> TestClient:
    return TestClient(app)


@pytest.fixture()
def admin_headers(settings: Settings) -> dict[str, str]:
    return {"Authorization": f"Bearer {settings.api_token}"}


@pytest.fixture()
def analyst_client(client: TestClient, storage: Storage, settings: Settings) -> tuple[TestClient, dict[str, str]]:
    """Session-authenticated analyst with CSRF cookie/header."""
    pw_hash, salt = auth.hash_password("synthetic-lab-password")
    storage.create_analyst("l1_analyst", "Analyst L1", "analyst", pw_hash, salt, "test")
    resp = client.post("/login", data={"username": "l1_analyst", "password": "synthetic-lab-password"})
    assert resp.status_code == 200
    csrf = client.cookies.get(auth.CSRF_COOKIE_NAME)
    assert csrf
    return client, {auth.CSRF_HEADER: csrf}
