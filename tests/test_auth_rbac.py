"""Authentication, PBKDF2 hashing, signed sessions, CSRF and RBAC tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from soc_lab import auth, ingestion
from soc_lab.config import DetectionConfig, Settings
from soc_lab.storage import Storage


def test_pbkdf2_password_hash_and_session_integrity(settings: Settings):
    pw_hash, salt = auth.hash_password("synthetic-lab-password")
    assert pw_hash != "synthetic-lab-password"
    assert auth.verify_password("synthetic-lab-password", pw_hash, salt)
    assert not auth.verify_password("wrong-password", pw_hash, salt)
    with pytest.raises(ValueError):
        auth.hash_password("short")
    token, csrf = auth.create_session("l1", "Analyst L1", "analyst", settings)
    principal = auth.verify_session(token, settings)
    assert principal and principal.username == "l1" and principal.role == "analyst"
    assert auth.session_csrf_token(token, settings) == csrf
    assert auth.verify_session(token[:-4] + "AAAA", settings) is None
    assert auth.verify_session("", settings) is None


def test_bearer_token_verification(settings: Settings):
    assert auth.verify_bearer(f"Bearer {settings.api_token}", settings)
    assert not auth.verify_bearer("Bearer wrong-token", settings)
    assert not auth.verify_bearer(None, settings)


def test_unauthenticated_mutating_api_rejected(client: TestClient):
    assert client.post("/api/ingest/file", json={"file": "repeated_failed_auth.jsonl"}).status_code == 401
    assert client.post("/api/scenarios/repeated_failed_auth/run").status_code == 401
    assert client.post("/api/alerts/1/triage", json={"status": "IN_REVIEW", "note": "test"}).status_code == 401
    assert client.get("/api/health").status_code == 200


def test_analyst_cannot_ingest_or_run_scenarios(analyst_client, admin_headers, settings: Settings,
                                                storage: Storage, detection_config: DetectionConfig):
    client, csrf_headers = analyst_client
    assert client.post("/api/ingest/file", json={"file": "repeated_failed_auth.jsonl"},
                       headers=csrf_headers).status_code == 403
    assert client.post("/api/scenarios/repeated_failed_auth/run", headers=csrf_headers).status_code == 403
    assert client.post("/api/analysts", json={"username": "eviladmin", "role": "admin",
                                              "password": "synthetic-password"}, headers=csrf_headers).status_code == 403
    assert client.get("/api/analysts", headers=csrf_headers).status_code == 403
    # Admin bearer token can perform the same operations.
    assert client.post("/api/scenarios/repeated_failed_auth/run", headers=admin_headers).status_code == 200
    assert client.post("/api/analysts", json={"username": "lab_analyst_2", "role": "analyst",
                                              "password": "synthetic-password"}, headers=admin_headers).status_code == 200


def test_csrf_required_for_session_mutation(analyst_client, storage: Storage,
                                            settings: Settings, detection_config: DetectionConfig):
    client, csrf_headers = analyst_client
    ingestion.ingest_file("repeated_failed_auth.jsonl", settings, storage, detection_config)
    alert_id = int(storage.list_alerts()[0]["id"])
    assert client.post(f"/api/alerts/{alert_id}/triage",
                       json={"status": "IN_REVIEW", "note": "No CSRF token"}).status_code == 403
    resp = client.post(f"/api/alerts/{alert_id}/triage",
                       json={"status": "IN_REVIEW", "note": "Reviewed with CSRF"}, headers=csrf_headers)
    assert resp.status_code == 200
    assert resp.json()["alert"]["status"] == "IN_REVIEW"


def test_login_rejects_bad_password(client: TestClient, storage: Storage):
    pw_hash, salt = auth.hash_password("synthetic-lab-password")
    storage.create_analyst("l1_analyst", "Analyst L1", "analyst", pw_hash, salt, "test")
    resp = client.post("/login", data={"username": "l1_analyst", "password": "bad-password"})
    assert resp.status_code == 401
    assert "Invalid credentials" in resp.text


def test_bearer_requests_exempt_from_csrf(client: TestClient, admin_headers: dict[str, str]):
    resp = client.post("/api/scenarios/repeated_failed_auth/run", headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["parsed"] == 10
