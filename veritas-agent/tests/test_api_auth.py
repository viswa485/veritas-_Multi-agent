from __future__ import annotations

from fastapi.testclient import TestClient

from veritas.api import main


def test_control_plane_rejects_missing_bearer_token(monkeypatch):
    monkeypatch.setattr(main.settings, "veritas_api_token", "x" * 40)
    client = TestClient(main.app)
    response = client.post("/runs", json={"user_request": "Execute CR-102"})
    assert response.status_code == 401


def test_control_plane_fails_closed_without_configured_secret(monkeypatch):
    monkeypatch.setattr(main.settings, "veritas_api_token", "")
    client = TestClient(main.app)
    response = client.post(
        "/runs",
        json={"user_request": "Execute CR-102"},
        headers={"Authorization": "Bearer " + "x" * 40},
    )
    assert response.status_code == 503



def test_control_plane_rejects_invalid_bearer_token(monkeypatch):
    monkeypatch.setattr(main.settings, "veritas_api_token", "configured-secret-" + "x" * 40)
    client = TestClient(main.app)
    response = client.post(
        "/runs",
        json={"user_request": "Execute CR-102"},
        headers={"Authorization": "Bearer " + "wrong-secret-" + "x" * 40},
    )
    assert response.status_code == 401
