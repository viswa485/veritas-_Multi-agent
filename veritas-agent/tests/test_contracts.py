from __future__ import annotations

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from services.a2a_specialist.server import app as a2a_app
from veritas.config import settings

client = TestClient(a2a_app)


def make_rsa_pair() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


@pytest.fixture
def configured_a2a(monkeypatch, tmp_path):
    private_pem, public_pem = make_rsa_pair()
    monkeypatch.setattr(settings, "a2a_signing_private_key", private_pem)
    monkeypatch.setattr(settings, "a2a_signing_private_key_file", "")
    monkeypatch.setattr(settings, "a2a_api_token", "a" * 48)
    monkeypatch.setattr(settings, "a2a_task_db_path", str(tmp_path / "a2a.sqlite"))
    return public_pem


def test_a2a_agent_card_uses_pinned_rs256_signature(configured_a2a):
    response = client.get("/.well-known/agent-card.json")
    assert response.status_code == 200
    card = response.json()
    signature = card.pop("signature")
    assert signature["alg"] == "RS256"
    claims = jwt.decode(
        signature["jws"],
        configured_a2a,
        algorithms=["RS256"],
        issuer="veritas-risk-specialist",
        audience="veritas-orchestrator",
    )
    assert claims["name"] == "veritas-risk-specialist"
    assert claims["protocolVersion"] == "1.0"
    assert claims["url"] == card["url"]


def test_a2a_agent_card_signature_rejects_wrong_public_key(configured_a2a):
    response = client.get("/.well-known/agent-card.json")
    signature = response.json()["signature"]["jws"]
    _, wrong_public = make_rsa_pair()
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(
            signature,
            wrong_public,
            algorithms=["RS256"],
            issuer="veritas-risk-specialist",
            audience="veritas-orchestrator",
        )


def test_a2a_rpc_requires_service_authentication(configured_a2a):
    response = client.post(
        "/rpc",
        json={"jsonrpc": "2.0", "id": "test-auth", "method": "tasks/send", "params": {}},
    )
    assert response.status_code == 401


def test_a2a_blast_radius_and_task_persistence(configured_a2a):
    request = {
        "jsonrpc": "2.0",
        "id": "test-task",
        "method": "tasks/send",
        "params": {
            "task_id": "persistent-task-1",
            "skill": "assess_blast_radius",
            "payload": {
                "id": "CR-103",
                "service": "prod-db",
                "action": "drop-legacy-index",
                "risk_level": "critical",
            },
        },
    }
    headers = {"Authorization": f"Bearer {settings.a2a_api_token}"}
    response = client.post("/rpc", json=request, headers=headers)
    assert response.status_code == 200
    data = response.json()["result"]["artifacts"][0]["data"]
    assert data["requires_human_approval"] is True
    assert data["blast_radius_score"] >= 0.85

    conflicting = {
        **request,
        "id": "conflict-task",
        "params": {
            **request["params"],
            "payload": {
                "id": "CR-102",
                "service": "billing-api",
                "action": "scale-replicas-3",
                "risk_level": "low",
            },
        },
    }
    conflict_response = client.post("/rpc", json=conflicting, headers=headers)
    assert conflict_response.status_code == 409

    fetched = client.post(
        "/rpc",
        json={
            "jsonrpc": "2.0",
            "id": "get-task",
            "method": "tasks/get",
            "params": {"task_id": "persistent-task-1"},
        },
        headers=headers,
    )
    assert fetched.status_code == 200
    assert fetched.json()["result"]["task_id"] == "persistent-task-1"


def test_a2a_refuses_to_sign_without_private_key(monkeypatch):
    monkeypatch.setattr(settings, "a2a_signing_private_key", "")
    monkeypatch.setattr(settings, "a2a_signing_private_key_file", "")
    unhandled = TestClient(a2a_app, raise_server_exceptions=False)
    response = unhandled.get("/.well-known/agent-card.json")
    assert response.status_code == 500



def test_a2a_service_fails_startup_without_private_key(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "a2a_signing_private_key", "")
    monkeypatch.setattr(settings, "a2a_signing_private_key_file", "")
    monkeypatch.setattr(settings, "a2a_api_token", "a" * 48)
    monkeypatch.setattr(settings, "a2a_task_db_path", str(tmp_path / "a2a.sqlite"))
    with pytest.raises(RuntimeError, match="A2A_SIGNING_PRIVATE_KEY"):
        with TestClient(a2a_app):
            pass
