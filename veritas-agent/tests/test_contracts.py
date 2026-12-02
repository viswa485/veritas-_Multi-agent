from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient

from services.a2a_specialist import server as a2a_server
from services.a2a_specialist.server import app as a2a_app
from veritas.graph.workflow import verify_agent_card

client = TestClient(a2a_app)
TEST_SECRET = "test-a2a-signing-secret-that-is-at-least-32-bytes"
RPC_SECRET = "test-a2a-rpc-secret-that-is-at-least-32-bytes"


def _rpc_headers(payload: dict[str, object]) -> dict[str, str]:
    token = jwt.encode(
        {
            "iss": "veritas-api",
            "aud": "veritas-a2a-specialist",
            "sub": "veritas-control-plane",
            "scope": "risk:assess",
            "run_id": "test-run-123",
            "change_id": payload["id"],
            "change_fingerprint": a2a_server._change_fingerprint(payload),
            "exp": datetime.now(UTC) + timedelta(minutes=2),
        },
        RPC_SECRET,
        algorithm="HS256",
    )
    return {"Authorization": f"Bearer {token}"}


def test_a2a_agent_card_jws_valid(monkeypatch):
    monkeypatch.setenv("A2A_SIGNING_SECRET", TEST_SECRET)
    resp = client.get("/.well-known/agent-card.json")
    assert resp.status_code == 200
    card = resp.json()
    jws = card.pop("signature")["jws"]
    decoded = jwt.decode(jws, TEST_SECRET, algorithms=["HS256"])
    assert decoded["name"] == "veritas-risk-specialist"
    assert decoded["protocolVersion"] == "1.0"


def test_a2a_agent_card_fails_closed_without_secret(monkeypatch):
    monkeypatch.delenv("A2A_SIGNING_SECRET", raising=False)
    resp = client.get("/.well-known/agent-card.json")
    assert resp.status_code == 503


def test_a2a_agent_card_jws_rejects_tampering(monkeypatch):
    monkeypatch.setenv("A2A_SIGNING_SECRET", TEST_SECRET)
    resp = client.get("/.well-known/agent-card.json")
    card = resp.json()
    jws = card["signature"]["jws"]
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(jws, "wrong-secret-that-is-at-least-thirty-two-bytes", algorithms=["HS256"])


def test_a2a_blast_radius_high_risk(monkeypatch):
    monkeypatch.setenv("A2A_RPC_SECRET", RPC_SECRET)
    payload = {
        "id": "CR-103",
        "service": "prod-db",
        "action": "drop-legacy-index",
        "risk_level": "critical",
    }
    rpc = {
        "jsonrpc": "2.0",
        "id": "test-1",
        "method": "tasks/send",
        "params": {
            "skill": "assess_blast_radius",
            "payload": payload,
        },
    }
    resp = client.post("/rpc", json=rpc, headers=_rpc_headers(payload))
    assert resp.status_code == 200
    data = resp.json()["result"]["artifacts"][0]["data"]
    assert data["requires_human_approval"] is True
    assert data["blast_radius_score"] >= 0.85


def test_a2a_agent_card_rejects_tampered_rpc_url():
    card = {
        "protocolVersion": "1.0",
        "name": "veritas-risk-specialist",
        "url": "http://127.0.0.1:8002/rpc",
        "capabilities": {"streaming": False, "pushNotifications": False},
    }
    signed = {
        **card,
        "signature": {
            "alg": "HS256",
            "jws": jwt.encode(card, TEST_SECRET, algorithm="HS256"),
        },
    }

    assert verify_agent_card(signed, TEST_SECRET, "http://127.0.0.1:8002") == card
    with pytest.raises(ValueError, match="origin differs"):
        verify_agent_card(signed, TEST_SECRET, "http://trusted.example:8002")

    tampered = {**signed, "url": "http://attacker.example/rpc"}
    with pytest.raises(ValueError, match="does not match"):
        verify_agent_card(tampered, TEST_SECRET)


def test_a2a_rpc_rejects_missing_bearer_token(monkeypatch):
    monkeypatch.setenv("A2A_RPC_SECRET", RPC_SECRET)
    rpc = {
        "jsonrpc": "2.0",
        "id": "missing-auth",
        "method": "tasks/send",
        "params": {
            "skill": "assess_blast_radius",
            "payload": {
                "id": "CR-102",
                "service": "billing-api",
                "action": "scale-replicas-3",
                "risk_level": "low",
            },
        },
    }
    response = client.post("/rpc", json=rpc)
    assert response.status_code == 401


def test_a2a_rpc_fails_closed_without_secret(monkeypatch):
    monkeypatch.delenv("A2A_RPC_SECRET", raising=False)
    rpc = {
        "jsonrpc": "2.0",
        "id": "missing-secret",
        "method": "tasks/send",
        "params": {
            "skill": "assess_blast_radius",
            "payload": {
                "id": "CR-102",
                "service": "billing-api",
                "action": "scale-replicas-3",
                "risk_level": "low",
            },
        },
    }
    response = client.post("/rpc", json=rpc, headers={"Authorization": "Bearer invalid"})
    assert response.status_code == 503


def test_a2a_rpc_rejects_token_for_modified_change(monkeypatch):
    monkeypatch.setenv("A2A_RPC_SECRET", RPC_SECRET)
    approved_payload = {
        "id": "CR-102",
        "service": "billing-api",
        "action": "scale-replicas-3",
        "risk_level": "low",
    }
    changed_payload = {**approved_payload, "action": "delete-all-billing-data"}
    rpc = {
        "jsonrpc": "2.0",
        "id": "changed-payload",
        "method": "tasks/send",
        "params": {"skill": "assess_blast_radius", "payload": changed_payload},
    }
    response = client.post("/rpc", json=rpc, headers=_rpc_headers(approved_payload))
    assert response.status_code == 403
