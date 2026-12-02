from __future__ import annotations

import jwt
import pytest
from fastapi.testclient import TestClient

from services.a2a_specialist.server import app as a2a_app

client = TestClient(a2a_app)
TEST_SECRET = "test-a2a-signing-secret-that-is-at-least-32-bytes"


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


def test_a2a_blast_radius_high_risk():
    rpc = {
        "jsonrpc": "2.0",
        "id": "test-1",
        "method": "tasks/send",
        "params": {
            "skill": "assess_blast_radius",
            "payload": {
                "id": "CR-103",
                "service": "prod-db",
                "action": "drop-legacy-index",
                "risk_level": "critical",
            },
        },
    }
    resp = client.post("/rpc", json=rpc)
    assert resp.status_code == 200
    data = resp.json()["result"]["artifacts"][0]["data"]
    assert data["requires_human_approval"] is True
    assert data["blast_radius_score"] >= 0.85
