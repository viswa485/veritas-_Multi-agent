from __future__ import annotations

import asyncio
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from veritas.api.main import (
    ResumeDecisionRequest,
    StartRunRequest,
    _validate_startup_configuration,
    authenticated_principal,
)
from veritas.config import settings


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


def configure_runtime(monkeypatch, private_pem: str, public_pem: str) -> None:
    monkeypatch.setattr(settings, "veritas_approval_private_key", private_pem)
    monkeypatch.setattr(settings, "veritas_approval_private_key_file", "")
    monkeypatch.setattr(settings, "veritas_approval_public_key", public_pem)
    monkeypatch.setattr(settings, "veritas_approval_public_key_file", "")
    monkeypatch.setattr(settings, "a2a_signing_public_key", public_pem)
    monkeypatch.setattr(settings, "a2a_signing_public_key_file", "")
    monkeypatch.setattr(settings, "a2a_api_token", "a" * 48)
    monkeypatch.setattr(settings, "mcp_api_token", "m" * 48)
    monkeypatch.setattr(
        settings,
        "veritas_api_tokens_json",
        json.dumps({"operator": "o" * 48, "sec-lead": "s" * 48}),
    )
    monkeypatch.setattr(
        settings,
        "veritas_reviewer_identities_json",
        json.dumps(["sec-lead"]),
    )


def test_api_accepts_only_server_configured_bearer_tokens(monkeypatch):
    monkeypatch.setattr(
        settings,
        "veritas_api_tokens_json",
        json.dumps({"sec-lead": "s" * 48}),
    )
    assert asyncio.run(authenticated_principal("Bearer " + "s" * 48)) == "sec-lead"
    with pytest.raises(HTTPException) as missing:
        asyncio.run(authenticated_principal(None))
    assert missing.value.status_code == 401
    with pytest.raises(HTTPException) as invalid:
        asyncio.run(authenticated_principal("Bearer attacker"))
    assert invalid.value.status_code == 401


def test_api_startup_validates_signing_key_pair_and_reviewer_roles(monkeypatch):
    private_pem, public_pem = make_rsa_pair()
    configure_runtime(monkeypatch, private_pem, public_pem)
    _validate_startup_configuration()


def test_api_startup_rejects_mismatched_approval_key_pair(monkeypatch):
    private_pem, _ = make_rsa_pair()
    _, wrong_public = make_rsa_pair()
    configure_runtime(monkeypatch, private_pem, wrong_public)
    with pytest.raises(RuntimeError, match="do not match"):
        _validate_startup_configuration()


def test_start_run_request_rejects_empty_or_oversized_input():
    with pytest.raises(ValueError):
        StartRunRequest(user_request="   ")
    with pytest.raises(ValueError):
        StartRunRequest(user_request="x" * 2001)
    assert StartRunRequest(user_request=" Execute CR-102 ").user_request == "Execute CR-102"



def test_api_startup_rejects_reused_service_or_api_bearer_tokens(monkeypatch):
    private_pem, public_pem = make_rsa_pair()
    configure_runtime(monkeypatch, private_pem, public_pem)
    monkeypatch.setattr(settings, "mcp_api_token", "a" * 48)
    with pytest.raises(RuntimeError, match="must all be unique"):
        _validate_startup_configuration()


def test_api_startup_rejects_reviewer_not_in_identity_map(monkeypatch):
    private_pem, public_pem = make_rsa_pair()
    configure_runtime(monkeypatch, private_pem, public_pem)
    monkeypatch.setattr(
        settings,
        "veritas_reviewer_identities_json",
        json.dumps(["ghost-reviewer"]),
    )
    with pytest.raises(RuntimeError, match="configured API identities"):
        _validate_startup_configuration()



def test_resume_requires_reviewer_role_and_uses_authenticated_identity(monkeypatch):
    from veritas.api import main as api_main

    class Snapshot:
        def __init__(self):
            self.values = {"requester": "operator"}
            self.next = ("human_review_gate",)

    class FakeGraph:
        def __init__(self):
            self.ainvoke_calls = 0

        async def aget_state(self, config):
            return Snapshot()

        async def ainvoke(self, command, config):
            self.ainvoke_calls += 1
            return {"final_status": "completed"}

    fake_graph = FakeGraph()
    monkeypatch.setattr(api_main, "graph_app", fake_graph)
    monkeypatch.setattr(
        settings,
        "veritas_reviewer_identities_json",
        json.dumps(["sec-lead"]),
    )
    body = ResumeDecisionRequest(decision="approve", comment="Approved after review.")
    with pytest.raises(HTTPException) as denied:
        asyncio.run(api_main.resume_run("run-1", body, principal="operator"))
    assert denied.value.status_code == 403
    assert fake_graph.ainvoke_calls == 0

    result = asyncio.run(api_main.resume_run("run-1", body, principal="sec-lead"))
    assert result["status"] == "completed"
    assert fake_graph.ainvoke_calls == 1


def test_resume_payload_cannot_choose_reviewer_identity():
    with pytest.raises(ValueError):
        ResumeDecisionRequest(
            decision="approve",
            reviewer="attacker",
            comment="Try to self-assert reviewer status.",
        )
