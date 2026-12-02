from __future__ import annotations

import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from services.mcp_server import server as mcp_server
from veritas.config import settings
from veritas.security import issue_execution_permit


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


def test_mcp_mutation_requires_signed_human_approval_and_is_idempotent(tmp_path, monkeypatch):
    private_pem, public_pem = make_rsa_pair()
    monkeypatch.setattr(mcp_server, "DB_PATH", tmp_path / "ops.sqlite")
    monkeypatch.setattr(settings, "veritas_approval_public_key", public_pem)
    monkeypatch.setattr(settings, "veritas_approval_public_key_file", "")
    monkeypatch.setattr(settings, "mcp_api_token", "m" * 48)
    monkeypatch.setenv("VERITAS_DEMO_MODE", "true")
    mcp_server._init_db()

    with pytest.raises(ValueError):
        mcp_server.execute_change_request("CR-101", "", "run-101:CR-101", "m" * 48)

    token = issue_execution_permit(
        private_pem,
        reviewer="sec-lead",
        approval_method="human",
        change_id="CR-101",
        action="rotate-jwt-key",
        risk_level="high",
        run_id="run-101",
        review_comment="Approved after checking the rollback plan.",
    )
    first = mcp_server.execute_change_request(
        "CR-101",
        token,
        "run-101:CR-101",
        "m" * 48,
        "Approved after checking the rollback plan.",
    )
    second = mcp_server.execute_change_request(
        "CR-101",
        token,
        "run-101:CR-101",
        "m" * 48,
        "Approved after checking the rollback plan.",
    )
    assert first["executed"] is True
    assert first["idempotent_replay"] is False
    assert second["idempotent_replay"] is True

    with sqlite3.connect(mcp_server.DB_PATH) as conn:
        row = conn.execute(
            "SELECT status FROM change_requests WHERE id = 'CR-101'"
        ).fetchone()
        event = conn.execute(
            "SELECT approved_by, approval_method, review_comment, run_id, service, action, risk_level FROM execution_events WHERE change_id = 'CR-101'"
        ).fetchone()
    assert row == ("executed",)
    assert event == (
        "sec-lead",
        "human",
        "Approved after checking the rollback plan.",
        "run-101",
        "auth-gateway",
        "rotate-jwt-key",
        "high",
    )


def test_mcp_mutation_rejects_permit_for_different_record(tmp_path, monkeypatch):
    private_pem, public_pem = make_rsa_pair()
    monkeypatch.setattr(mcp_server, "DB_PATH", tmp_path / "ops.sqlite")
    monkeypatch.setattr(settings, "veritas_approval_public_key", public_pem)
    monkeypatch.setattr(settings, "veritas_approval_public_key_file", "")
    monkeypatch.setattr(settings, "mcp_api_token", "m" * 48)
    monkeypatch.setenv("VERITAS_DEMO_MODE", "true")
    mcp_server._init_db()

    token = issue_execution_permit(
        private_pem,
        reviewer="sec-lead",
        approval_method="human",
        change_id="CR-101",
        action="rotate-jwt-key",
        risk_level="high",
        run_id="run-102",
    )
    with pytest.raises(PermissionError):
        mcp_server.execute_change_request("CR-102", token, "run-102:CR-102", "m" * 48, "")
