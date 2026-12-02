from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import jwt

from services.mcp_server import server

SECRET = "test-approval-secret-that-is-at-least-32-bytes"
CHANGE_RECORDS = {
    "CR-101": {"id": "CR-101", "service": "auth-gateway", "action": "rotate-jwt-key", "risk_level": "high"},
    "CR-102": {"id": "CR-102", "service": "billing-api", "action": "scale-replicas-3", "risk_level": "low"},
    "CR-103": {"id": "CR-103", "service": "prod-db", "action": "drop-legacy-index", "risk_level": "critical"},
}


def _token(change_id: str, idempotency_key: str, subject: str = "security-lead") -> str:
    return jwt.encode(
        {
            "iss": "veritas-api",
            "aud": "veritas-mcp",
            "sub": subject,
            "change_id": change_id,
            "run_id": "test-run-123",
            "idempotency_key": idempotency_key,
            "change_fingerprint": server._change_fingerprint(CHANGE_RECORDS[change_id]),
            "scope": "change:execute",
            "exp": datetime.now(UTC) + timedelta(minutes=2),
        },
        SECRET,
        algorithm="HS256",
    )


def test_mcp_idempotency_is_persistent_and_key_bound(tmp_path, monkeypatch):
    monkeypatch.setenv("VERITAS_APPROVAL_SECRET", SECRET)
    monkeypatch.setattr(server, "DB_PATH", tmp_path / "ops.sqlite")
    server._init_db()
    token = _token("CR-101", "run-12345678")

    first = server.execute_change_request("CR-101", "security-lead", "run-12345678", token)
    replay = server.execute_change_request("CR-101", "security-lead", "run-12345678", token)
    conflict = server.execute_change_request("CR-102", "security-lead", "run-12345678", _token("CR-102", "run-12345678"))

    assert first["executed"] is True
    assert first["idempotent_replay"] is False
    assert replay["executed"] is True
    assert replay["idempotent_replay"] is True
    assert conflict["executed"] is False
    assert "another change" in conflict["error"]


def test_mcp_concurrent_requests_execute_once(tmp_path, monkeypatch):
    monkeypatch.setenv("VERITAS_APPROVAL_SECRET", SECRET)
    monkeypatch.setattr(server, "DB_PATH", tmp_path / "concurrent.sqlite")
    server._init_db()
    token = _token("CR-102", "parallel-12345678")

    def execute():
        return server.execute_change_request("CR-102", "security-lead", "parallel-12345678", token)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: execute(), range(8)))

    assert all(result["executed"] for result in results)
    assert sum(not result["idempotent_replay"] for result in results) == 1


def test_mcp_rejects_approval_for_another_change(tmp_path, monkeypatch):
    monkeypatch.setenv("VERITAS_APPROVAL_SECRET", SECRET)
    monkeypatch.setattr(server, "DB_PATH", tmp_path / "unauthorized.sqlite")
    server._init_db()

    result = server.execute_change_request(
        "CR-102", "security-lead", "unauthorized-123456", _token("CR-101", "unauthorized-123456")
    )

    assert result["executed"] is False
    assert "not authorized" in result["error"]



def test_mcp_rejects_change_modified_after_approval(tmp_path, monkeypatch):
    monkeypatch.setenv("VERITAS_APPROVAL_SECRET", SECRET)
    monkeypatch.setattr(server, "DB_PATH", tmp_path / "changed.sqlite")
    server._init_db()
    token = _token("CR-101", "changed-12345678")

    with server._connect() as conn:
        conn.execute(
            "UPDATE change_requests SET action = ? WHERE id = ?",
            ("delete-all-identities", "CR-101"),
        )

    result = server.execute_change_request(
        "CR-101", "security-lead", "changed-12345678", token
    )

    assert result["executed"] is False
    assert "changed after approval" in result["error"]
