from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from services.mcp_server import server


def test_mcp_idempotency_is_persistent_and_key_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "DB_PATH", tmp_path / "ops.sqlite")
    server._init_db()

    first = server.execute_change_request("CR-101", "security-lead", "run-12345678")
    replay = server.execute_change_request("CR-101", "security-lead", "run-12345678")
    conflict = server.execute_change_request("CR-102", "security-lead", "run-12345678")

    assert first["executed"] is True
    assert first["idempotent_replay"] is False
    assert replay["executed"] is True
    assert replay["idempotent_replay"] is True
    assert conflict["executed"] is False
    assert "another change" in conflict["error"]


def test_mcp_concurrent_requests_execute_once(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "DB_PATH", tmp_path / "concurrent.sqlite")
    server._init_db()

    def execute():
        return server.execute_change_request("CR-102", "ops-lead", "parallel-12345678")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: execute(), range(8)))

    assert all(result["executed"] for result in results)
    assert sum(not result["idempotent_replay"] for result in results) == 1
