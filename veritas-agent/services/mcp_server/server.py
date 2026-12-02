from __future__ import annotations

import hmac
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from veritas.config import settings
from veritas.security import load_key_material, verify_execution_permit

mcp = FastMCP(
    "veritas-tool-server",
    host=settings.mcp_bind_host,
    port=settings.mcp_port,
)

DB_PATH = Path(settings.mcp_db_path)


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def _connection():
    conn = _connect()
    try:
        yield conn
    finally:
        conn.close()


def _init_db() -> None:
    with _connection() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS change_requests (
                id TEXT PRIMARY KEY,
                service TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('pending', 'executed')),
                risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical'))
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS execution_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                change_id TEXT NOT NULL REFERENCES change_requests(id),
                run_id TEXT NOT NULL,
                service TEXT NOT NULL,
                action TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                permit_jti TEXT NOT NULL UNIQUE,
                approved_by TEXT NOT NULL,
                approval_method TEXT NOT NULL,
                review_comment TEXT NOT NULL DEFAULT '',
                executed_at TEXT NOT NULL
            )
            """
        )
        columns = {row[1] for row in conn.execute("PRAGMA table_info(execution_events)").fetchall()}
        migrations = {
            "run_id": "ALTER TABLE execution_events ADD COLUMN run_id TEXT NOT NULL DEFAULT ''",
            "service": "ALTER TABLE execution_events ADD COLUMN service TEXT NOT NULL DEFAULT ''",
            "action": "ALTER TABLE execution_events ADD COLUMN action TEXT NOT NULL DEFAULT ''",
            "risk_level": "ALTER TABLE execution_events ADD COLUMN risk_level TEXT NOT NULL DEFAULT ''",
            "review_comment": "ALTER TABLE execution_events ADD COLUMN review_comment TEXT NOT NULL DEFAULT ''",
        }
        for column, statement in migrations.items():
            if column not in columns:
                conn.execute(statement)
        if os.getenv("VERITAS_DEMO_MODE", "false").lower() in {"1", "true", "yes"}:
            conn.executemany(
                """
                INSERT OR IGNORE INTO change_requests (id, service, action, status, risk_level)
                VALUES (?, ?, ?, 'pending', ?)
                """,
                [
                    ("CR-101", "auth-gateway", "rotate-jwt-key", "high"),
                    ("CR-102", "billing-api", "scale-replicas-3", "low"),
                    ("CR-103", "prod-db", "drop-legacy-index", "critical"),
                ],
            )


_init_db()


def _authenticate_service(service_token: str) -> None:
    if len(settings.mcp_api_token) < 32:
        raise PermissionError("MCP_API_TOKEN must contain at least 32 characters; refusing weak service authentication.")
    if not service_token or not hmac.compare_digest(service_token, settings.mcp_api_token):
        raise PermissionError("MCP service authentication failed.")


@mcp.tool()
def query_change_request(change_id: str, service_token: str) -> dict[str, Any]:
    """Read-only lookup of a change request by its identifier."""
    _authenticate_service(service_token)
    with _connection() as conn:
        row = conn.execute(
            "SELECT id, service, action, status, risk_level FROM change_requests WHERE id = ?",
            (change_id,),
        ).fetchone()
    if not row:
        return {"found": False, "change_id": change_id}
    return {"found": True, **dict(row)}


@mcp.tool()
def execute_change_request(
    change_id: str,
    approval_token: str,
    idempotency_key: str,
    service_token: str,
    review_comment: str = "",
) -> dict[str, Any]:
    """
    Atomically execute a local demo-record transition after verifying a short-lived,
    action-scoped RS256 permit issued by the authenticated VERITAS API.
    """
    _authenticate_service(service_token)
    if not approval_token or not idempotency_key:
        raise ValueError("A signed approval_token and idempotency_key are required.")

    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT id, service, action, status, risk_level FROM change_requests WHERE id = ?",
            (change_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Unknown change_id: {change_id}")

        claims = verify_execution_permit(
            approval_token,
            load_key_material(settings.veritas_approval_public_key, settings.veritas_approval_public_key_file, "VERITAS_APPROVAL_PUBLIC_KEY"),
            change_id=change_id,
            action=row["action"],
            risk_level=row["risk_level"],
            idempotency_key=idempotency_key,
            review_comment=review_comment,
        )

        prior_key = conn.execute(
            "SELECT change_id FROM execution_events WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if prior_key and prior_key["change_id"] != change_id:
            raise PermissionError("Idempotency key was already used for a different change request.")

        if row["status"] == "executed":
            if prior_key is None:
                raise RuntimeError(
                    "Change request is marked executed without a matching audit event; manual reconciliation is required."
                )
            conn.commit()
            return {
                "executed": True,
                "idempotent_replay": True,
                "change_id": change_id,
                "approved_by": claims["sub"],
            }

        if prior_key:
            raise RuntimeError(
                "An execution event exists while the change request is pending; refusing inconsistent state."
            )

        updated = conn.execute(
            "UPDATE change_requests SET status = 'executed' WHERE id = ? AND status = 'pending'",
            (change_id,),
        )
        if updated.rowcount != 1:
            raise RuntimeError("Change request state changed during execution; refusing non-atomic update.")

        conn.execute(
            """
            INSERT INTO execution_events
                (change_id, run_id, service, action, risk_level, idempotency_key,
                 permit_jti, approved_by, approval_method, review_comment, executed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                change_id,
                claims["run_id"],
                row["service"],
                row["action"],
                row["risk_level"],
                idempotency_key,
                claims["jti"],
                claims["sub"],
                claims["approval_method"],
                review_comment,
                datetime.now(UTC).isoformat(),
            ),
        )
        conn.commit()
        return {
            "executed": True,
            "idempotent_replay": False,
            "change_id": change_id,
            "service": row["service"],
            "action": row["action"],
            "approved_by": claims["sub"],
            "approval_method": claims["approval_method"],
            "idempotency_key": idempotency_key,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@mcp.resource("veritas://policy/risk-matrix")
def get_risk_matrix() -> str:
    """Returns the conservative risk policy used by the demo supervisor."""
    return json.dumps(
        {
            "low": {"requires_human": False},
            "medium": {"requires_human": True},
            "high": {"requires_human": True},
            "critical": {"requires_human": True},
        }
    )


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
