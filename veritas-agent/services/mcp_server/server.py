from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("veritas-tool-server", host="0.0.0.0", port=8001)

DB_PATH = Path("/tmp/veritas_ops.db")


def _init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS change_requests (
                id TEXT PRIMARY KEY,
                service TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_level TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO change_requests (id, service, action, status, risk_level)
            VALUES
              ('CR-101', 'auth-gateway', 'rotate-jwt-key', 'pending', 'high'),
              ('CR-102', 'billing-api', 'scale-replicas-3', 'pending', 'low'),
              ('CR-103', 'prod-db', 'drop-legacy-index', 'pending', 'critical')
            """
        )


_init_db()


@mcp.tool()
def query_change_request(change_id: str) -> dict[str, Any]:
    """Read-only lookup of an operational change request by ID."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM change_requests WHERE id = ?", (change_id,)
        ).fetchone()
    if not row:
        return {"found": False, "change_id": change_id}
    return {"found": True, **dict(row)}


@mcp.tool()
def execute_change_request(
    change_id: str,
    approved_by: str,
    idempotency_key: str,
) -> dict[str, Any]:
    """
    State-mutating execution of a change request.
    High/critical actions MUST pass HITL review before calling this tool.
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM change_requests WHERE id = ?", (change_id,)
        ).fetchone()
        if not row:
            return {"executed": False, "error": f"Unknown change_id: {change_id}"}
        if row["status"] == "executed":
            return {
                "executed": True,
                "idempotent_replay": True,
                "change_id": change_id,
                "approved_by": approved_by,
            }
        conn.execute(
            "UPDATE change_requests SET status = 'executed' WHERE id = ?",
            (change_id,),
        )
    return {
        "executed": True,
        "idempotent_replay": False,
        "change_id": change_id,
        "service": row["service"],
        "action": row["action"],
        "approved_by": approved_by,
        "idempotency_key": idempotency_key,
    }


@mcp.resource("veritas://policy/risk-matrix")
def get_risk_matrix() -> str:
    """Returns machine-readable operational risk thresholds."""
    return json.dumps(
        {
            "low": {"requires_hitl": False, "max_retries": 2},
            "medium": {"requires_hitl": False, "max_retries": 2},
            "high": {"requires_hitl": True, "max_retries": 1},
            "critical": {"requires_hitl": True, "max_retries": 0},
        }
    )


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
