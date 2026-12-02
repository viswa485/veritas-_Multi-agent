from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import jwt
from jwt import InvalidTokenError
from mcp.server.fastmcp import FastMCP

# Bind to loopback by default. Expose the service only behind an authenticated gateway.
MCP_HOST = os.getenv("VERITAS_MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("VERITAS_MCP_PORT", "8001"))
DB_PATH = Path(os.getenv("VERITAS_OPS_DB", "./data/veritas_ops.sqlite"))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

mcp = FastMCP("veritas-tool-server", host=MCP_HOST, port=MCP_PORT)


def _change_fingerprint(record: Mapping[str, Any]) -> str:
    """Hash the fields that define the approved operational change."""
    material = {
        key: record[key]
        for key in ("id", "service", "action", "risk_level")
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def _init_db() -> None:
    with _connect() as conn:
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
            CREATE TABLE IF NOT EXISTS idempotency_records (
                idempotency_key TEXT PRIMARY KEY,
                change_id TEXT NOT NULL,
                response_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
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
    with _connect() as conn:
        row = conn.execute("SELECT * FROM change_requests WHERE id = ?", (change_id,)).fetchone()
    if not row:
        return {"found": False, "change_id": change_id}
    return {"found": True, **dict(row)}


@mcp.tool()
def execute_change_request(
    change_id: str,
    approved_by: str,
    idempotency_key: str,
    approval_token: str,
) -> dict[str, Any]:
    """Atomically execute a pending change once per idempotency key."""
    if not approved_by or len(approved_by.strip()) < 2:
        return {"executed": False, "error": "A valid approver identity is required."}
    if not idempotency_key or len(idempotency_key.strip()) < 8:
        return {"executed": False, "error": "A valid idempotency key is required."}
    approval_secret = os.getenv("VERITAS_APPROVAL_SECRET", "")
    if len(approval_secret) < 32:
        return {"executed": False, "error": "Approval verification is not configured securely."}
    try:
        claims = jwt.decode(
            approval_token,
            approval_secret,
            algorithms=["HS256"],
            audience="veritas-mcp",
            issuer="veritas-api",
        )
    except InvalidTokenError:
        return {"executed": False, "error": "Approval token is invalid or expired."}
    if (
        claims.get("scope") != "change:execute"
        or claims.get("change_id") != change_id
        or claims.get("sub") != approved_by
        or not claims.get("run_id")
        or claims.get("idempotency_key") != idempotency_key
    ):
        return {"executed": False, "error": "Approval token is not authorized for this change."}

    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        previous = conn.execute(
            "SELECT change_id, response_json FROM idempotency_records WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if previous:
            if previous["change_id"] != change_id:
                conn.rollback()
                return {"executed": False, "error": "Idempotency key was already used for another change."}
            response = json.loads(previous["response_json"])
            response["idempotent_replay"] = True
            return response

        row = conn.execute(
            "SELECT * FROM change_requests WHERE id = ?", (change_id,)
        ).fetchone()
        if not row:
            conn.rollback()
            return {"executed": False, "error": f"Unknown change_id: {change_id}"}

        if claims.get("change_fingerprint") != _change_fingerprint(row):
            conn.rollback()
            return {"executed": False, "error": "Change details changed after approval; a new review is required."}

        if row["status"] != "pending":
            response = {
                "executed": row["status"] == "executed",
                "idempotent_replay": row["status"] == "executed",
                "change_id": change_id,
                "approved_by": approved_by,
                "error": None if row["status"] == "executed" else f"Change status is {row['status']}.",
            }
            conn.execute(
                "INSERT INTO idempotency_records (idempotency_key, change_id, response_json) VALUES (?, ?, ?)",
                (idempotency_key, change_id, json.dumps(response)),
            )
            return response

        conn.execute("UPDATE change_requests SET status = 'executed' WHERE id = ?", (change_id,))
        response = {
            "executed": True,
            "idempotent_replay": False,
            "change_id": change_id,
            "service": row["service"],
            "action": row["action"],
            "approved_by": approved_by,
            "idempotency_key": idempotency_key,
        }
        conn.execute(
            "INSERT INTO idempotency_records (idempotency_key, change_id, response_json) VALUES (?, ?, ?)",
            (idempotency_key, change_id, json.dumps(response)),
        )
        return response


@mcp.resource("veritas://policy/risk-matrix")
def get_risk_matrix() -> str:
    """Returns machine-readable operational risk thresholds."""
    return json.dumps({
        "low": {"requires_hitl": False, "max_retries": 2},
        "medium": {"requires_hitl": False, "max_retries": 2},
        "high": {"requires_hitl": True, "max_retries": 1},
        "critical": {"requires_hitl": True, "max_retries": 0},
    })


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
