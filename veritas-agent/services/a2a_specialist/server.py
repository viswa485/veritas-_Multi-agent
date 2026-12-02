from __future__ import annotations

import hmac
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

import jwt
from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from veritas.config import settings
from veritas.security import load_key_material, require_private_key

app = FastAPI(title="VERITAS A2A Risk-Analysis Specialist", version="1.1.0")


class A2ATaskParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=1, max_length=128)
    skill: Literal["assess_blast_radius"]
    payload: dict[str, Any]


class JsonRpcRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"] = "2.0"
    id: str = Field(min_length=1, max_length=128)
    method: Literal["tasks/send", "tasks/get"]
    params: dict[str, Any]


def _connect() -> sqlite3.Connection:
    path = Path(settings.a2a_task_db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tasks (
            task_id TEXT PRIMARY KEY,
            result_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    return conn


@contextmanager
def _connection():
    conn = _connect()
    try:
        yield conn
    finally:
        conn.close()


def _authenticate_rpc(authorization: str | None) -> None:
    if len(settings.a2a_api_token) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="A2A_API_TOKEN must contain at least 32 characters.",
        )
    expected = f"Bearer {settings.a2a_api_token}"
    if not authorization or not hmac.compare_digest(authorization, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A2A service authentication failed.",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/.well-known/agent-card.json")
def agent_card() -> dict[str, Any]:
    """Publish a short-lived, asymmetric JWS-signed Agent Card."""
    now = datetime.now(timezone.utc)
    card = {
        "protocolVersion": "1.0",
        "name": "veritas-risk-specialist",
        "description": "Independent deterministic blast-radius assessment specialist.",
        "url": settings.a2a_public_url,
        "capabilities": {"streaming": False, "pushNotifications": False},
        "skills": [
            {
                "id": "assess_blast_radius",
                "name": "Assess Operational Blast Radius",
                "inputModes": ["application/json"],
                "outputModes": ["application/json"],
            }
        ],
    }
    signed_claims = {
        **card,
        "iss": "veritas-risk-specialist",
        "aud": "veritas-orchestrator",
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=5),
    }
    private_key = require_private_key(
        load_key_material(settings.a2a_signing_private_key, settings.a2a_signing_private_key_file, "A2A_SIGNING_PRIVATE_KEY"),
        "A2A_SIGNING_PRIVATE_KEY",
    )
    signature = jwt.encode(signed_claims, private_key, algorithm="RS256")
    return {**card, "signature": {"alg": "RS256", "jws": signature}}


@app.post("/rpc")
def handle_rpc(
    req: JsonRpcRequest,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _authenticate_rpc(authorization)

    if req.method == "tasks/get":
        task_id = req.params.get("task_id")
        if not isinstance(task_id, str) or not task_id:
            raise HTTPException(status_code=422, detail="A task_id is required.")
        with _connection() as conn:
            row = conn.execute(
                "SELECT result_json FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Task not found.")
        return {"jsonrpc": "2.0", "id": req.id, "result": json.loads(row["result_json"])}

    params = A2ATaskParams(**req.params)
    payload = params.payload
    service = str(payload.get("service", "")).lower()
    action = str(payload.get("action", "")).lower()
    declared_risk = str(payload.get("risk_level", "unknown")).lower()

    score = 0.2
    reasons: list[str] = []
    if "prod" in service or "auth" in service or "identity" in service:
        score += 0.4
        reasons.append("production or identity boundary")
    if any(word in action for word in ("drop", "delete", "rotate", "migrate", "revoke", "disable")):
        score += 0.35
        reasons.append("potentially destructive or credential-mutating operation")
    if declared_risk in {"high", "critical"}:
        score = max(score, 0.85)
        reasons.append(f"declared risk={declared_risk}")
    elif declared_risk == "medium":
        score = max(score, 0.7)
        reasons.append("declared medium risk requires additional review")
    elif declared_risk not in {"low"}:
        score = 1.0
        reasons.append("unknown risk classification fails closed")

    score = round(min(score, 1.0), 2)
    requires_human = score >= 0.7 or declared_risk != "low"

    task_record = {
        "task_id": params.task_id,
        "status": {
            "state": "completed",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
        "artifacts": [
            {
                "name": "risk_assessment",
                "data": {
                    "blast_radius_score": score,
                    "requires_human_approval": requires_human,
                    "rationale": reasons or ["declared low-risk, non-destructive operation"],
                },
            }
        ],
    }
    with _connection() as conn:
        conn.execute(
            """
            INSERT INTO tasks (task_id, result_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                result_json = excluded.result_json,
                updated_at = excluded.updated_at
            """,
            (params.task_id, json.dumps(task_record, sort_keys=True), datetime.now(timezone.utc).isoformat()),
        )
    return {"jsonrpc": "2.0", "id": req.id, "result": task_record}
