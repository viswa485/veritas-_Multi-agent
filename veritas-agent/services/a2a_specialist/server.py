from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

import jwt
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="VERITAS A2A Risk-Analysis Specialist", version="1.0.0")



class A2ATaskParams(BaseModel):
    task_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    skill: str
    payload: dict[str, Any]


class JsonRpcRequest(BaseModel):
    jsonrpc: Literal["2.0"] = "2.0"
    id: str
    method: Literal["tasks/send", "tasks/get"]
    params: dict[str, Any]


TASKS_STORE: dict[str, dict[str, Any]] = {}


@app.get("/.well-known/agent-card.json")
def agent_card() -> dict[str, Any]:
    """A2A v1.0 Agent Card with JWS signature for spoof-resistant discovery."""
    card = {
        "protocolVersion": "1.0",
        "name": "veritas-risk-specialist",
        "description": "Independent blast-radius and compliance assessment specialist agent.",
        "url": os.getenv("A2A_PUBLIC_URL", "http://localhost:8002/rpc"),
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
    signing_secret = os.getenv("A2A_SIGNING_SECRET", "")
    if len(signing_secret) < 32:
        raise HTTPException(status_code=503, detail="A2A signing secret is not configured securely.")
    signature = jwt.encode(card, signing_secret, algorithm="HS256")
    return {**card, "signature": {"alg": "HS256", "jws": signature}}


@app.post("/rpc")
def handle_rpc(req: JsonRpcRequest) -> dict[str, Any]:
    if req.method == "tasks/get":
        task_id = req.params.get("task_id")
        if task_id not in TASKS_STORE:
            raise HTTPException(status_code=404, detail="Task not found")
        return {"jsonrpc": "2.0", "id": req.id, "result": TASKS_STORE[task_id]}

    params = A2ATaskParams(**req.params)
    if params.skill != "assess_blast_radius":
        raise HTTPException(status_code=400, detail=f"Unsupported skill: {params.skill}")

    service = str(params.payload.get("service", "")).lower()
    action = str(params.payload.get("action", "")).lower()
    declared_risk = str(params.payload.get("risk_level", "medium")).lower()

    score = 0.2
    reasons: list[str] = []
    if "prod" in service or "auth" in service:
        score += 0.4
        reasons.append("tier-0 production or identity boundary")
    if any(k in action for k in ("drop", "delete", "rotate", "migrate")):
        score += 0.35
        reasons.append("irreversible or credential-mutating operation")
    if declared_risk in ("high", "critical"):
        score = max(score, 0.85)
        reasons.append(f"declared risk={declared_risk}")

    score = round(min(score, 1.0), 2)
    requires_human = score >= 0.7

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
                    "rationale": reasons or ["standard low-impact operational change"],
                },
            }
        ],
    }
    TASKS_STORE[params.task_id] = task_record
    return {"jsonrpc": "2.0", "id": req.id, "result": task_record}
