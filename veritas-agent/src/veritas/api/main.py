from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, status
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from pydantic import BaseModel, ConfigDict, Field

from veritas.config import settings
from veritas.graph.state import HumanDecision
from veritas.graph.workflow import build_workflow
from veritas.security import (
    load_key_material,
    require_private_key,
    require_public_key,
    resolve_api_principal,
    validate_rsa_key_pair,
)

graph_app: Any = None


def _validate_startup_configuration() -> None:
    approval_private = require_private_key(
        load_key_material(settings.veritas_approval_private_key, settings.veritas_approval_private_key_file, "VERITAS_APPROVAL_PRIVATE_KEY"),
        "VERITAS_APPROVAL_PRIVATE_KEY",
    )
    approval_public = require_public_key(
        load_key_material(settings.veritas_approval_public_key, settings.veritas_approval_public_key_file, "VERITAS_APPROVAL_PUBLIC_KEY"),
        "VERITAS_APPROVAL_PUBLIC_KEY",
    )
    validate_rsa_key_pair(approval_private, approval_public, "VERITAS approval signing")
    require_public_key(
        load_key_material(settings.a2a_signing_public_key, settings.a2a_signing_public_key_file, "A2A_SIGNING_PUBLIC_KEY"),
        "A2A_SIGNING_PUBLIC_KEY",
    )
    if len(settings.a2a_api_token) < 32:
        raise RuntimeError("A2A_API_TOKEN must contain at least 32 characters.")
    if len(settings.mcp_api_token) < 32:
        raise RuntimeError("MCP_API_TOKEN must contain at least 32 characters.")
    try:
        token_map = json.loads(settings.veritas_api_tokens_json)
    except json.JSONDecodeError as exc:
        raise RuntimeError("VERITAS_API_TOKENS_JSON must be valid JSON.") from exc
    if not isinstance(token_map, dict) or not token_map:
        raise RuntimeError("VERITAS_API_TOKENS_JSON must define at least one API identity.")
    if any(not isinstance(k, str) or not k.strip() or not isinstance(v, str) or len(v) < 32 for k, v in token_map.items()):
        raise RuntimeError("Every API identity must map to a token of at least 32 characters.")
    all_tokens = [*token_map.values(), settings.a2a_api_token, settings.mcp_api_token]
    if len(set(all_tokens)) != len(all_tokens):
        raise RuntimeError("API, A2A and MCP bearer tokens must all be unique.")
    try:
        reviewer_ids = json.loads(settings.veritas_reviewer_identities_json)
    except json.JSONDecodeError as exc:
        raise RuntimeError("VERITAS_REVIEWER_IDENTITIES_JSON must be a JSON array.") from exc
    if (
        not isinstance(reviewer_ids, list)
        or not reviewer_ids
        or any(not isinstance(identity, str) or identity not in token_map for identity in reviewer_ids)
        or len(set(reviewer_ids)) != len(reviewer_ids)
    ):
        raise RuntimeError("VERITAS_REVIEWER_IDENTITIES_JSON must list unique configured API identities.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global graph_app
    _validate_startup_configuration()
    checkpoint_path = Path(settings.checkpoint_db)
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    async with AsyncSqliteSaver.from_conn_string(str(checkpoint_path)) as saver:
        graph_app = build_workflow(saver)
        yield
    graph_app = None


app = FastAPI(
    title="VERITAS-Agent Control Plane",
    version="1.1.0",
    lifespan=lifespan,
)


class StartRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    user_request: str = Field(min_length=1, max_length=settings.max_request_chars)


class ResumeDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    decision: Literal["approve", "edit", "reject"]
    edited_change_id: str | None = Field(default=None, pattern=r"^CR-\d+$")
    comment: str = Field(min_length=10, max_length=1000)


async def authenticated_principal(
    authorization: str | None = Header(default=None),
) -> str:
    if not authorization or len(authorization) > 4096:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid bearer credential is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    scheme, separator, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not separator or not token.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer authentication is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = token.strip()
    try:
        return resolve_api_principal(token, settings.veritas_api_tokens_json)
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="API authentication is not configured.") from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


@app.get("/health/live")
async def liveness() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health/ready")
async def readiness() -> dict[str, str]:
    if graph_app is None:
        raise HTTPException(status_code=503, detail="Workflow engine is not ready.")
    return {"status": "ready"}


@app.post("/runs")
async def start_run(
    body: StartRunRequest,
    principal: str = Depends(authenticated_principal),
) -> dict[str, Any]:
    if graph_app is None:
        raise HTTPException(status_code=503, detail="Workflow engine is not ready.")
    run_id = str(uuid.uuid4())
    config = {"configurable": {"thread_id": run_id}}
    initial_state = {
        "run_id": run_id,
        "user_request": body.user_request,
        "requester": principal,
        "change_record": None,
        "risk_assessment": None,
        "planned_action": None,
        "validation_errors": [],
        "retry_count": 0,
        "edit_count": 0,
        "human_decision": None,
        "execution_result": None,
        "final_status": "pending",
        "trace": [],
    }
    output = await graph_app.ainvoke(initial_state, config=config)
    snapshot = await graph_app.aget_state(config)
    interrupted = bool(snapshot.next)
    return {
        "run_id": run_id,
        "status": "awaiting_human_review" if interrupted else output["final_status"],
        "interrupt_payload": snapshot.tasks[0].interrupts[0].value if interrupted else None,
        "state": output,
    }


@app.get("/runs/{run_id}")
async def get_run(
    run_id: str,
    principal: str = Depends(authenticated_principal),
) -> dict[str, Any]:
    if graph_app is None:
        raise HTTPException(status_code=503, detail="Workflow engine is not ready.")
    config = {"configurable": {"thread_id": run_id}}
    snapshot = await graph_app.aget_state(config)
    if not snapshot.values:
        raise HTTPException(status_code=404, detail="Run not found.")

    requester = snapshot.values.get("requester")
    try:
        reviewer_ids = json.loads(settings.veritas_reviewer_identities_json)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=503, detail="Reviewer roles are not configured.") from exc
    if principal != requester and principal not in reviewer_ids:
        raise HTTPException(status_code=403, detail="This identity cannot view the requested run.")

    return {
        "run_id": run_id,
        "status": "awaiting_human_review" if snapshot.next else snapshot.values.get("final_status", "unknown"),
        "next": list(snapshot.next),
        "state": snapshot.values,
    }


@app.post("/runs/{run_id}/resume")
async def resume_run(
    run_id: str,
    body: ResumeDecisionRequest,
    principal: str = Depends(authenticated_principal),
) -> dict[str, Any]:
    if graph_app is None:
        raise HTTPException(status_code=503, detail="Workflow engine is not ready.")
    config = {"configurable": {"thread_id": run_id}}
    snapshot = await graph_app.aget_state(config)
    if not snapshot.values:
        raise HTTPException(status_code=404, detail="Run not found.")
    if not snapshot.next:
        raise HTTPException(status_code=409, detail="Run is not paused at an interrupt.")
    if body.decision == "edit" and not body.edited_change_id:
        raise HTTPException(status_code=422, detail="edited_change_id is required for an edit decision.")
    try:
        reviewer_ids = json.loads(settings.veritas_reviewer_identities_json)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=503, detail="Reviewer roles are not configured.") from exc
    if principal not in reviewer_ids:
        raise HTTPException(status_code=403, detail="This identity is not authorised to make human-review decisions.")

    # Reviewer identity comes from the authenticated token map, never from request JSON.
    decision = HumanDecision(
        decision=body.decision,
        reviewer=principal,
        edited_change_id=body.edited_change_id,
        comment=body.comment,
    )
    output = await graph_app.ainvoke(Command(resume=decision.model_dump()), config=config)
    return {
        "run_id": run_id,
        "status": output["final_status"],
        "state": output,
    }
