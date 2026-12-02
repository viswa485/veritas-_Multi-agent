from __future__ import annotations

import hmac
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from pydantic import BaseModel, Field

from veritas.config import settings
from veritas.graph.state import HumanDecision
from veritas.graph.workflow import build_workflow

graph_app: Any = None
bearer_scheme = HTTPBearer(auto_error=False)


async def require_api_token(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> None:
    configured = settings.veritas_api_token
    if len(configured) < 32:
        raise HTTPException(status_code=503, detail="API authentication is not configured securely.")
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Bearer token required.")
    if not hmac.compare_digest(credentials.credentials, configured):
        raise HTTPException(status_code=401, detail="Invalid bearer token.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global graph_app
    checkpoint_path = Path(settings.checkpoint_db)
    if str(checkpoint_path) != ":memory:":
        checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    async with AsyncSqliteSaver.from_conn_string(settings.checkpoint_db) as saver:
        graph_app = build_workflow(saver)
        yield


app = FastAPI(
    title="VERITAS-Agent Control Plane",
    version="1.1.0",
    lifespan=lifespan,
    dependencies=[Depends(require_api_token)],
)


class StartRunRequest(BaseModel):
    user_request: str = Field(..., min_length=1, max_length=4000)


@app.post("/runs")
async def start_run(body: StartRunRequest) -> dict[str, Any]:
    run_id = str(uuid.uuid4())
    config = {"configurable": {"thread_id": run_id}}
    initial_state = {
        "run_id": run_id,
        "user_request": body.user_request,
        "change_record": None,
        "risk_assessment": None,
        "planned_action": None,
        "validation_errors": [],
        "retry_count": 0,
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


@app.post("/runs/{run_id}/resume")
async def resume_run(run_id: str, decision: HumanDecision) -> dict[str, Any]:
    config = {"configurable": {"thread_id": run_id}}
    snapshot = await graph_app.aget_state(config)
    if not snapshot.next:
        raise HTTPException(status_code=409, detail="Run is not paused at an interrupt.")
    output = await graph_app.ainvoke(Command(resume=decision.model_dump()), config=config)
    return {"run_id": run_id, "status": output["final_status"], "state": output}
