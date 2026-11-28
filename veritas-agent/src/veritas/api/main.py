from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from pydantic import BaseModel

from veritas.config import settings
from veritas.graph.state import HumanDecision
from veritas.graph.workflow import build_workflow

graph_app: Any = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global graph_app
    async with AsyncSqliteSaver.from_conn_string(settings.checkpoint_db) as saver:
        graph_app = build_workflow(saver)
        yield


app = FastAPI(title="VERITAS-Agent Control Plane", version="1.0.0", lifespan=lifespan)


class StartRunRequest(BaseModel):
    user_request: str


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
    return {
        "run_id": run_id,
        "status": output["final_status"],
        "state": output,
    }
