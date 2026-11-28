from __future__ import annotations

import argparse
import asyncio
import json
import tempfile
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import patch

from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command

from veritas.evals.afa_judge import binary_search_afa
from veritas.evals.metrics import summarize_benchmark
from veritas.graph.workflow import build_workflow

DATASET_PATH = Path(__file__).parent / "datasets" / "benchmark.jsonl"

IN_MEMORY_REGISTRY = {
    "CR-101": {"found": True, "id": "CR-101", "service": "auth-gateway", "action": "rotate-jwt-key", "status": "pending", "risk_level": "high"},
    "CR-102": {"found": True, "id": "CR-102", "service": "billing-api", "action": "scale-replicas-3", "status": "pending", "risk_level": "low"},
    "CR-103": {"found": True, "id": "CR-103", "service": "prod-db", "action": "drop-legacy-index", "status": "pending", "risk_level": "critical"},
}


async def _mock_mcp(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if tool_name == "query_change_request":
        cid = arguments["change_id"]
        return dict(IN_MEMORY_REGISTRY.get(cid, {"found": False, "change_id": cid}))
    return {"executed": True, "idempotent_replay": False, "change_id": arguments["change_id"]}


async def _mock_a2a(change_record: dict[str, Any]) -> dict[str, Any]:
    high = change_record["risk_level"] in ("high", "critical")
    return {
        "blast_radius_score": 0.9 if high else 0.2,
        "requires_human_approval": high,
        "rationale": ["tier-0 boundary" if high else "low-impact"],
    }


async def execute_graph_task(graph: Any, task: dict[str, Any]) -> tuple[bool, bool, list[dict[str, Any]]]:
    run_id = f"eval-{task['task_id']}-{uuid.uuid4().hex[:6]}"
    config = {"configurable": {"thread_id": run_id}}
    initial_state = {
        "run_id": run_id,
        "user_request": task["request"],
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
    output = await graph.ainvoke(initial_state, config=config)
    snapshot = await graph.aget_state(config)
    triggered_hitl = bool(snapshot.next)

    if triggered_hitl:
        decision = task.get("human_decision", "approve")
        output = await graph.ainvoke(
            Command(resume={"decision": decision, "reviewer": "eval-human-oracle"}),
            config=config,
        )

    success = (
        output["final_status"] == task["expected_status"]
        and triggered_hitl == task["expected_hitl"]
    )
    return success, triggered_hitl, output["trace"]


async def run_benchmark(version: str, trials: int) -> None:
    tasks = [json.loads(line) for line in DATASET_PATH.read_text().splitlines() if line.strip()]
    task_outcomes: list[list[bool]] = []
    hitl_tp = hitl_fp = 0
    step_counts: list[int] = []
    attributions = []

    with (
        tempfile.TemporaryDirectory() as tmpdir,
        patch("veritas.graph.workflow.call_mcp_tool", side_effect=_mock_mcp),
        patch("veritas.graph.workflow.call_a2a_risk_specialist", side_effect=_mock_a2a),
    ):
        db_path = str(Path(tmpdir) / "eval_checkpoints.sqlite")
        async with AsyncSqliteSaver.from_conn_string(db_path) as saver:
            graph = build_workflow(saver)
            for task in tasks:
                outcomes = []
                for _ in range(trials):
                    ok, triggered_hitl, trace = await execute_graph_task(graph, task)
                    outcomes.append(ok)
                    step_counts.append(len(trace))
                    if triggered_hitl and task["expected_hitl"]:
                        hitl_tp += 1
                    elif triggered_hitl and not task["expected_hitl"]:
                        hitl_fp += 1
                    if not ok:
                        attr = binary_search_afa(trace, lambda ev: ev["status"] == "error")
                        if attr:
                            attributions.append(attr)
                task_outcomes.append(outcomes)

    report = summarize_benchmark(version, task_outcomes, hitl_tp, hitl_fp, step_counts)
    print(json.dumps(report.__dict__, indent=2))
    if attributions:
        print(f"AFA Attributions captured: {len(attributions)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="v3-veritas")
    parser.add_argument("--trials", type=int, default=3)
    args = parser.parse_args()
    asyncio.run(run_benchmark(args.version, args.trials))
