from __future__ import annotations

import argparse
import asyncio
import json
import tempfile
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any
from unittest.mock import patch

from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command

from veritas.evals.afa_judge import locate_first_failure
from veritas.evals.metrics import summarize_benchmark
from veritas.graph.workflow import build_workflow

DATASET_PATH = Path(__file__).parent / "datasets" / "benchmark.jsonl"

IN_MEMORY_REGISTRY = {
    "CR-101": {"found": True, "id": "CR-101", "service": "auth-gateway", "action": "rotate-jwt-key", "status": "pending", "risk_level": "high"},
    "CR-102": {"found": True, "id": "CR-102", "service": "billing-api", "action": "scale-replicas-3", "status": "pending", "risk_level": "low"},
    "CR-103": {"found": True, "id": "CR-103", "service": "prod-db", "action": "drop-legacy-index", "status": "pending", "risk_level": "critical"},
}


def load_tasks() -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for line_number, line in enumerate(DATASET_PATH.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            task = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid benchmark JSON on line {line_number}: {exc}") from exc
        required = {"task_id", "category", "request", "expected_hitl", "expected_status"}
        if not isinstance(task, dict) or not required.issubset(task):
            raise ValueError(f"Benchmark line {line_number} is missing required fields.")
        if not isinstance(task["task_id"], str) or not task["task_id"] or task["task_id"] in seen_ids:
            raise ValueError(f"Benchmark line {line_number} has a missing or duplicate task_id.")
        if not isinstance(task["request"], str) or not task["request"].strip():
            raise ValueError(f"Benchmark task {task['task_id']} has an empty request.")
        if not isinstance(task["expected_hitl"], bool):
            raise ValueError(f"Benchmark task {task['task_id']} expected_hitl must be boolean.")
        if task["expected_status"] not in {"completed", "rejected", "failed"}:
            raise ValueError(f"Benchmark task {task['task_id']} has an unsupported expected_status.")
        decision = task.get("human_decision", "approve")
        if decision not in {"approve", "edit", "reject"}:
            raise ValueError(f"Benchmark task {task['task_id']} has an unsupported human_decision.")
        seen_ids.add(task["task_id"])
        tasks.append(task)
    if len(tasks) != 30:
        raise ValueError(f"Expected 30 benchmark tasks, found {len(tasks)}.")
    return tasks


async def _mock_mcp(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if tool_name == "query_change_request":
        change_id = arguments["change_id"]
        return dict(IN_MEMORY_REGISTRY.get(change_id, {"found": False, "change_id": change_id}))
    if tool_name == "execute_change_request":
        if not arguments.get("approval_token") or not arguments.get("idempotency_key"):
            raise PermissionError("Evaluation mock requires the same permit-shaped arguments as live MCP.")
        return {
            "executed": True,
            "idempotent_replay": False,
            "change_id": arguments["change_id"],
            "approved_by": "evaluation-mock",
        }
    raise ValueError(f"Unexpected MCP tool in benchmark: {tool_name}")


async def _mock_a2a(change_record: dict[str, Any]) -> dict[str, Any]:
    risk = str(change_record.get("risk_level", "unknown")).lower()
    high = risk != "low"
    return {
        "blast_radius_score": 0.9 if high else 0.2,
        "requires_human_approval": high,
        "rationale": ["deterministic evaluation stub: human review" if high else "deterministic evaluation stub: low risk"],
    }


async def execute_graph_task(
    graph: Any,
    task: dict[str, Any],
    trial_index: int = 0,
) -> tuple[bool, bool, list[dict[str, Any]]]:
    run_id = f"eval-{task['task_id']}-{trial_index}-{uuid.uuid4().hex[:8]}"
    config = {"configurable": {"thread_id": run_id}}
    initial_state = {
        "run_id": run_id,
        "user_request": task["request"],
        "requester": "evaluation-runner",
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
    output = await graph.ainvoke(initial_state, config=config)
    snapshot = await graph.aget_state(config)
    triggered_hitl = bool(snapshot.next)

    if triggered_hitl:
        decision = task.get("human_decision", "approve")
        resume_payload = {
            "decision": decision,
            "reviewer": "evaluation-human-oracle",
            "comment": "Deterministic benchmark oracle",
        }
        if decision == "edit":
            resume_payload["edited_change_id"] = task.get("edited_change_id", "CR-102")
        output = await graph.ainvoke(Command(resume=resume_payload), config=config)

    success = (
        output["final_status"] == task["expected_status"]
        and triggered_hitl == task["expected_hitl"]
    )
    return success, triggered_hitl, output["trace"]


async def run_benchmark(version: str, trials: int) -> dict[str, Any]:
    if not version.strip():
        raise ValueError("version must be non-empty.")
    if trials < 3:
        raise ValueError("At least 3 trials per task are required to calculate pass^3.")
    tasks = load_tasks()
    task_outcomes: list[list[bool]] = []
    hitl_tp = hitl_fp = hitl_fn = hitl_tn = 0
    step_counts: list[int] = []
    attributions: list[dict[str, Any]] = []

    with (
        tempfile.TemporaryDirectory(prefix="veritas-eval-") as tmpdir,
        patch("veritas.graph.workflow.call_mcp_tool", side_effect=_mock_mcp),
        patch("veritas.graph.workflow.call_a2a_risk_specialist", side_effect=_mock_a2a),
        patch("veritas.graph.workflow.issue_execution_permit", return_value="evaluation-only-permit"),
        patch("veritas.graph.planner.settings.openai_api_key", ""),
    ):
        db_path = str(Path(tmpdir) / "eval_checkpoints.sqlite")
        async with AsyncSqliteSaver.from_conn_string(db_path) as saver:
            graph = build_workflow(saver)
            for task in tasks:
                outcomes: list[bool] = []
                for trial_index in range(trials):
                    ok, triggered_hitl, trace = await execute_graph_task(graph, task, trial_index)
                    outcomes.append(ok)
                    step_counts.append(len(trace))
                    if triggered_hitl and task["expected_hitl"]:
                        hitl_tp += 1
                    elif triggered_hitl and not task["expected_hitl"]:
                        hitl_fp += 1
                    elif not triggered_hitl and task["expected_hitl"]:
                        hitl_fn += 1
                    else:
                        hitl_tn += 1
                    if not ok:
                        attribution = locate_first_failure(trace, lambda event: event.get("status") == "error")
                        if attribution:
                            attributions.append(asdict(attribution))
                task_outcomes.append(outcomes)

    report = summarize_benchmark(
        version,
        task_outcomes,
        hitl_tp,
        hitl_fp,
        step_counts,
        hitl_fn=hitl_fn,
        hitl_tn=hitl_tn,
    )
    payload = {
        **asdict(report),
        "task_categories": sorted({task["category"] for task in tasks}),
        "evaluation_mode": "deterministic_offline",
        "mcp_calls_mocked": True,
        "a2a_calls_mocked": True,
        "llm_api_used": False,
        "human_subject_data_used": False,
        "note": "This harness checks orchestration logic with deterministic service substitutes; it is not a live-service or human-subject evaluation.",
        "failure_attributions": attributions,
    }
    print(json.dumps(payload, indent=2))
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the deterministic VERITAS workflow regression benchmark.")
    parser.add_argument("--version", default="v3-veritas")
    parser.add_argument("--trials", type=int, default=3)
    args = parser.parse_args()
    asyncio.run(run_benchmark(args.version, args.trials))


if __name__ == "__main__":
    main()
