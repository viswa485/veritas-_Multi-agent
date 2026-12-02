from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from pydantic import ValidationError

from veritas.graph.state import HumanDecision
from veritas.graph.workflow import build_workflow


@pytest.mark.asyncio
async def test_hitl_pause_and_idempotent_resume(tmp_path):
    db_path = str(tmp_path / "checkpoints.sqlite")
    record = {
        "found": True, "id": "CR-101", "service": "auth-gateway",
        "action": "rotate-jwt-key", "status": "pending", "risk_level": "high",
    }
    mcp_mock = AsyncMock(side_effect=[
        record, record,
        {"executed": True, "idempotent_replay": False, "change_id": "CR-101"},
    ])
    a2a_mock = AsyncMock(return_value={
        "blast_radius_score": 0.95,
        "requires_human_approval": True,
        "rationale": ["tier-0"],
    })

    with (
        patch("veritas.graph.workflow.call_mcp_tool", mcp_mock),
        patch("veritas.graph.workflow.call_a2a_risk_specialist", a2a_mock),
    ):
        async with AsyncSqliteSaver.from_conn_string(db_path) as saver:
            graph = build_workflow(saver)
            config = {"configurable": {"thread_id": "hitl-test-1"}}
            initial = {
                "run_id": "hitl-test-1",
                "user_request": "Execute CR-101",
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

            await graph.ainvoke(initial, config=config)
            snapshot = await graph.aget_state(config)
            assert snapshot.next == ("human_review_gate",)
            assert mcp_mock.call_count == 1

            final_state = await graph.ainvoke(
                Command(resume={"decision": "approve", "reviewer": "sec-lead"}),
                config=config,
            )
            assert final_state["final_status"] == "completed"
            assert mcp_mock.call_count == 3


def test_human_review_cannot_edit_target_change():
    with pytest.raises(ValidationError):
        HumanDecision(decision="edit", reviewer="sec-lead", edited_change_id="CR-102")
