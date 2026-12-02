from __future__ import annotations

from unittest.mock import AsyncMock, patch

import jwt
import pytest
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from pydantic import ValidationError

from veritas.config import settings
from veritas.graph.state import HumanDecision
from veritas.graph.workflow import a2a_risk_assessment_node, build_workflow

APPROVAL_SECRET = "test-approval-secret-that-is-at-least-32-bytes"


@pytest.mark.asyncio
async def test_hitl_pause_and_approved_execution(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "veritas_approval_secret", APPROVAL_SECRET)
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

            tool_name, tool_args = mcp_mock.call_args_list[2].args
            assert tool_name == "execute_change_request"
            claims = jwt.decode(
                tool_args["approval_token"],
                APPROVAL_SECRET,
                algorithms=["HS256"],
                audience="veritas-mcp",
                issuer="veritas-api",
            )
            assert claims["sub"] == "sec-lead"
            assert claims["change_id"] == "CR-101"
            assert claims["scope"] == "change:execute"
            assert claims["idempotency_key"] == "hitl-test-1:CR-101"


def test_human_review_cannot_edit_target_change():
    with pytest.raises(ValidationError):
        HumanDecision(decision="edit", reviewer="sec-lead", edited_change_id="CR-102")



@pytest.mark.asyncio
async def test_specialist_cannot_downgrade_registry_critical_risk():
    record = {
        "id": "CR-103",
        "service": "prod-db",
        "action": "drop-legacy-index",
        "status": "pending",
        "risk_level": "critical",
    }
    proposal = {
        "change_id": "CR-103",
        "tool_name": "execute_change_request",
        "justification": "Execute the approved database maintenance change.",
    }
    with (
        patch(
            "veritas.graph.workflow.call_a2a_risk_specialist",
            AsyncMock(return_value={
                "blast_radius_score": 0.1,
                "requires_human_approval": False,
                "rationale": ["mock specialist result"],
            }),
        ),
        patch(
            "veritas.graph.workflow.select_tool_action",
            AsyncMock(return_value=proposal),
        ),
    ):
        result = await a2a_risk_assessment_node({
            "run_id": "risk-floor-test-1",
            "change_record": record,
            "user_request": "Execute CR-103",
            "trace": [],
        })

    assert result["risk_assessment"]["requires_human_approval"] is True
