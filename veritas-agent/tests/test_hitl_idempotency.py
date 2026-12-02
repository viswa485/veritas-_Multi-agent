from __future__ import annotations

from unittest.mock import AsyncMock, patch

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command

from veritas.config import settings
from veritas.graph.workflow import build_workflow


def make_rsa_pair() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


def initial_state(run_id: str, user_request: str = "Execute CR-101") -> dict:
    return {
        "run_id": run_id,
        "user_request": user_request,
        "requester": "operator",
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


@pytest.mark.asyncio
async def test_hitl_pause_and_resume_issues_scoped_permit(tmp_path, monkeypatch):
    private_pem, public_pem = make_rsa_pair()
    monkeypatch.setattr(settings, "veritas_approval_private_key", private_pem)
    db_path = str(tmp_path / "checkpoints.sqlite")
    mcp_mock = AsyncMock(
        side_effect=[
            {"found": True, "id": "CR-101", "service": "auth-gateway", "action": "rotate-jwt-key", "status": "pending", "risk_level": "high"},
            {"executed": True, "idempotent_replay": False, "change_id": "CR-101"},
        ]
    )
    a2a_mock = AsyncMock(
        return_value={"blast_radius_score": 0.95, "requires_human_approval": True, "rationale": ["tier-0"]}
    )

    with (
        patch("veritas.graph.workflow.call_mcp_tool", mcp_mock),
        patch("veritas.graph.workflow.call_a2a_risk_specialist", a2a_mock),
    ):
        async with AsyncSqliteSaver.from_conn_string(db_path) as saver:
            graph = build_workflow(saver)
            config = {"configurable": {"thread_id": "hitl-test-1"}}
            await graph.ainvoke(initial_state("hitl-test-1"), config=config)
            snapshot = await graph.aget_state(config)
            assert snapshot.next == ("human_review_gate",)
            assert mcp_mock.await_count == 1

            final_state = await graph.ainvoke(
                Command(resume={
                    "decision": "approve",
                    "reviewer": "sec-lead",
                    "comment": "Reviewed the proposed change",
                }),
                config=config,
            )
            assert final_state["final_status"] == "completed"
            assert mcp_mock.await_count == 2

            execution_arguments = mcp_mock.await_args_list[-1].args[1]
            claims = jwt.decode(
                execution_arguments["approval_token"],
                public_pem,
                algorithms=["RS256"],
                issuer="veritas-api",
                audience="veritas-mcp",
            )
            assert claims["sub"] == "sec-lead"
            assert claims["change_id"] == "CR-101"
            assert claims["approval_method"] == "human"
            assert execution_arguments["idempotency_key"] == "hitl-test-1:CR-101"


@pytest.mark.asyncio
async def test_human_edit_reloads_and_reassesses_new_target(tmp_path, monkeypatch):
    private_pem, public_pem = make_rsa_pair()
    monkeypatch.setattr(settings, "veritas_approval_private_key", private_pem)
    db_path = str(tmp_path / "edit-checkpoints.sqlite")
    mcp_mock = AsyncMock(
        side_effect=[
            {"found": True, "id": "CR-101", "service": "auth-gateway", "action": "rotate-jwt-key", "status": "pending", "risk_level": "high"},
            {"found": True, "id": "CR-102", "service": "billing-api", "action": "scale-replicas-3", "status": "pending", "risk_level": "low"},
            {"executed": True, "idempotent_replay": False, "change_id": "CR-102"},
        ]
    )
    a2a_mock = AsyncMock(
        side_effect=[
            {"blast_radius_score": 0.95, "requires_human_approval": True, "rationale": ["identity boundary"]},
            {"blast_radius_score": 0.2, "requires_human_approval": False, "rationale": ["low risk"]},
        ]
    )

    with (
        patch("veritas.graph.workflow.call_mcp_tool", mcp_mock),
        patch("veritas.graph.workflow.call_a2a_risk_specialist", a2a_mock),
    ):
        async with AsyncSqliteSaver.from_conn_string(db_path) as saver:
            graph = build_workflow(saver)
            config = {"configurable": {"thread_id": "edit-test-1"}}
            await graph.ainvoke(initial_state("edit-test-1"), config=config)
            snapshot = await graph.aget_state(config)
            assert snapshot.next == ("human_review_gate",)

            final_state = await graph.ainvoke(
                Command(resume={
                    "decision": "edit",
                    "reviewer": "sec-lead",
                    "edited_change_id": "CR-102",
                    "comment": "Use the corrected change request",
                }),
                config=config,
            )
            assert final_state["final_status"] == "completed"
            assert a2a_mock.await_count == 2
            query_ids = [
                call.args[1]["change_id"]
                for call in mcp_mock.await_args_list
                if call.args[0] == "query_change_request"
            ]
            assert query_ids == ["CR-101", "CR-102"]

            execution_arguments = mcp_mock.await_args_list[-1].args[1]
            claims = jwt.decode(
                execution_arguments["approval_token"],
                public_pem,
                algorithms=["RS256"],
                issuer="veritas-api",
                audience="veritas-mcp",
            )
            assert claims["change_id"] == "CR-102"
            assert claims["approval_method"] == "low_risk_policy"
            assert execution_arguments["idempotency_key"] == "edit-test-1:CR-102"
