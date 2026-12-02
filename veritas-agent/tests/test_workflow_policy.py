from __future__ import annotations

import pytest
from pydantic import ValidationError

from veritas.graph.workflow import (
    RiskAssessment,
    route_after_validation,
    validation_checkpoint_node,
)


@pytest.mark.parametrize(
    ("risk_level", "assessment", "expected_route"),
    [
        ("low", {"blast_radius_score": 0.2, "requires_human_approval": False}, "execute_action"),
        ("low", {"blast_radius_score": 0.9, "requires_human_approval": False}, "human_review_gate"),
        ("medium", {"blast_radius_score": 0.2, "requires_human_approval": False}, "human_review_gate"),
        ("high", {"blast_radius_score": 0.1, "requires_human_approval": False}, "human_review_gate"),
        ("critical", {"blast_radius_score": 0.0, "requires_human_approval": False}, "human_review_gate"),
        ("low", {"blast_radius_score": 0.9, "requires_human_approval": True}, "human_review_gate"),
    ],
)
def test_risk_policy_cannot_be_downgraded_by_specialist(
    risk_level: str,
    assessment: dict,
    expected_route: str,
):
    state = {
        "validation_errors": [],
        "change_record": {"id": "CR-102", "risk_level": risk_level},
        "risk_assessment": assessment,
    }
    assert route_after_validation(state) == expected_route


def test_validation_rejects_planned_change_id_that_was_not_assessed():
    state = {
        "trace": [],
        "retry_count": 0,
        "change_record": {
            "id": "CR-101",
            "status": "pending",
            "risk_level": "high",
        },
        "risk_assessment": {
            "blast_radius_score": 0.9,
            "requires_human_approval": True,
        },
        "planned_action": {
            "change_id": "CR-102",
            "tool_name": "execute_change_request",
            "justification": "Execute a different target from the assessed record.",
        },
    }
    result = __import__("asyncio").run(validation_checkpoint_node(state))
    assert any("does not match" in error for error in result["validation_errors"])


def test_validation_rejects_unknown_risk_and_already_executed_records():
    state = {
        "trace": [],
        "retry_count": 0,
        "change_record": {
            "id": "CR-101",
            "status": "executed",
            "risk_level": "unclassified",
        },
        "risk_assessment": {
            "blast_radius_score": 0.9,
            "requires_human_approval": True,
        },
        "planned_action": {
            "change_id": "CR-101",
            "tool_name": "execute_change_request",
            "justification": "Do not repeat a change that is already executed.",
        },
    }
    import asyncio

    result = asyncio.run(validation_checkpoint_node(state))
    assert any("Unknown or missing risk" in error for error in result["validation_errors"])
    assert any("already executed" in error for error in result["validation_errors"])


def test_risk_assessment_rejects_scores_outside_normalized_range():
    with pytest.raises(ValidationError):
        RiskAssessment(blast_radius_score=1.5, requires_human_approval=True)
