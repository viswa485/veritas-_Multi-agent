from __future__ import annotations

import operator
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field
from typing_extensions import TypedDict


class PlannedAction(BaseModel):
    change_id: str = Field(..., pattern=r"^CR-\d+$")
    tool_name: Literal["execute_change_request", "query_change_request"]
    justification: str = Field(..., min_length=10)


class HumanDecision(BaseModel):
    # Editing is intentionally disabled until the edited target can be re-looked-up,
    # re-assessed, and re-approved as a new decision.
    decision: Literal["approve", "reject"]
    reviewer: str = Field(..., min_length=2)
    comment: str = ""


class WorkflowState(TypedDict):
    run_id: str
    user_request: str
    change_record: dict[str, Any] | None
    risk_assessment: dict[str, Any] | None
    planned_action: dict[str, Any] | None
    validation_errors: list[str]
    retry_count: int
    human_decision: dict[str, Any] | None
    execution_result: dict[str, Any] | None
    final_status: Literal["pending", "completed", "rejected", "failed"]
    trace: Annotated[list[dict[str, Any]], operator.add]
