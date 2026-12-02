from __future__ import annotations

import operator
from typing import Annotated, Any, Literal, NotRequired

from pydantic import BaseModel, ConfigDict, Field
from typing_extensions import TypedDict


class PlannedAction(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    change_id: str = Field(..., pattern=r"^CR-\d+$", max_length=32)
    tool_name: Literal["execute_change_request", "query_change_request"]
    justification: str = Field(..., min_length=10, max_length=1000)


class HumanDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    decision: Literal["approve", "edit", "reject"]
    reviewer: str = Field(..., min_length=2, max_length=128)
    edited_change_id: str | None = Field(default=None, pattern=r"^CR-\d+$", max_length=32)
    comment: str = Field(min_length=10, max_length=1000)


class WorkflowState(TypedDict):
    run_id: str
    user_request: str
    requester: NotRequired[str]
    change_record: dict[str, Any] | None
    risk_assessment: dict[str, Any] | None
    planned_action: dict[str, Any] | None
    validation_errors: list[str]
    retry_count: int
    edit_count: NotRequired[int]
    human_decision: dict[str, Any] | None
    execution_result: dict[str, Any] | None
    final_status: Literal["pending", "completed", "rejected", "failed"]
    trace: Annotated[list[dict[str, Any]], operator.add]
