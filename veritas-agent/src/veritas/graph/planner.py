from __future__ import annotations

import re
from typing import Any, Literal

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from veritas.config import settings


class IntakeExtraction(BaseModel):
    change_id: str | None = Field(
        default=None,
        description="Extracted Change Request ID matching CR-\\d+, or null if absent.",
    )
    intent: Literal["execute", "inspect", "unknown"] = "unknown"
    ambiguity_flag: bool = Field(
        default=False,
        description="True if multiple CR IDs or contradictory instructions exist.",
    )
    rationale: str = ""


@tool
def query_change_request_tool(change_id: str) -> str:
    """Read-only lookup of an operational change request by CR-XXX identifier."""
    return change_id


@tool
def execute_change_request_tool(change_id: str, justification: str) -> str:
    """Propose executing a validated change request via MCP."""
    return f"{change_id}:{justification}"


async def extract_intake(user_request: str) -> IntakeExtraction:
    """
    Uses LangChain ChatOpenAI with structured output when OPENAI_API_KEY is set;
    falls back to deterministic extraction for zero-cost offline/CI execution.
    """
    if settings.openai_api_key:
        from langchain_openai import ChatOpenAI

        llm = ChatOpenAI(
            model=settings.veritas_model,
            api_key=settings.openai_api_key,
            base_url=settings.openai_base_url,
            temperature=0.0,
        ).with_structured_output(IntakeExtraction)

        prompt = (
            "Extract the target Change Request ID (pattern CR-XXX) and operational intent "
            "from the user request. Set ambiguity_flag=True if multiple IDs are mentioned "
            "or if the instruction is contradictory.\n\n"
            f"User request: {user_request}"
        )
        result = await llm.ainvoke(prompt)
        return result  # type: ignore[return-value]

    matches = re.findall(r"CR-\d+", user_request)
    unique_ids = list(dict.fromkeys(matches))
    if len(unique_ids) > 1:
        return IntakeExtraction(
            change_id=None,
            intent="unknown",
            ambiguity_flag=True,
            rationale=f"Multiple change IDs detected: {unique_ids}",
        )
    if not unique_ids:
        return IntakeExtraction(
            change_id=None,
            intent="unknown",
            ambiguity_flag=False,
            rationale="No CR-XXX identifier found.",
        )

    lower = user_request.lower()
    intent: Literal["execute", "inspect", "unknown"] = (
        "inspect" if any(w in lower for w in ("check", "status", "inspect", "view")) else "execute"
    )
    return IntakeExtraction(
        change_id=unique_ids[0],
        intent=intent,
        ambiguity_flag=False,
        rationale="Deterministic extraction succeeded.",
    )


async def select_tool_action(
    user_request: str,
    change_record: dict[str, Any],
    risk_assessment: dict[str, Any],
) -> dict[str, Any]:
    """
    Uses LLM tool calling (bind_tools) when OPENAI_API_KEY is configured,
    returning a structured tool proposal validated downstream before MCP execution.
    """
    if settings.openai_api_key:
        from langchain_openai import ChatOpenAI

        llm_with_tools = ChatOpenAI(
            model=settings.veritas_model,
            api_key=settings.openai_api_key,
            base_url=settings.openai_base_url,
            temperature=0.0,
        ).bind_tools([query_change_request_tool, execute_change_request_tool])

        msg = await llm_with_tools.ainvoke(
            f"User request: {user_request}\n"
            f"Change record: {change_record}\n"
            f"Risk assessment: {risk_assessment}\n"
            "Select the appropriate tool and arguments."
        )
        if getattr(msg, "tool_calls", None):
            tc = msg.tool_calls[0]
            tool_name = (
                "execute_change_request"
                if "execute" in tc["name"]
                else "query_change_request"
            )
            args = tc.get("args", {})
            return {
                "change_id": args.get("change_id", change_record["id"]),
                "tool_name": tool_name,
                "justification": args.get(
                    "justification",
                    f"LLM-selected {tool_name} for {change_record['id']}",
                ),
            }

    return {
        "change_id": change_record["id"],
        "tool_name": "execute_change_request",
        "justification": (
            f"Execute {change_record['action']} on {change_record['service']} "
            f"(blast_radius={risk_assessment['blast_radius_score']})"
        ),
    }
