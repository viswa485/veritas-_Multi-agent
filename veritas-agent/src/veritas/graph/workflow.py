from __future__ import annotations

import json
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import jwt
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from veritas.config import settings
from veritas.graph.planner import extract_intake, select_tool_action
from veritas.graph.state import HumanDecision, PlannedAction, WorkflowState
from veritas.security import issue_execution_permit, load_key_material, require_public_key


class RiskAssessment(BaseModel):
    model_config = ConfigDict(extra="ignore")

    blast_radius_score: float = Field(ge=0.0, le=1.0)
    requires_human_approval: bool
    rationale: list[str] = Field(default_factory=list)


async def call_mcp_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if not settings.mcp_api_token:
        raise RuntimeError("MCP_API_TOKEN is not configured.")
    tool_arguments = {**arguments, "service_token": settings.mcp_api_token}
    async with streamablehttp_client(settings.mcp_server_url) as (read, write, _), ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool_name, tool_arguments)
            if getattr(result, "isError", False):
                raise RuntimeError(f"MCP tool {tool_name} returned an error.")
            if not result.content or not getattr(result.content[0], "text", None):
                raise RuntimeError(f"MCP tool {tool_name} returned no JSON response.")
            try:
                payload = json.loads(result.content[0].text)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"MCP tool {tool_name} returned invalid JSON.") from exc
            if not isinstance(payload, dict):
                raise TypeError(f"MCP tool {tool_name} returned an unexpected response type.")
            return payload


async def call_a2a_risk_specialist(change_record: dict[str, Any]) -> dict[str, Any]:
    public_key = require_public_key(
        load_key_material(settings.a2a_signing_public_key, settings.a2a_signing_public_key_file, "A2A_SIGNING_PUBLIC_KEY"),
        "A2A_SIGNING_PUBLIC_KEY",
    )
    async with httpx.AsyncClient(timeout=settings.http_timeout_seconds) as client:
        card_resp = await client.get(
            f"{settings.a2a_specialist_url.rstrip('/')}/.well-known/agent-card.json"
        )
        card_resp.raise_for_status()
        card_envelope = card_resp.json()
        signature = card_envelope.pop("signature", None)
        if not isinstance(signature, dict) or signature.get("alg") != "RS256":
            raise ValueError("A2A Agent Card is unsigned or uses an untrusted signature algorithm.")
        jws = signature.get("jws")
        if not isinstance(jws, str) or not jws:
            raise ValueError("A2A Agent Card JWS is missing.")

        verified_payload = jwt.decode(
            jws,
            public_key,
            algorithms=["RS256"],
            issuer="veritas-risk-specialist",
            audience="veritas-orchestrator",
            options={"require": ["exp", "iat", "nbf", "iss", "aud", "name", "url"]},
        )
        registered_claims = {"iss", "aud", "iat", "nbf", "exp"}
        signed_card = {
            field: value
            for field, value in verified_payload.items()
            if field not in registered_claims
        }
        if signed_card != card_envelope:
            raise ValueError("A2A Agent Card content does not match the complete signed payload.")
        if verified_payload.get("protocolVersion") != "1.0":
            raise ValueError("Unsupported A2A Agent Card protocol version.")
        if verified_payload.get("name") != "veritas-risk-specialist":
            raise ValueError("Unexpected A2A specialist identity.")
        # Pin the discovered endpoint to local configuration to prevent signed-card URL drift.
        if verified_payload.get("url") != settings.a2a_public_url:
            raise ValueError("A2A Agent Card endpoint does not match the configured endpoint.")
        parsed = urlparse(verified_payload["url"])
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            raise ValueError("A2A Agent Card contains an invalid endpoint URL.")
        if parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost"}:
            raise ValueError("Non-local A2A endpoints must use HTTPS.")

        if not settings.a2a_api_token:
            raise RuntimeError("A2A_API_TOKEN is not configured.")
        rpc_body = {
            "jsonrpc": "2.0",
            "id": str(change_record["id"]),
            "method": "tasks/send",
            "params": {
                "skill": "assess_blast_radius",
                "payload": change_record,
            },
        }
        rpc_resp = await client.post(
            verified_payload["url"],
            json=rpc_body,
            headers={"Authorization": f"Bearer {settings.a2a_api_token}"},
        )
        rpc_resp.raise_for_status()
        envelope = rpc_resp.json()
        if envelope.get("jsonrpc") != "2.0" or envelope.get("id") != rpc_body["id"]:
            raise ValueError("A2A JSON-RPC response does not match the request.")
        result = envelope.get("result") or {}
        artifact_list = result.get("artifacts") or []
        if not artifact_list or not isinstance(artifact_list[0].get("data"), dict):
            raise ValueError("A2A specialist returned no risk-assessment artifact.")
        assessment = RiskAssessment(**artifact_list[0]["data"])
        return assessment.model_dump()


async def intake_and_lookup_node(state: WorkflowState) -> dict[str, Any]:
    intake = await extract_intake(state["user_request"])
    if intake.ambiguity_flag or not intake.change_id:
        return {
            "validation_errors": [intake.rationale or "Missing or ambiguous Change Request ID."],
            "final_status": "failed",
            "trace": [{
                "step": len(state["trace"]) + 1,
                "node": "intake_and_lookup",
                "agent": "llm_planner",
                "status": "error",
                "detail": intake.model_dump(),
            }],
        }
    if intake.intent != "execute":
        return {
            "validation_errors": ["Only explicit execution requests are supported by this workflow; inspect requests cannot trigger mutations."],
            "final_status": "failed",
            "trace": [{
                "step": len(state["trace"]) + 1,
                "node": "intake_and_lookup",
                "agent": "request_guard",
                "status": "error",
                "detail": {"intent": intake.intent, "change_id": intake.change_id},
            }],
        }

    record = await call_mcp_tool("query_change_request", {"change_id": intake.change_id})
    if not record.get("found"):
        return {
            "change_record": record,
            "validation_errors": [f"Change request {intake.change_id} not found in MCP registry."],
            "final_status": "failed",
            "trace": [{
                "step": len(state["trace"]) + 1,
                "node": "intake_and_lookup",
                "agent": "mcp_client",
                "status": "error",
                "detail": record,
            }],
        }

    return {
        "change_record": record,
        "validation_errors": [],
        "risk_assessment": None,
        "planned_action": None,
        "human_decision": None,
        "execution_result": None,
        "final_status": "pending",
        "trace": [{
            "step": len(state["trace"]) + 1,
            "node": "intake_and_lookup",
            "agent": "mcp_client",
            "status": "ok",
            "detail": record,
        }],
    }


async def a2a_risk_assessment_node(state: WorkflowState) -> dict[str, Any]:
    record = state["change_record"]
    if record is None:
        raise RuntimeError("Risk assessment cannot run without a resolved change record.")
    assessment = RiskAssessment(**await call_a2a_risk_specialist(record))
    proposal = await select_tool_action(state["user_request"], record, assessment.model_dump())
    plan = PlannedAction(**proposal)
    return {
        "risk_assessment": assessment.model_dump(),
        "planned_action": plan.model_dump(),
        "trace": [{
            "step": len(state["trace"]) + 1,
            "node": "a2a_risk_assessment",
            "agent": "veritas-risk-specialist",
            "status": "ok",
            "detail": assessment.model_dump(),
        }],
    }


async def validation_checkpoint_node(state: WorkflowState) -> dict[str, Any]:
    """Deterministic schema, target-binding and risk-policy validation before approval."""
    errors: list[str] = []
    record = state.get("change_record") or {}
    assessment = state.get("risk_assessment") or {}
    try:
        plan = PlannedAction(**(state["planned_action"] or {}))
        if plan.change_id != record.get("id"):
            errors.append("Planned change ID does not match the change record that was risk-assessed.")
        if plan.tool_name != "execute_change_request":
            errors.append("Only the execute_change_request action is supported by this workflow.")
    except ValidationError as exc:
        errors.append(f"Schema validation failed: {exc}")

    declared_risk = str(record.get("risk_level", "unknown")).lower()
    if declared_risk not in {"low", "medium", "high", "critical"}:
        errors.append("Unknown or missing risk level; record cannot be executed.")
    if record.get("status") == "executed":
        errors.append(f"Change {record.get('id')} is already executed.")
    try:
        RiskAssessment(**assessment)
    except ValidationError as exc:
        errors.append(f"Risk assessment validation failed: {exc}")

    return {
        "validation_errors": errors,
        "retry_count": state["retry_count"] + (1 if errors else 0),
        "trace": [{
            "step": len(state["trace"]) + 1,
            "node": "validation_checkpoint",
            "agent": "validator",
            "status": "error" if errors else "ok",
            "detail": {"errors": errors, "declared_risk": declared_risk},
        }],
    }


def _requires_human_review(state: WorkflowState) -> bool:
    record = state.get("change_record") or {}
    assessment = state.get("risk_assessment") or {}
    risk_level = str(record.get("risk_level", "unknown")).lower()
    # Independent policy backstop: the A2A model cannot downgrade a medium/high/critical record.
    score_requires_review = float(assessment.get("blast_radius_score", 1.0)) >= 0.7
    return risk_level != "low" or bool(assessment.get("requires_human_approval", True)) or score_requires_review


def route_after_validation(
    state: WorkflowState,
) -> Literal["human_review_gate", "execute_action", "failed_end"]:
    if state["validation_errors"]:
        return "failed_end"
    return "human_review_gate" if _requires_human_review(state) else "execute_action"


async def human_review_gate_node(state: WorkflowState) -> dict[str, Any]:
    """Pure interrupt point. An edited target is sent through full lookup/risk/validation again."""
    payload = {
        "reason": "Risk policy requires authenticated human authorization.",
        "change_record": state["change_record"],
        "risk_assessment": state["risk_assessment"],
        "planned_action": state["planned_action"],
        "allowed_decisions": ["approve", "edit", "reject"],
        "edit_count": state.get("edit_count", 0),
        "max_edits": 2,
    }
    raw_decision = interrupt(payload)
    decision = HumanDecision(**raw_decision)
    edit_count = state.get("edit_count", 0)

    trace_event = {
        "step": len(state["trace"]) + 1,
        "node": "human_review_gate",
        "agent": "human_reviewer",
        "status": "ok",
        "detail": decision.model_dump(),
    }
    if decision.decision == "edit":
        if edit_count >= 2:
            return {
                "human_decision": decision.model_dump(),
                "final_status": "failed",
                "validation_errors": ["Maximum number of human edit/re-assessment cycles exceeded."],
                "trace": [{**trace_event, "status": "error"}],
            }
        if not decision.edited_change_id:
            return {
                "human_decision": decision.model_dump(),
                "final_status": "failed",
                "validation_errors": ["An edited change ID is required."],
                "trace": [{**trace_event, "status": "error"}],
            }
        return {
            "user_request": f"Execute {decision.edited_change_id}",
            "change_record": None,
            "risk_assessment": None,
            "planned_action": None,
            "validation_errors": [],
            "human_decision": decision.model_dump(),
            "execution_result": None,
            "edit_count": edit_count + 1,
            "final_status": "pending",
            "trace": [trace_event],
        }

    return {
        "human_decision": decision.model_dump(),
        "final_status": "rejected" if decision.decision == "reject" else "pending",
        "trace": [trace_event],
    }


def route_after_human(
    state: WorkflowState,
) -> Literal["execute_action", "intake_and_lookup", "__end__"]:
    decision = (state.get("human_decision") or {}).get("decision")
    if decision == "approve":
        return "execute_action"
    if decision == "edit" and state.get("final_status") == "pending":
        return "intake_and_lookup"
    return END


async def execute_action_node(state: WorkflowState) -> dict[str, Any]:
    """Issue a single-use-scope, short-lived permit only after the required approval."""
    plan = state.get("planned_action")
    record = state.get("change_record") or {}
    if plan is None or plan.get("change_id") != record.get("id"):
        raise RuntimeError("Execution target no longer matches the risk-assessed record.")

    risk_level = str(record.get("risk_level", "unknown")).lower()
    human_decision = state.get("human_decision") or {}
    if _requires_human_review(state):
        if human_decision.get("decision") != "approve":
            raise PermissionError("High-risk execution requires an explicit human approval.")
        reviewer = str(human_decision.get("reviewer", "")).strip()
        approval_method = "human"
    else:
        reviewer = "policy:low-risk"
        approval_method = "low_risk_policy"

    permit = issue_execution_permit(
        load_key_material(settings.veritas_approval_private_key, settings.veritas_approval_private_key_file, "VERITAS_APPROVAL_PRIVATE_KEY"),
        reviewer=reviewer,
        approval_method=approval_method,
        change_id=plan["change_id"],
        action=str(record["action"]),
        risk_level=risk_level,
        run_id=state["run_id"],
        review_comment=str(human_decision.get("comment", "")) if approval_method == "human" else "",
    )
    review_comment = str(human_decision.get("comment", "")) if approval_method == "human" else ""
    idempotency_key = f"{state['run_id']}:{plan['change_id']}"
    result = await call_mcp_tool(
        "execute_change_request",
        {
            "change_id": plan["change_id"],
            "approval_token": permit,
            "idempotency_key": idempotency_key,
            "review_comment": review_comment,
        },
    )
    return {
        "execution_result": result,
        "final_status": "completed" if result.get("executed") else "failed",
        "trace": [{
            "step": len(state["trace"]) + 1,
            "node": "execute_action",
            "agent": "mcp_executor",
            "status": "ok" if result.get("executed") else "error",
            "detail": {key: value for key, value in result.items() if key != "approval_token"},
        }],
    }


async def failed_end_node(state: WorkflowState) -> dict[str, Any]:
    return {"final_status": "failed"}


def build_workflow(checkpointer: AsyncSqliteSaver):
    builder = StateGraph(WorkflowState)
    builder.add_node("intake_and_lookup", intake_and_lookup_node)
    builder.add_node("a2a_risk_assessment", a2a_risk_assessment_node)
    builder.add_node("validation_checkpoint", validation_checkpoint_node)
    builder.add_node("human_review_gate", human_review_gate_node)
    builder.add_node("execute_action", execute_action_node)
    builder.add_node("failed_end", failed_end_node)

    builder.add_edge(START, "intake_and_lookup")
    builder.add_conditional_edges(
        "intake_and_lookup",
        lambda state: "failed_end" if state["validation_errors"] else "a2a_risk_assessment",
        {"failed_end": "failed_end", "a2a_risk_assessment": "a2a_risk_assessment"},
    )
    builder.add_edge("a2a_risk_assessment", "validation_checkpoint")
    builder.add_conditional_edges(
        "validation_checkpoint",
        route_after_validation,
        {
            "human_review_gate": "human_review_gate",
            "execute_action": "execute_action",
            "failed_end": "failed_end",
        },
    )
    builder.add_conditional_edges(
        "human_review_gate",
        route_after_human,
        {
            "execute_action": "execute_action",
            "intake_and_lookup": "intake_and_lookup",
            END: END,
        },
    )
    builder.add_edge("execute_action", END)
    builder.add_edge("failed_end", END)

    return builder.compile(checkpointer=checkpointer)
