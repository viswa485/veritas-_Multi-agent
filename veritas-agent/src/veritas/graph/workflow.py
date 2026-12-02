from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import jwt
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from pydantic import ValidationError

from veritas.config import settings
from veritas.graph.planner import extract_intake, select_tool_action
from veritas.graph.state import HumanDecision, PlannedAction, WorkflowState


async def call_mcp_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    async with (
        streamablehttp_client(settings.mcp_server_url) as (read, write, _),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        result = await session.call_tool(tool_name, arguments)
        if not result.content or not getattr(result.content[0], "text", None):
            raise ValueError(f"MCP tool {tool_name} returned no textual result")
        return json.loads(result.content[0].text)


def _change_fingerprint(record: dict[str, Any]) -> str:
    """Stable digest of the operational fields reviewed by a human."""
    material = {
        key: record.get(key)
        for key in ("id", "service", "action", "risk_level")
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_agent_card(
    card_document: dict[str, Any],
    signing_secret: str,
    expected_base_url: str | None = None,
) -> dict[str, Any]:
    """Verify every signed Agent Card field, not just its display name."""
    if len(signing_secret) < 32:
        raise ValueError("A2A signing secret is not configured securely.")

    signature = card_document.get("signature")
    if not isinstance(signature, dict) or signature.get("alg") != "HS256":
        raise ValueError("A2A Agent Card signature algorithm is missing or unsupported.")
    token = signature.get("jws")
    if not isinstance(token, str) or not token:
        raise ValueError("A2A Agent Card signature is missing.")

    unsigned_card = {key: value for key, value in card_document.items() if key != "signature"}
    verified_payload = jwt.decode(
        token,
        signing_secret,
        algorithms=["HS256"],
        options={"require": ["name", "url", "protocolVersion"]},
    )
    if verified_payload != unsigned_card:
        raise ValueError("A2A Agent Card content does not match its signed payload.")
    rpc_url = unsigned_card.get("url")
    if not isinstance(rpc_url, str):
        raise TypeError("A2A Agent Card URL must be a string.")
    parsed_rpc_url = urlparse(rpc_url)
    if parsed_rpc_url.scheme not in {"http", "https"} or not parsed_rpc_url.hostname:
        raise ValueError("A2A Agent Card URL must be an absolute HTTP(S) URL.")
    if parsed_rpc_url.username or parsed_rpc_url.password or parsed_rpc_url.query or parsed_rpc_url.fragment:
        raise ValueError("A2A Agent Card URL contains unsupported URL components.")
    if expected_base_url:
        expected = urlparse(expected_base_url)
        if (
            parsed_rpc_url.scheme != expected.scheme
            or parsed_rpc_url.hostname != expected.hostname
            or parsed_rpc_url.port != expected.port
        ):
            raise ValueError("A2A Agent Card RPC origin differs from the configured specialist.")
    return unsigned_card


async def call_a2a_risk_specialist(change_record: dict[str, Any], run_id: str) -> dict[str, Any]:
    if len(settings.a2a_signing_secret) < 32:
        raise ValueError("A2A signing secret is not configured securely.")
    if len(settings.a2a_rpc_secret) < 32:
        raise ValueError("A2A RPC authentication secret is not configured securely.")
    async with httpx.AsyncClient(timeout=15.0) as client:
        card_resp = await client.get(f"{settings.a2a_specialist_url}/.well-known/agent-card.json")
        card_resp.raise_for_status()
        card = verify_agent_card(
            card_resp.json(), settings.a2a_signing_secret, settings.a2a_specialist_url
        )

        rpc_body = {
            "jsonrpc": "2.0",
            "id": change_record["id"],
            "method": "tasks/send",
            "params": {"skill": "assess_blast_radius", "payload": change_record},
        }
        rpc_token = jwt.encode(
            {
                "iss": "veritas-api",
                "aud": "veritas-a2a-specialist",
                "sub": "veritas-control-plane",
                "scope": "risk:assess",
                "run_id": run_id,
                "change_id": change_record["id"],
                "change_fingerprint": _change_fingerprint(change_record),
                "exp": datetime.now(UTC) + timedelta(minutes=2),
            },
            settings.a2a_rpc_secret,
            algorithm="HS256",
        )
        rpc_resp = await client.post(
            card["url"],
            json=rpc_body,
            headers={"Authorization": f"Bearer {rpc_token}"},
        )
        rpc_resp.raise_for_status()
        result = rpc_resp.json()["result"]
        return result["artifacts"][0]["data"]


async def intake_and_lookup_node(state: WorkflowState) -> dict[str, Any]:
    intake = await extract_intake(state["user_request"])
    if intake.ambiguity_flag or not intake.change_id:
        return {
            "validation_errors": [intake.rationale or "Missing or ambiguous Change Request ID."],
            "final_status": "failed",
            "trace": [{
                "step": len(state["trace"]) + 1, "node": "intake_and_lookup",
                "agent": "llm_planner", "status": "error", "detail": intake.model_dump(),
            }],
        }

    record = await call_mcp_tool("query_change_request", {"change_id": intake.change_id})
    if not record.get("found"):
        return {
            "change_record": record,
            "validation_errors": [f"Change request {intake.change_id} not found in MCP registry."],
            "final_status": "failed",
            "trace": [{
                "step": len(state["trace"]) + 1, "node": "intake_and_lookup",
                "agent": "mcp_client", "status": "error", "detail": record,
            }],
        }

    return {
        "change_record": record, "validation_errors": [],
        "trace": [{
            "step": len(state["trace"]) + 1, "node": "intake_and_lookup",
            "agent": "mcp_client", "status": "ok", "detail": record,
        }],
    }


async def a2a_risk_assessment_node(state: WorkflowState) -> dict[str, Any]:
    record = state["change_record"]
    assert record is not None
    assessment = dict(await call_a2a_risk_specialist(record, state["run_id"]))

    # Enforce the minimum approval policy locally. A specialist response can add
    # risk, but it cannot downgrade a registry-declared high/critical change.
    declared_risk = str(record.get("risk_level", "medium")).lower()
    sensitive_service = any(token in str(record.get("service", "")).lower() for token in ("prod", "auth"))
    irreversible_action = any(
        token in str(record.get("action", "")).lower()
        for token in ("drop", "delete", "rotate", "migrate")
    )
    local_hitl_required = (
        declared_risk in {"high", "critical"}
        or (sensitive_service and irreversible_action)
    )
    assessment["requires_human_approval"] = bool(
        assessment.get("requires_human_approval", False) or local_hitl_required
    )
    proposal = await select_tool_action(state["user_request"], record, assessment)
    plan = PlannedAction(**proposal)
    return {
        "risk_assessment": assessment, "planned_action": plan.model_dump(),
        "trace": [{
            "step": len(state["trace"]) + 1, "node": "a2a_risk_assessment",
            "agent": "veritas-risk-specialist", "status": "ok", "detail": assessment,
        }],
    }


async def validation_checkpoint_node(state: WorkflowState) -> dict[str, Any]:
    """Deterministic schema and policy validation before execution or HITL pause."""
    errors: list[str] = []
    try:
        plan = PlannedAction(**(state["planned_action"] or {}))
        record = state.get("change_record") or {}
        if plan.tool_name != "execute_change_request":
            errors.append("Only execute_change_request plans may enter the execution workflow.")
        if plan.change_id != record.get("id"):
            errors.append("Planned change ID does not match the record retrieved from the registry.")
    except ValidationError as exc:
        errors.append(f"Schema validation failed: {exc}")

    record = state.get("change_record") or {}
    if record.get("status") != "pending":
        errors.append(f"Change {record.get('id')} is not pending and cannot be executed.")

    return {
        "validation_errors": errors,
        "retry_count": state["retry_count"] + (1 if errors else 0),
        "trace": [{
            "step": len(state["trace"]) + 1, "node": "validation_checkpoint",
            "agent": "validator", "status": "error" if errors else "ok",
            "detail": {"errors": errors},
        }],
    }


def route_after_validation(
    state: WorkflowState,
) -> Literal["human_review_gate", "execute_action", "failed_end"]:
    if state["validation_errors"]:
        return "failed_end"
    if (state.get("risk_assessment") or {}).get("requires_human_approval", True):
        return "human_review_gate"
    return "execute_action"


async def human_review_gate_node(state: WorkflowState) -> dict[str, Any]:
    """Pause for explicit approval; no side effects occur before interrupt()."""
    payload = {
        "reason": "Blast-radius threshold exceeded; human authorization required.",
        "change_record": state["change_record"],
        "risk_assessment": state["risk_assessment"],
        "planned_action": state["planned_action"],
        "allowed_decisions": ["approve", "reject"],
        "note": "Editing is disabled; submit a new run for a different change request.",
    }
    decision = HumanDecision(**interrupt(payload))
    return {
        "human_decision": decision.model_dump(),
        "final_status": "rejected" if decision.decision == "reject" else "pending",
        "trace": [{
            "step": len(state["trace"]) + 1, "node": "human_review_gate",
            "agent": "human_reviewer", "status": "ok", "detail": decision.model_dump(),
        }],
    }


def route_after_human(state: WorkflowState) -> Literal["execute_action", "__end__"]:
    return "execute_action" if (state.get("human_decision") or {}).get("decision") == "approve" else END


async def execute_action_node(state: WorkflowState) -> dict[str, Any]:
    """Revalidate current registry state immediately before the mutation."""
    plan = state["planned_action"]
    assert plan is not None
    latest = await call_mcp_tool("query_change_request", {"change_id": plan["change_id"]})
    if not latest.get("found") or latest.get("status") != "pending":
        detail = {"executed": False, "error": "Change is missing or no longer pending.", "latest": latest}
        return {
            "execution_result": detail, "final_status": "failed",
            "trace": [{
                "step": len(state["trace"]) + 1, "node": "execute_action",
                "agent": "pre_execution_validator", "status": "error", "detail": detail,
            }],
        }

    reviewer = (state.get("human_decision") or {}).get("reviewer", "auto-policy-low-risk")
    execution_key = state["run_id"] + ":" + plan["change_id"]
    if len(settings.veritas_approval_secret) < 32:
        detail = {"executed": False, "error": "Approval signing secret is not configured securely."}
        return {
            "execution_result": detail, "final_status": "failed",
            "trace": [{
                "step": len(state["trace"]) + 1, "node": "execute_action",
                "agent": "approval_authorizer", "status": "error", "detail": detail,
            }],
        }
    approval_token = jwt.encode(
        {
            "iss": "veritas-api",
            "aud": "veritas-mcp",
            "sub": reviewer,
            "change_id": plan["change_id"],
            "run_id": state["run_id"],
            "idempotency_key": execution_key,
            "change_fingerprint": _change_fingerprint(latest),
            "scope": "change:execute",
            "exp": datetime.now(UTC) + timedelta(minutes=2),
        },
        settings.veritas_approval_secret,
        algorithm="HS256",
    )
    result = await call_mcp_tool(
        "execute_change_request",
        {
            "change_id": plan["change_id"], "approved_by": reviewer,
            "idempotency_key": execution_key,
            "approval_token": approval_token,
        },
    )
    return {
        "execution_result": result,
        "final_status": "completed" if result.get("executed") else "failed",
        "trace": [{
            "step": len(state["trace"]) + 1, "node": "execute_action",
            "agent": "mcp_executor", "status": "ok" if result.get("executed") else "error",
            "detail": result,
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
        "intake_and_lookup", lambda s: "failed_end" if s["validation_errors"] else "a2a_risk_assessment",
        {"failed_end": "failed_end", "a2a_risk_assessment": "a2a_risk_assessment"},
    )
    builder.add_edge("a2a_risk_assessment", "validation_checkpoint")
    builder.add_conditional_edges(
        "validation_checkpoint", route_after_validation,
        {"human_review_gate": "human_review_gate", "execute_action": "execute_action", "failed_end": "failed_end"},
    )
    builder.add_conditional_edges(
        "human_review_gate", route_after_human,
        {"execute_action": "execute_action", END: END},
    )
    builder.add_edge("execute_action", END)
    builder.add_edge("failed_end", END)
    return builder.compile(checkpointer=checkpointer)
