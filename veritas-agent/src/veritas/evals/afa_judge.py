from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class FailureAttribution:
    responsible_agent: str
    decisive_step: int
    failure_category: str
    evidence: dict[str, Any]


def locate_first_failure(
    trace: list[dict[str, Any]],
    step_is_corrupted: Callable[[dict[str, Any]], bool],
) -> FailureAttribution | None:
    """
    Return the earliest trace event matching the failure predicate.

    This is O(T), not binary search: an arbitrary per-event predicate is not
    guaranteed to be monotonic over a trace, so binary search could skip an
    earlier failure. The trace must be ordered by ascending step number.
    """
    previous_step = 0
    for event in trace:
        step = event.get("step")
        if step is not None:
            if not isinstance(step, int) or step <= previous_step:
                raise ValueError("Execution trace steps must be strictly increasing integers.")
            previous_step = step
        if step_is_corrupted(event):
            return FailureAttribution(
                responsible_agent=str(event.get("agent", "unknown")),
                decisive_step=int(event.get("step", 0)),
                failure_category=_classify_failure(event),
                evidence=event.get("detail", {}),
            )
    return None


def _classify_failure(event: dict[str, Any]) -> str:
    node = str(event.get("node", "")).lower()
    detail = str(event.get("detail", "")).lower()
    if "schema" in detail or "validation" in node:
        return "SCHEMA_OR_POLICY_VALIDATION"
    if "jws" in detail or "signature" in detail or "a2a" in node:
        return "PROTOCOL_TRUST_FAILURE"
    if "not found" in detail or "missing" in detail:
        return "TOOL_ARGUMENT_GROUNDING_ERROR"
    if "timeout" in detail or "connection" in detail:
        return "DEPENDENCY_OR_TRANSPORT_FAILURE"
    return "EXECUTION_OR_POLICY_ERROR"
