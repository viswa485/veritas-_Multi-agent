from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Callable
from typing import Any


@dataclass
class FailureAttribution:
    responsible_agent: str
    decisive_step: int
    failure_category: str
    evidence: dict[str, Any]


def binary_search_afa(
    trace: list[dict[str, Any]],
    step_is_corrupted: Callable[[dict[str, Any]], bool],
) -> FailureAttribution | None:
    """
    O(log T) Binary-Search Automated Failure Attribution over an agent trajectory.
    Finds the earliest decisive step where state transitioned from valid to corrupted.
    """
    if not trace or not any(step_is_corrupted(ev) for ev in trace):
        return None

    lo, hi = 0, len(trace) - 1
    first_bad = hi
    while lo <= hi:
        mid = (lo + hi) // 2
        if step_is_corrupted(trace[mid]):
            first_bad = mid
            hi = mid - 1
        else:
            lo = mid + 1

    ev = trace[first_bad]
    return FailureAttribution(
        responsible_agent=ev["agent"],
        decisive_step=ev["step"],
        failure_category=_classify_failure(ev),
        evidence=ev["detail"],
    )


def _classify_failure(event: dict[str, Any]) -> str:
    node = event.get("node", "")
    detail = str(event.get("detail", "")).lower()
    if "schema" in detail:
        return "SCHEMA_VIOLATION"
    if "jws" in detail or "a2a" in node:
        return "PROTOCOL_TRUST_FAILURE"
    if "not found" in detail or "missing" in detail:
        return "TOOL_ARGUMENT_GROUNDING_ERROR"
    return "EXECUTION_OR_POLICY_ERROR"
