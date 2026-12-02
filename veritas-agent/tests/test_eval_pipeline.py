from __future__ import annotations

import pytest

from veritas.evals.afa_judge import locate_first_failure
from veritas.evals.metrics import pass_at_k, pass_pow_k, summarize_benchmark


def test_pass_at_k_and_pass_pow_k():
    assert round(pass_at_k(3, 2, 1), 4) == 0.6667
    assert round(pass_pow_k(3, 2, 2), 4) == 0.3333
    assert pass_pow_k(3, 3, 3) == 1.0


@pytest.mark.parametrize(
    ("n", "c", "k"),
    [(0, 0, 1), (3, -1, 1), (3, 4, 1), (3, 1, 0), (3, 1, 4)],
)
def test_probability_metrics_reject_invalid_counts(n: int, c: int, k: int):
    with pytest.raises(ValueError):
        pass_at_k(n, c, k)
    with pytest.raises(ValueError):
        pass_pow_k(n, c, k)


def test_trace_failure_attribution_returns_first_flagged_event_without_monotonic_assumption():
    trace = [
        {"step": 1, "node": "intake", "agent": "mcp_client", "status": "ok", "detail": {}},
        {"step": 2, "node": "a2a_risk", "agent": "veritas-risk-specialist", "status": "error", "detail": {"error": "JWS mismatch"}},
        {"step": 3, "node": "validator", "agent": "validator", "status": "ok", "detail": {}},
        {"step": 4, "node": "executor", "agent": "mcp_executor", "status": "error", "detail": {"error": "downstream"}},
    ]
    attribution = locate_first_failure(trace, lambda event: event["status"] == "error")
    assert attribution is not None
    assert attribution.decisive_step == 2
    assert attribution.responsible_agent == "veritas-risk-specialist"
    assert attribution.failure_category == "PROTOCOL_TRUST_FAILURE"


def test_trace_failure_attribution_handles_no_failures():
    assert locate_first_failure([], lambda _: True) is None
    assert locate_first_failure([{"step": 1, "status": "ok"}], lambda event: event["status"] == "error") is None


def test_benchmark_summary_reports_complete_hitl_confusion_metrics():
    report = summarize_benchmark(
        "unit",
        [[True, True, True], [True, False, True]],
        hitl_tp=3,
        hitl_fp=1,
        step_counts=[4, 5, 6],
        hitl_fn=2,
        hitl_tn=4,
    )
    assert report.tasks_evaluated == 2
    assert report.trials_per_task == 3
    assert report.hitl_precision == 0.75
    assert report.hitl_recall == 0.6
    assert round(report.hitl_f1, 4) == 0.6667


def test_benchmark_summary_rejects_empty_or_inconsistent_trials():
    with pytest.raises(ValueError):
        summarize_benchmark("unit", [], 0, 0, [])
    with pytest.raises(ValueError):
        summarize_benchmark("unit", [[True, False, True], [True, False]], 0, 0, [])



def test_trace_failure_attribution_rejects_non_monotonic_step_order():
    trace = [
        {"step": 2, "node": "later", "agent": "agent-b", "status": "ok", "detail": {}},
        {"step": 1, "node": "earlier", "agent": "agent-a", "status": "error", "detail": {}},
    ]
    import pytest

    with pytest.raises(ValueError, match="strictly increasing"):
        locate_first_failure(trace, lambda event: event["status"] == "error")
