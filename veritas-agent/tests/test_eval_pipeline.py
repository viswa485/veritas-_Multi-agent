from __future__ import annotations

from veritas.evals.afa_judge import binary_search_afa
from veritas.evals.metrics import pass_at_k, pass_pow_k


def test_pass_at_k_and_pass_pow_k():
    assert round(pass_at_k(3, 2, 1), 4) == 0.6667
    assert round(pass_pow_k(3, 2, 2), 4) == 0.3333
    assert pass_pow_k(3, 3, 3) == 1.0


def test_binary_search_afa_localizes_earliest_failure():
    trace = [
        {"step": 1, "node": "intake", "agent": "mcp_client", "status": "ok", "detail": {}},
        {"step": 2, "node": "a2a_risk", "agent": "veritas-risk-specialist", "status": "error", "detail": {"error": "jws mismatch"}},
        {"step": 3, "node": "validator", "agent": "validator", "status": "error", "detail": {"error": "downstream cascade"}},
    ]
    attr = binary_search_afa(trace, lambda ev: ev["status"] == "error")
    assert attr is not None
    assert attr.decisive_step == 2
    assert attr.responsible_agent == "veritas-risk-specialist"
    assert attr.failure_category == "PROTOCOL_TRUST_FAILURE"
