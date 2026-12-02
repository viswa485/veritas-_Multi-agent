from __future__ import annotations

import math
from dataclasses import dataclass
from collections.abc import Iterable


def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased estimator for probability of >=1 success in k trials."""
    if n < k:
        raise ValueError("n must be >= k")
    if n - c < k:
        return 1.0
    return 1.0 - math.comb(n - c, k) / math.comb(n, k)


def pass_pow_k(n: int, c: int, k: int) -> float:
    """Reliability estimator: probability that ALL k consecutive trials succeed."""
    if n < k:
        raise ValueError("n must be >= k")
    if c < k:
        return 0.0
    return math.comb(c, k) / math.comb(n, k)


@dataclass
class BenchmarkReport:
    version: str
    tasks_evaluated: int
    trials_per_task: int
    pass_at_1: float
    pass_pow_3: float
    hitl_precision: float
    mean_steps: float


def summarize_benchmark(
    version: str,
    task_outcomes: Iterable[list[bool]],
    hitl_tp: int,
    hitl_fp: int,
    step_counts: list[int],
) -> BenchmarkReport:
    outcomes = list(task_outcomes)
    n = len(outcomes[0])
    p1 = sum(pass_at_k(n, sum(t), 1) for t in outcomes) / len(outcomes)
    p3 = sum(pass_pow_k(n, sum(t), min(3, n)) for t in outcomes) / len(outcomes)
    precision = hitl_tp / (hitl_tp + hitl_fp) if (hitl_tp + hitl_fp) else 1.0
    return BenchmarkReport(
        version=version,
        tasks_evaluated=len(outcomes),
        trials_per_task=n,
        pass_at_1=round(p1, 4),
        pass_pow_3=round(p3, 4),
        hitl_precision=round(precision, 4),
        mean_steps=round(sum(step_counts) / max(len(step_counts), 1), 2),
    )
