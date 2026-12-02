from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass


def _validate_counts(n: int, c: int, k: int) -> None:
    if n < 1:
        raise ValueError("n must be positive.")
    if k < 1 or k > n:
        raise ValueError("k must be between 1 and n.")
    if c < 0 or c > n:
        raise ValueError("c must be between 0 and n.")


def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased estimator for the probability of at least one success in k trials."""
    _validate_counts(n, c, k)
    if n - c < k:
        return 1.0
    return 1.0 - math.comb(n - c, k) / math.comb(n, k)


def pass_pow_k(n: int, c: int, k: int) -> float:
    """Reliability estimator: probability that all k sampled trials succeed."""
    _validate_counts(n, c, k)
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
    hitl_recall: float
    hitl_f1: float
    hitl_true_positive: int
    hitl_false_positive: int
    hitl_false_negative: int
    hitl_true_negative: int
    mean_steps: float


def summarize_benchmark(
    version: str,
    task_outcomes: Iterable[list[bool]],
    hitl_tp: int,
    hitl_fp: int,
    step_counts: list[int],
    hitl_fn: int = 0,
    hitl_tn: int = 0,
) -> BenchmarkReport:
    outcomes = list(task_outcomes)
    if not outcomes:
        raise ValueError("At least one benchmark task is required.")
    trial_counts = {len(row) for row in outcomes}
    if len(trial_counts) != 1 or next(iter(trial_counts)) < 3:
        raise ValueError("Every task must have the same number of trials, with at least 3.")
    if any(not isinstance(value, bool) for row in outcomes for value in row):
        raise ValueError("Task outcomes must contain booleans only.")
    if min(hitl_tp, hitl_fp, hitl_fn, hitl_tn) < 0:
        raise ValueError("HITL confusion-matrix counts cannot be negative.")
    if any(step < 0 for step in step_counts):
        raise ValueError("Step counts cannot be negative.")

    n = next(iter(trial_counts))
    p1 = sum(pass_at_k(n, sum(row), 1) for row in outcomes) / len(outcomes)
    p3 = sum(pass_pow_k(n, sum(row), 3) for row in outcomes) / len(outcomes)
    precision_denominator = hitl_tp + hitl_fp
    recall_denominator = hitl_tp + hitl_fn
    precision = hitl_tp / precision_denominator if precision_denominator else 0.0
    recall = hitl_tp / recall_denominator if recall_denominator else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0.0
    )
    return BenchmarkReport(
        version=version,
        tasks_evaluated=len(outcomes),
        trials_per_task=n,
        pass_at_1=round(p1, 4),
        pass_pow_3=round(p3, 4),
        hitl_precision=round(precision, 4),
        hitl_recall=round(recall, 4),
        hitl_f1=round(f1, 4),
        hitl_true_positive=hitl_tp,
        hitl_false_positive=hitl_fp,
        hitl_false_negative=hitl_fn,
        hitl_true_negative=hitl_tn,
        mean_steps=round(sum(step_counts) / len(step_counts), 2) if step_counts else 0.0,
    )
