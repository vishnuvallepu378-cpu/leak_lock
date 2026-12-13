from __future__ import annotations

import math
import secrets
import sqlite3
from typing import Any

BOUNDS: dict[str, tuple[float, float]] = {
    "salary": (30000.0, 350000.0),
    "bonus": (0.0, 120000.0),
    "performance_score": (1.0, 5.0),
    "tenure_years": (0.0, 40.0),
}

UNITS: dict[str, str] = {
    "salary": "INR",
    "bonus": "INR",
    "performance_score": "points",
    "tenure_years": "years",
    "*": "records",
}


def sample_laplace(scale: float) -> float:
    int_val = secrets.randbits(48)
    u = (int_val / 0xFFFFFFFFFFFF) - 0.5
    clamped_u = max(-0.4999999, min(0.4999999, u))
    sign = 1.0 if clamped_u > 0 else (-1.0 if clamped_u < 0 else 0.0)
    return -scale * sign * math.log(1.0 - 2.0 * abs(clamped_u))


def compute_differentially_private_result(
    operation: str,
    attribute: str,
    values: list[float],
    epsilon: float,
    bounds_override: tuple[float, float] | None = None,
    unit_override: str | None = None,
) -> dict[str, Any]:
    n = max(1, len(values))
    bounds = None if attribute == "*" else (bounds_override if bounds_override is not None else BOUNDS.get(attribute))
    clamped = (
        [max(bounds[0], min(bounds[1], v)) for v in values]
        if bounds is not None
        else list(values)
    )

    raw_agg = 0.0
    sensitivity = 1.0

    if operation == "COUNT":
        raw_agg = float(len(values))
        sensitivity = 1.0
    elif operation == "SUM":
        raw_agg = sum(clamped)
        sensitivity = max(abs(bounds[1]), abs(bounds[0]), 1.0) if bounds else 1.0
    elif operation == "AVG":
        raw_agg = sum(clamped) / n
        sensitivity = max(1e-6, bounds[1] - bounds[0]) / n if bounds else 1.0 / n
    elif operation == "MIN":
        raw_agg = min(clamped)
        sensitivity = max(1e-6, bounds[1] - bounds[0]) / max(2.0, math.sqrt(n)) if bounds else 1.0
    elif operation == "MAX":
        raw_agg = max(clamped)
        sensitivity = max(1e-6, bounds[1] - bounds[0]) / max(2.0, math.sqrt(n)) if bounds else 1.0

    scale_b = sensitivity / epsilon
    noise = sample_laplace(scale_b)
    noisy_value: float | int = raw_agg + noise

    if operation == "COUNT":
        noisy_value = max(0, round(noisy_value))
    elif bounds is not None:
        if operation != "SUM":
            noisy_value = max(bounds[0], min(bounds[1], noisy_value))
        elif bounds[0] >= 0:
            noisy_value = max(0.0, noisy_value)
        if attribute == "performance_score":
            noisy_value = round(noisy_value, 2)
        elif attribute == "tenure_years":
            noisy_value = round(noisy_value, 1)
        elif attribute in BOUNDS:
            noisy_value = round(noisy_value)
        else:
            noisy_value = round(noisy_value, 2)

    noisy_cohort = max(5, round(len(values) + sample_laplace(1.0 / max(0.2, epsilon))))
    resolved_unit = (
        "records"
        if attribute == "*"
        else (unit_override if unit_override is not None else UNITS.get(attribute, ""))
    )

    return {
        "noisyValue": noisy_value,
        "unit": resolved_unit,
        "sensitivity": round(sensitivity, 4),
        "scaleB": round(scale_b, 4),
        "epsilonUsed": epsilon,
        "cohortSizeNoisy": noisy_cohort,
        "clampingBounds": list(bounds) if bounds else None,
        "mechanism": "Laplace Differential Privacy Mechanism",
    }


def deduct_privacy_budget_atomic(
    db: sqlite3.Connection,
    user_id: int,
    query_id: int,
    epsilon_cost: float,
    reason: str,
) -> dict[str, Any]:
    budget_row = db.execute(
        "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
        (user_id,),
    ).fetchone()

    if not budget_row:
        return {"ok": False, "error": "Privacy budget record not found for analyst."}

    remaining = round(float(budget_row["total_epsilon"]) - float(budget_row["used_epsilon"]), 4)
    if remaining + 1e-9 < epsilon_cost:
        return {
            "ok": False,
            "error": (
                f"Insufficient remaining privacy budget ({remaining:.2f} ε left, "
                f"query requires {epsilon_cost:.2f} ε)."
            ),
        }

    cur = db.execute(
        """
        UPDATE privacy_budgets
        SET used_epsilon = ROUND(used_epsilon + ?, 4), updated_at = datetime('now')
        WHERE user_id = ? AND ROUND(total_epsilon - used_epsilon, 4) >= ?
        """,
        (epsilon_cost, user_id, epsilon_cost),
    )

    if cur.rowcount == 0:
        return {
            "ok": False,
            "error": "Insufficient remaining privacy budget to execute query.",
        }

    after_row = db.execute(
        "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
        (user_id,),
    ).fetchone()

    balance_before = remaining
    balance_after = round(
        max(0.0, float(after_row["total_epsilon"]) - float(after_row["used_epsilon"])), 4
    )

    db.execute(
        """
        INSERT INTO privacy_budget_transactions (user_id, query_id, epsilon_delta, balance_before, balance_after, reason)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, query_id, epsilon_cost, balance_before, balance_after, reason),
    )

    return {"ok": True, "balanceBefore": balance_before, "balanceAfter": balance_after}
