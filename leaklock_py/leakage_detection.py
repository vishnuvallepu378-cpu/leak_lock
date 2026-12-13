from __future__ import annotations

from typing import Any

from .query_parser import ParsedAnalyticalQuery


def assess_leakage_risk(
    parsed: ParsedAnalyticalQuery,
    cohort_size: int,
    epsilon_cost: float,
    remaining_epsilon: float,
    similarity: dict[str, Any],
) -> dict[str, Any]:
    max_sim = float(similarity["maxSimilarityScore"])
    related = similarity["relatedQueries"]

    if cohort_size == 0:
        return {
            "allowed": False,
            "blockReason": "Zero-record cohort matches these predicates. Empty cohorts cannot be queried.",
            "similarityScore": max_sim,
            "riskScore": 45,
            "riskLevel": "Medium",
            "recommendedAction": "Broaden filter predicates to match an active group of at least 5 records.",
            "relatedQueries": related,
            "alert": None,
        }

    if cohort_size < 5:
        return {
            "allowed": False,
            "blockReason": f"Small-cohort k-anonymity block: matching cohort has {cohort_size} record(s), below minimum threshold k = 5.",
            "similarityScore": max_sim,
            "riskScore": 88,
            "riskLevel": "Critical",
            "recommendedAction": "Remove narrow role or subgroup filters so the cohort contains at least 5 employees.",
            "relatedQueries": related,
            "alert": {
                "alertType": "SMALL_COHORT_PROBE",
                "severity": "Critical",
                "description": f"Blocked narrow aggregate targeting {cohort_size} record(s) (k < 5 threshold).",
                "recommendedAction": "Broaden query filters to enforce k-anonymity.",
            },
        }

    if similarity["differencingDetected"]:
        reason = (
            similarity["differencingReason"]
            or "Cumulative differencing leakage attack detected across repeated queries."
        )
        return {
            "allowed": False,
            "blockReason": reason,
            "similarityScore": max(max_sim, 0.85),
            "riskScore": 92,
            "riskLevel": "Critical",
            "recommendedAction": "Query blocked to prevent exact subgroup inference via partition subtraction.",
            "relatedQueries": related,
            "alert": {
                "alertType": "CUMULATIVE_DIFFERENCING_ATTACK",
                "severity": "Critical",
                "description": similarity["differencingReason"]
                or "Complementary partition differencing detected.",
                "recommendedAction": "Review analyst query sequence for complementary inference attempts.",
            },
        }

    if similarity["exactRepeatDetected"]:
        return {
            "allowed": False,
            "blockReason": "Repeated identical aggregate query blocked to prevent noise-averaging variance reduction.",
            "similarityScore": 1.0,
            "riskScore": 82,
            "riskLevel": "High",
            "recommendedAction": "Use your previously issued DP result from Query History instead of re-querying the same cohort.",
            "relatedQueries": related,
            "alert": {
                "alertType": "REPEATED_AVERAGING_PROBE",
                "severity": "High",
                "description": "Blocked repeated execution of an identical aggregate signature.",
                "recommendedAction": "Inspect repeated identical query attempts.",
            },
        }

    if remaining_epsilon + 1e-9 < epsilon_cost:
        return {
            "allowed": False,
            "blockReason": f"Insufficient remaining privacy budget ({remaining_epsilon:.2f} ε available, {epsilon_cost:.2f} ε required).",
            "similarityScore": max_sim,
            "riskScore": 76,
            "riskLevel": "High",
            "recommendedAction": "Request an Administrator privacy budget increase or use a smaller epsilon per query.",
            "relatedQueries": related,
            "alert": {
                "alertType": "PRIVACY_BUDGET_EXHAUSTED",
                "severity": "High",
                "description": f"Query blocked because remaining budget ({remaining_epsilon:.2f} ε) is below requested cost ({epsilon_cost:.2f} ε).",
                "recommendedAction": "Wait for budget review by an Administrator.",
            },
        }

    cohort_penalty = 22 if cohort_size < 12 else 10 if cohort_size < 25 else 3
    sim_penalty = round(max_sim * 38)
    eps_penalty = round(epsilon_cost * 18)
    risk_score = min(72, max(8, cohort_penalty + sim_penalty + eps_penalty))
    risk_level = "High" if risk_score >= 60 else "Medium" if risk_score >= 35 else "Low"

    return {
        "allowed": True,
        "blockReason": None,
        "similarityScore": max_sim,
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "recommendedAction": (
            "Safe execution within calibrated Laplace privacy budget."
            if risk_level == "Low"
            else "Monitor cumulative cohort overlap on subsequent queries."
        ),
        "relatedQueries": related,
        "alert": None,
    }
