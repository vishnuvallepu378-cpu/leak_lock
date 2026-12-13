from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from .query_parser import (
    ParsedAnalyticalQuery,
    evaluate_cohort_and_values,
    parse_and_validate_analytical_query,
)


def _tokenize_query(text: str) -> set[str]:
    cleaned = re.sub(r"[^a-z0-9_]+", " ", text.lower()).strip()
    return {tok for tok in cleaned.split() if tok}


def _jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    intersection = len(a & b)
    union = len(a) + len(b) - intersection
    return 0.0 if union == 0 else intersection / union


def _set_overlap_coefficient(a: set[int], b: set[int]) -> float:
    if not a or not b:
        return 0.0
    intersection = len(a & b)
    min_size = min(len(a), len(b))
    return 0.0 if min_size == 0 else intersection / min_size


def analyze_query_similarity(
    db: sqlite3.Connection,
    user_id: int,
    current_query: ParsedAnalyticalQuery,
    current_row_ids: list[int],
    dataset_schemas: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    prior_rows = db.execute(
        """
        SELECT id, query_text, normalized_signature, operation_type, target_attribute,
               filter_predicate, cohort_size, status, created_at
        FROM queries
        WHERE user_id = ? AND dataset_name = ? AND deleted_at IS NULL
        ORDER BY id DESC
        LIMIT 40
        """,
        (user_id, current_query.dataset),
    ).fetchall()

    current_tokens = _tokenize_query(current_query.raw_text)
    current_set = set(current_row_ids)
    current_filter_keys = set(current_query.filters.keys())

    comparisons: list[dict[str, Any]] = []
    allowed_cohort_sets: list[dict[str, Any]] = []

    exact_repeat_detected = False
    differencing_detected = False
    differencing_reason: str | None = None

    for prior in prior_rows:
        prior_filters = json.loads(prior["filter_predicate"] or "{}")
        prior_parsed_res = parse_and_validate_analytical_query(
            prior["query_text"], dataset_schemas=dataset_schemas
        )
        prior_row_ids = (
            evaluate_cohort_and_values(
                db, prior_parsed_res["parsed"], dataset_schemas=dataset_schemas
            )["rowIds"]
            if prior_parsed_res["ok"]
            else []
        )
        prior_set = set(prior_row_ids)

        lexical = _jaccard_similarity(current_tokens, _tokenize_query(prior["query_text"]))

        structural = 0.0
        if prior["operation_type"] == current_query.operation:
            structural += 0.35
        if prior["target_attribute"] == current_query.attribute:
            structural += 0.35
        prior_filter_keys = set(prior_filters.keys())
        structural += 0.3 * _jaccard_similarity(current_filter_keys, prior_filter_keys)

        subset_overlap = _set_overlap_coefficient(current_set, prior_set)
        composite = round(0.25 * lexical + 0.35 * structural + 0.4 * subset_overlap, 4)

        is_exact_repeat = (
            prior["status"] == "Allowed"
            and prior["normalized_signature"] == current_query.normalized_signature
        )
        if is_exact_repeat:
            exact_repeat_detected = True

        diff_flag = False
        if prior["status"] == "Allowed" and prior["target_attribute"] == current_query.attribute:
            intersection = len(current_set & prior_set)
            is_subset = (
                (intersection == len(current_set) and len(current_set) < len(prior_set))
                or (intersection == len(prior_set) and len(prior_set) < len(current_set))
            )
            size_delta = abs(len(prior_set) - len(current_set))

            if is_subset and 0 < size_delta <= 4:
                diff_flag = True
                differencing_detected = True
                differencing_reason = (
                    f"Subset differencing detected against Query #{prior['id']}: "
                    f"cohort delta is only {size_delta} record(s), risking individual attribute reconstruction."
                )

            allowed_cohort_sets.append(
                {
                    "id": prior["id"],
                    "op": prior["operation_type"],
                    "attr": prior["target_attribute"],
                    "rowSet": prior_set,
                    "filters": prior_filters,
                }
            )

        comparisons.append(
            {
                "comparedQueryId": prior["id"],
                "comparedQueryText": prior["query_text"],
                "comparedStatus": prior["status"],
                "comparedCreatedAt": prior["created_at"],
                "lexicalSimilarity": round(lexical, 4),
                "structuralSimilarity": round(structural, 4),
                "subsetOverlapScore": round(subset_overlap, 4),
                "compositeSimilarity": composite,
                "differencingFlag": diff_flag,
                "isExactRepeat": is_exact_repeat,
            }
        )

    if not differencing_detected and len(allowed_cohort_sets) >= 2:
        for i in range(len(allowed_cohort_sets)):
            if differencing_detected:
                break
            for j in range(i + 1, len(allowed_cohort_sets)):
                if differencing_detected:
                    break
                q_a = allowed_cohort_sets[i]
                q_b = allowed_cohort_sets[j]
                if q_a["attr"] != current_query.attribute or q_b["attr"] != current_query.attribute:
                    continue

                if len(q_a["rowSet"]) >= len(q_b["rowSet"]):
                    superset, part_one = q_a, q_b
                else:
                    superset, part_one = q_b, q_a

                part_one_in_super = len(part_one["rowSet"] & superset["rowSet"]) == len(part_one["rowSet"])
                curr_in_super = len(current_set & superset["rowSet"]) == len(current_set)
                overlap_parts = len(part_one["rowSet"] & current_set)

                if (
                    part_one_in_super
                    and curr_in_super
                    and len(part_one["rowSet"]) < len(superset["rowSet"])
                    and len(current_set) < len(superset["rowSet"])
                    and overlap_parts == 0
                ):
                    uncovered = len(superset["rowSet"]) - (len(part_one["rowSet"]) + len(current_set))
                    if uncovered <= 3:
                        differencing_detected = True
                        if uncovered == 0:
                            differencing_reason = (
                                f"Complementary partition leakage detected: combining Query #{superset['id']}, "
                                f"Query #{part_one['id']}, and this query completely partitions the "
                                f"{len(superset['rowSet'])}-record cohort."
                            )
                        else:
                            differencing_reason = (
                                f"Complementary partition differencing detected: combining Query #{superset['id']}, "
                                f"Query #{part_one['id']}, and this query isolates {uncovered} remaining record(s)."
                            )
                        for comp in comparisons:
                            if comp["comparedQueryId"] == part_one["id"]:
                                comp["differencingFlag"] = True
                                break

    comparisons.sort(key=lambda c: c["compositeSimilarity"], reverse=True)
    top_related = comparisons[:5]
    max_similarity = top_related[0]["compositeSimilarity"] if top_related else 0.0

    return {
        "maxSimilarityScore": max_similarity,
        "differencingDetected": differencing_detected,
        "differencingReason": differencing_reason,
        "exactRepeatDetected": exact_repeat_detected,
        "relatedQueries": top_related,
    }
