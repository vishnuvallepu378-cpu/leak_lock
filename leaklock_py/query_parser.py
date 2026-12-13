from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

ALLOWED_OPS = {"COUNT", "SUM", "AVG", "MIN", "MAX"}
NUMERIC_ATTRS = {"salary", "bonus", "performance_score", "tenure_years"}
FILTER_COLUMNS: dict[str, list[str]] = {
    "department": ["Department A", "Department B", "Department C", "Department D"],
    "gender": ["Female", "Male"],
    "role_level": ["Associate", "Senior", "Manager", "Director"],
    "age_bracket": ["25-34", "35-44", "45-54", "55+"],
}

_BANNED_PATTERN = re.compile(
    r";|--|/\*|\*/|\b(DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|ATTACH|PRAGMA|UNION|EXEC|INTO|REPLACE|TRUNCATE|HAVING|GROUP\s+BY|ORDER\s+BY|LIMIT)\b",
    re.IGNORECASE,
)
_SELECT_RE = re.compile(
    r"^SELECT\s+(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*(\*|[a-z_][a-z0-9_]*)\s*\)\s+FROM\s+([a-z_][a-z0-9_]*)(?:\s+WHERE\s+(.+))?$",
    re.IGNORECASE,
)
_WHERE_CLAUSE_RE = re.compile(r"^([a-z_][a-z0-9_]*)\s*=\s*'([^']+)'$", re.IGNORECASE)


@dataclass
class ParsedAnalyticalQuery:
    raw_text: str
    dataset: str
    operation: str
    attribute: str
    filters: dict[str, str]
    normalized_signature: str


def parse_and_validate_analytical_query(
    raw_input: Any, dataset_schemas: dict[str, dict[str, Any]] | None = None
) -> dict[str, Any]:
    if not isinstance(raw_input, str):
        return {"ok": False, "reason": "Query text must be a string."}

    trimmed = re.sub(r"\s+", " ", raw_input.strip())
    if len(trimmed) < 10 or len(trimmed) > 400:
        return {"ok": False, "reason": "Query must be between 10 and 400 characters."}

    if _BANNED_PATTERN.search(trimmed):
        return {
            "ok": False,
            "reason": "SQL injection or disallowed statement syntax detected. Only single read-only SELECT aggregates are permitted.",
        }

    match = _SELECT_RE.match(trimmed)
    if not match:
        return {
            "ok": False,
            "reason": (
                'Only parameterized single-aggregate queries on an approved dataset (e.g. "employees" or a connected website dataset) are allowed '
                "(e.g., SELECT AVG(salary) FROM employees WHERE department = 'Department A'). "
                "Raw SELECT * row retrieval is blocked."
            ),
        }

    operation = match.group(1).upper()
    raw_attr = match.group(2).lower()
    table_name = match.group(3).lower()
    where_part = match.group(4).strip() if match.group(4) else None

    if operation not in ALLOWED_OPS:
        return {"ok": False, "reason": f'Unsupported aggregate operation "{operation}".'}

    if table_name == "employees":
        numeric_attrs = NUMERIC_ATTRS
        filter_columns = FILTER_COLUMNS
    elif dataset_schemas and table_name in dataset_schemas:
        ds = dataset_schemas[table_name]
        numeric_attrs = {a["name"] for a in ds.get("attributes", [])}
        filter_columns = ds.get("filters", {})
    else:
        return {
            "ok": False,
            "reason": f'Access denied for table "{table_name}". Select "employees" or a connected website dataset.',
        }

    if raw_attr == "*":
        if operation != "COUNT":
            return {"ok": False, "reason": 'Wildcard "*" is only allowed inside COUNT(*).'}
    elif raw_attr not in numeric_attrs:
        allowed_list = ", ".join(sorted(numeric_attrs)) if numeric_attrs else "COUNT(*)"
        return {
            "ok": False,
            "reason": f'Attribute "{raw_attr}" is not an approved numeric aggregate target on "{table_name}" ({allowed_list}).',
        }

    filters: dict[str, str] = {}
    if where_part:
        clauses = re.split(r"\s+AND\s+", where_part, flags=re.IGNORECASE)
        for clause in clauses:
            m = _WHERE_CLAUSE_RE.match(clause.strip())
            if not m:
                return {
                    "ok": False,
                    "reason": (
                        "WHERE clause must use equality predicates joined by AND "
                        "(e.g., department = 'Department A' AND gender = 'Female')."
                    ),
                }
            col = m.group(1).lower()
            val = m.group(2).strip()
            allowed_values = filter_columns.get(col)
            if not allowed_values:
                allowed_cols = ", ".join(sorted(filter_columns.keys())) or "none"
                return {
                    "ok": False,
                    "reason": f'Filter column "{col}" is not approved on "{table_name}" (allowed: {allowed_cols}).',
                }
            matched_val = next((v for v in allowed_values if str(v).lower() == val.lower()), None)
            if matched_val is None:
                return {
                    "ok": False,
                    "reason": f'Invalid value "{val}" for "{col}". Allowed values: {", ".join(allowed_values[:12])}.',
                }
            if col in filters and filters[col] != matched_val:
                return {"ok": False, "reason": f'Conflicting predicates on "{col}".'}
            filters[col] = matched_val

    sig_filters = "&".join(f"{k}={filters[k]}" for k in sorted(filters.keys()))
    normalized_signature = f"{operation}({raw_attr})@{table_name}[{sig_filters}]"

    return {
        "ok": True,
        "parsed": ParsedAnalyticalQuery(
            raw_text=trimmed,
            dataset=table_name,
            operation=operation,
            attribute=raw_attr,
            filters=filters,
            normalized_signature=normalized_signature,
        ),
    }


def evaluate_cohort_and_values(
    db: sqlite3.Connection,
    parsed: ParsedAnalyticalQuery,
    dataset_schemas: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if parsed.dataset == "employees":
        where_clauses: list[str] = []
        params: list[str] = []

        for col in sorted(parsed.filters.keys()):
            if col not in FILTER_COLUMNS:
                continue
            where_clauses.append(f"{col} = ?")
            params.append(parsed.filters[col])

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        attr_col = "1" if parsed.attribute == "*" else parsed.attribute

        rows = db.execute(
            f"SELECT id, {attr_col} as val FROM protected_employees {where_sql} ORDER BY id ASC",
            params,
        ).fetchall()

        return {
            "cohortSize": len(rows),
            "rowIds": [int(r["id"]) for r in rows],
            "values": [float(r["val"]) for r in rows],
        }

    ds = (dataset_schemas or {}).get(parsed.dataset)
    if not ds:
        return {"cohortSize": 0, "rowIds": [], "values": []}

    dataset_id = int(ds["id"])
    raw_rows = db.execute(
        "SELECT id, row_json FROM external_dataset_rows WHERE dataset_id = ? ORDER BY row_index ASC",
        (dataset_id,),
    ).fetchall()

    row_ids: list[int] = []
    values: list[float] = []
    for rr in raw_rows:
        obj = json.loads(rr["row_json"])
        matched = True
        for fcol, fval in parsed.filters.items():
            if str(obj.get(fcol, "")).strip().lower() != str(fval).strip().lower():
                matched = False
                break
        if not matched:
            continue

        if parsed.attribute == "*":
            row_ids.append(int(rr["id"]))
            values.append(1.0)
        else:
            raw_val = obj.get(parsed.attribute)
            if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
                row_ids.append(int(rr["id"]))
                values.append(float(raw_val))

    return {
        "cohortSize": len(row_ids),
        "rowIds": row_ids,
        "values": values,
    }
