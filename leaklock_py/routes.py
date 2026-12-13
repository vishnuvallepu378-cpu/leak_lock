from __future__ import annotations

import base64
import hmac
import json
import os
import re
import socket
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .audit_logger import append_audit_log, get_sanitized_audit_logs, verify_audit_hash_chain
from .crypto import generate_random_token, hash_password, sha256_hex, verify_password
from .db import db_write_lock, get_active_db_path, get_db, switch_database_connection
from .differential_privacy import compute_differentially_private_result, deduct_privacy_budget_atomic
from .leakage_detection import assess_leakage_risk
from .mailer import get_smtp_status, send_password_reset_email
from .query_parser import evaluate_cohort_and_values, parse_and_validate_analytical_query
from .query_similarity import analyze_query_similarity
from .website_connector import (
    WebsiteFetchError,
    fetch_and_profile_website,
    parse_structured_records,
    probe_website_target,
    profile_records,
    sanitize_identifier,
    validate_public_website_url,
)

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
GOOGLE_CLIENT_ID_RE = re.compile(r"^\d+-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$")
SAFE_DATA_IMAGE_RE = re.compile(r"^data:image/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$")
DEFAULT_BRANCHES = ["Headquarters", "North Branch", "South Branch", "East Branch", "West Branch"]


def _parse_branch_input(raw: Any) -> tuple[str, str | None]:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return "Headquarters", None
    if not isinstance(raw, str):
        return "Headquarters", "Branch must be a valid text name."
    cleaned = raw.strip()
    if len(cleaned) < 2 or len(cleaned) > 60:
        return "Headquarters", "Branch name must be between 2 and 60 characters."
    return cleaned, None


def _get_all_branches(db: sqlite3.Connection) -> list[str]:
    branches = list(DEFAULT_BRANCHES)
    seen = {b.lower(): b for b in branches}
    rows = db.execute(
        """
        SELECT DISTINCT branch FROM users WHERE branch IS NOT NULL AND TRIM(branch) != ''
        UNION
        SELECT DISTINCT branch FROM branch_admin_passcodes WHERE branch IS NOT NULL AND TRIM(branch) != ''
        """
    ).fetchall()
    extra: list[str] = []
    for r in rows:
        b = str(r["branch"]).strip()
        if b.lower() not in seen:
            seen[b.lower()] = b
            extra.append(b)
    return branches + sorted(extra, key=str.lower)


def _get_branch_passcodes_summary(db: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = {
        r["branch"]: r["updated_at"]
        for r in db.execute("SELECT branch, updated_at FROM branch_admin_passcodes").fetchall()
    }
    return [
        {
            "branch": b,
            "configured": b in rows,
            "updatedAt": rows.get(b),
        }
        for b in _get_all_branches(db)
    ]


def _validate_sqlite_target(raw_target: Any) -> tuple[str | None, str | None]:
    if not isinstance(raw_target, str) or not raw_target.strip():
        return None, "Database path or connection target is required."
    cleaned = raw_target.strip()
    if "\x00" in cleaned or len(cleaned) > 200:
        return None, "Invalid database path."
    if cleaned == ":memory:":
        return ":memory:", None
    active_path = get_active_db_path()
    if cleaned == active_path:
        return cleaned, None

    cwd = Path.cwd().resolve()
    try:
        candidate = (cwd / cleaned).resolve() if not Path(cleaned).is_absolute() else Path(cleaned).resolve()
    except OSError:
        return None, "Invalid database file path."

    in_cwd = candidate == cwd or cwd in candidate.parents
    in_tmp = str(candidate).startswith("/tmp/")
    if not (in_cwd or in_tmp):
        return None, "SQLite database path must reside inside the application workspace or /tmp."

    if candidate.suffix.lower() not in (".db", ".sqlite", ".sqlite3"):
        return None, "SQLite database file must end with .db, .sqlite, or .sqlite3."

    if in_cwd:
        rel = "./" + str(candidate.relative_to(cwd))
        return rel, None
    return str(candidate), None


def _parse_tcp_target(raw_target: Any) -> tuple[str | None, int | None, str | None]:
    if not isinstance(raw_target, str) or not raw_target.strip():
        return None, None, "Host and port are required (e.g., db.internal:5432)."
    cleaned = raw_target.strip()
    if "://" in cleaned:
        parsed = urllib.parse.urlparse(cleaned)
        host = parsed.hostname
        port = parsed.port
        if not port:
            scheme = (parsed.scheme or "").lower()
            port = 5432 if "postgres" in scheme else 3306 if "mysql" in scheme else 1433 if "sqlserver" in scheme else None
    elif ":" in cleaned:
        host_part, _, port_part = cleaned.rpartition(":")
        host = host_part.strip("[] ")
        try:
            port = int(port_part.strip())
        except ValueError:
            port = None
    else:
        return None, None, "Specify host:port or a valid database URL."

    if not host or not port or not (1 <= port <= 65535):
        return None, None, "Valid host and TCP port (1-65535) are required."
    return host, port, None


def _test_database_target(engine: str, raw_target: Any) -> dict[str, Any]:
    start = time.perf_counter()
    if engine == "sqlite-memory":
        conn = sqlite3.connect(":memory:", timeout=5)
        try:
            ver = conn.execute("SELECT sqlite_version()").fetchone()[0]
            integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            conn.close()
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "ok": True,
            "engine": "sqlite-memory",
            "target": ":memory:",
            "latencyMs": latency_ms,
            "sqliteVersion": ver,
            "integrity": integ,
            "tableCount": 0,
            "message": f"In-memory SQLite {ver} probe succeeded ({latency_ms} ms).",
        }

    if engine == "sqlite":
        target, err = _validate_sqlite_target(raw_target)
        if err or not target:
            return {"ok": False, "error": err or "Invalid SQLite path."}
        try:
            if target != ":memory:":
                Path(target).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(target, timeout=5)
            try:
                ver = conn.execute("SELECT sqlite_version()").fetchone()[0]
                integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
                tbl_cnt = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                ).fetchone()[0]
            finally:
                conn.close()
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "ok": True,
                "engine": "sqlite",
                "target": target,
                "latencyMs": latency_ms,
                "sqliteVersion": ver,
                "integrity": integ,
                "tableCount": tbl_cnt,
                "message": f"SQLite {ver} connected at {target} ({latency_ms} ms, {tbl_cnt} tables, integrity: {integ}).",
            }
        except Exception as exc:
            return {"ok": False, "error": f"SQLite connection failed: {exc}"}

    if engine == "tcp":
        host, port, err = _parse_tcp_target(raw_target)
        if err or not host or not port:
            return {"ok": False, "error": err or "Invalid TCP target."}
        try:
            with socket.create_connection((host, port), timeout=3):
                pass
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "ok": True,
                "engine": "tcp",
                "target": f"{host}:{port}",
                "latencyMs": latency_ms,
                "message": f"TCP endpoint {host}:{port} reachable ({latency_ms} ms). Live analytical storage uses SQLite.",
            }
        except OSError as exc:
            return {"ok": False, "error": f"Unable to reach {host}:{port}: {exc}"}

    if engine == "website":
        return probe_website_target(raw_target)

    return {"ok": False, "error": 'Unsupported engine. Choose "sqlite", "sqlite-memory", "tcp", or "website".'}


def _get_active_db_diagnostics(db: sqlite3.Connection) -> dict[str, Any]:
    active_path = get_active_db_path()
    sqlite_ver = db.execute("SELECT sqlite_version()").fetchone()[0]
    journal_mode = db.execute("PRAGMA journal_mode").fetchone()[0]
    table_count = db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
    file_size = 0
    if active_path != ":memory:":
        try:
            file_size = Path(active_path).stat().st_size
        except OSError:
            file_size = 0
    return {
        "engine": "sqlite-memory" if active_path == ":memory:" else "sqlite",
        "target": active_path,
        "sqliteVersion": sqlite_ver,
        "journalMode": str(journal_mode).upper(),
        "tableCount": table_count,
        "fileSizeBytes": file_size,
        "counts": {
            "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "queries": db.execute("SELECT COUNT(*) FROM queries WHERE deleted_at IS NULL").fetchone()[0],
            "auditLogs": db.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0],
            "employees": db.execute("SELECT COUNT(*) FROM protected_employees").fetchone()[0],
            "branchPasscodes": db.execute("SELECT COUNT(*) FROM branch_admin_passcodes").fetchone()[0],
        },
    }


def _built_in_employees_schema() -> dict[str, Any]:
    return {
        "id": None,
        "tableName": "employees",
        "displayName": "Protected Employees (Built-in)",
        "sourceType": "builtin",
        "sourceUrl": None,
        "format": "sqlite",
        "rowCount": 400,
        "attributes": [
            {"name": "salary", "label": "Annual Salary (INR)", "unit": "INR", "bounds": [30000, 350000]},
            {"name": "bonus", "label": "Annual Bonus (INR)", "unit": "INR", "bounds": [0, 120000]},
            {"name": "performance_score", "label": "Performance Rating", "unit": "points", "bounds": [1, 5]},
            {"name": "tenure_years", "label": "Tenure", "unit": "years", "bounds": [0, 40]},
        ],
        "filters": {
            "department": ["Department A", "Department B", "Department C", "Department D"],
            "gender": ["Female", "Male"],
            "role_level": ["Associate", "Senior", "Manager", "Director"],
            "age_bracket": ["25-34", "35-44", "45-54", "55+"],
        },
        "presets": [
            {
                "label": "Dept A Mean Salary",
                "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
                "epsilonCost": 0.5,
            },
            {
                "label": "Dept A Female Mean Salary",
                "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Female'",
                "epsilonCost": 0.5,
            },
            {
                "label": "Dept A Male Mean Salary (Differencing Test)",
                "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Male'",
                "epsilonCost": 0.5,
            },
            {
                "label": "Small-Cohort Probe (Director Dept A)",
                "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'",
                "epsilonCost": 0.4,
            },
            {
                "label": "Company-Wide Count",
                "query": "SELECT COUNT(*) FROM employees",
                "epsilonCost": 0.3,
            },
        ],
    }


def _generate_dataset_presets(
    table_name: str, attributes: list[dict[str, Any]], filters: dict[str, list[str]]
) -> list[dict[str, Any]]:
    presets: list[dict[str, Any]] = [
        {
            "label": "Total Record Count",
            "query": f"SELECT COUNT(*) FROM {table_name}",
            "epsilonCost": 0.3,
        }
    ]
    first_attr = attributes[0]["name"] if attributes else None
    if first_attr:
        presets.append(
            {
                "label": f"Overall Mean ({first_attr})",
                "query": f"SELECT AVG({first_attr}) FROM {table_name}",
                "epsilonCost": 0.5,
            }
        )
    if filters:
        f_col, f_vals = next(iter(filters.items()))
        op = "AVG" if first_attr else "COUNT"
        target = first_attr or "*"
        if f_vals:
            presets.append(
                {
                    "label": f"{f_col}: {f_vals[0]}",
                    "query": f"SELECT {op}({target}) FROM {table_name} WHERE {f_col} = '{f_vals[0]}'",
                    "epsilonCost": 0.5,
                }
            )
        if len(f_vals) >= 2:
            presets.append(
                {
                    "label": f"{f_col}: {f_vals[1]}",
                    "query": f"SELECT {op}({target}) FROM {table_name} WHERE {f_col} = '{f_vals[1]}'",
                    "epsilonCost": 0.5,
                }
            )
    return presets


def _format_external_dataset(row: sqlite3.Row) -> dict[str, Any]:
    schema = json.loads(row["schema_json"])
    attrs = schema.get("attributes", [])
    flts = schema.get("filters", {})
    return {
        "id": row["id"],
        "tableName": row["table_name"],
        "displayName": row["display_name"],
        "sourceType": row["source_type"],
        "sourceUrl": row["source_url"],
        "format": row["format"],
        "rowCount": int(row["row_count"]),
        "attributes": attrs,
        "filters": flts,
        "presets": _generate_dataset_presets(row["table_name"], attrs, flts),
        "createdBy": row["created_by"],
        "lastSyncedAt": row["last_synced_at"],
        "createdAt": row["created_at"],
    }


def _load_external_dataset_schemas(db: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    rows = db.execute(
        """
        SELECT id, table_name, display_name, source_type, source_url, format, row_count, schema_json
        FROM external_datasets
        ORDER BY id ASC
        """
    ).fetchall()
    result: dict[str, dict[str, Any]] = {}
    for r in rows:
        schema = json.loads(r["schema_json"])
        result[str(r["table_name"])] = {
            "id": int(r["id"]),
            "tableName": r["table_name"],
            "displayName": r["display_name"],
            "sourceType": r["source_type"],
            "sourceUrl": r["source_url"],
            "format": r["format"],
            "rowCount": int(r["row_count"]),
            "attributes": schema.get("attributes", []),
            "filters": schema.get("filters", {}),
        }
    return result


def _upsert_external_dataset(
    db: sqlite3.Connection,
    *,
    display_name: str,
    source_type: str,
    source_url: str | None,
    fmt: str,
    records: list[dict[str, Any]],
    schema: dict[str, Any],
    user_id: int,
    existing_row: sqlite3.Row | None = None,
) -> sqlite3.Row:
    schema_str = json.dumps(schema)
    if existing_row is not None:
        dataset_id = int(existing_row["id"])
        db.execute(
            """
            UPDATE external_datasets
            SET display_name = ?, format = ?, row_count = ?, schema_json = ?, last_synced_at = datetime('now')
            WHERE id = ?
            """,
            (display_name, fmt, len(records), schema_str, dataset_id),
        )
        db.execute("DELETE FROM external_dataset_rows WHERE dataset_id = ?", (dataset_id,))
    else:
        base_slug = sanitize_identifier(display_name, prefix="ds_")
        if base_slug == "employees":
            base_slug = "ds_external_employees"
        candidate = base_slug
        suffix = 2
        while db.execute("SELECT 1 FROM external_datasets WHERE table_name = ?", (candidate,)).fetchone():
            candidate = f"{base_slug[:38]}_{suffix}"
            suffix += 1
        cur = db.execute(
            """
            INSERT INTO external_datasets
            (table_name, display_name, source_type, source_url, format, row_count, schema_json, created_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (candidate, display_name, source_type, source_url, fmt, len(records), schema_str, user_id),
        )
        dataset_id = int(cur.lastrowid)

    db.executemany(
        "INSERT INTO external_dataset_rows (dataset_id, row_index, row_json) VALUES (?, ?, ?)",
        [(dataset_id, idx, json.dumps(rec)) for idx, rec in enumerate(records)],
    )
    return db.execute("SELECT * FROM external_datasets WHERE id = ?", (dataset_id,)).fetchone()


@dataclass
class RequestContext:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: Any
    ip: str
    user_agent: str
    auth: dict[str, Any] | None = None


class HttpResult:
    def __init__(self, status: int, data: Any):
        self.status = status
        self.data = data


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_iso_dt(value: str) -> datetime:
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _get_query_param(ctx: RequestContext, key: str, default: str = "") -> str:
    vals = ctx.query.get(key)
    return vals[0] if vals else default


def _get_google_oauth_config() -> tuple[str | None, bool]:
    raw = (os.environ.get("GOOGLE_CLIENT_ID") or "").strip().strip('"').strip("'")
    if not raw:
        return None, False
    if not GOOGLE_CLIENT_ID_RE.match(raw):
        return None, True
    return raw, False


def _create_session(
    db: sqlite3.Connection,
    user_id: int,
    remember_me: bool,
    ip: str,
    user_agent: str,
) -> dict[str, str]:
    raw_token = generate_random_token(32)
    token_hash = sha256_hex(raw_token)
    ttl = timedelta(days=30) if remember_me else timedelta(hours=12)
    expires_at = _iso_utc(datetime.now(timezone.utc) + ttl)
    db.execute(
        """
        INSERT INTO user_sessions (user_id, token_hash, remember_me, ip_address, user_agent, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, token_hash, 1 if remember_me else 0, ip, user_agent[:200], expires_at),
    )
    return {"token": raw_token, "expiresAt": expires_at}


def _format_user_response(db: sqlite3.Connection, user_id: int) -> dict[str, Any] | None:
    row = db.execute(
        """
        SELECT u.id, u.full_name, u.email, u.branch, u.auth_provider, u.is_active, u.email_verified,
               u.avatar_url, u.created_at, r.name as role_name
        FROM users u
        INNER JOIN roles r ON r.id = u.role_id
        WHERE u.id = ?
        """,
        (user_id,),
    ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "fullName": row["full_name"],
        "email": row["email"],
        "branch": row["branch"] or "Headquarters",
        "role": row["role_name"],
        "authProvider": row["auth_provider"],
        "isActive": bool(row["is_active"]),
        "emailVerified": bool(row["email_verified"]),
        "avatarUrl": row["avatar_url"],
        "createdAt": row["created_at"],
    }


def _get_env_admin_passcode() -> tuple[str | None, bool]:
    raw = (os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip()
    if not raw:
        return None, False
    if len(raw) < 8:
        return None, True
    return raw, False


def _verify_server_admin_passcode(
    db: sqlite3.Connection, passcode: Any, branch: str | None = None
) -> dict[str, Any]:
    clean_branch = branch.strip() if isinstance(branch, str) and branch.strip() else None
    if clean_branch:
        branch_row = db.execute(
            "SELECT passcode_hash FROM branch_admin_passcodes WHERE branch = ?",
            (clean_branch,),
        ).fetchone()
        if branch_row and branch_row["passcode_hash"]:
            if not isinstance(passcode, str) or not verify_password(passcode.strip(), branch_row["passcode_hash"]):
                return {
                    "configured": True,
                    "valid": False,
                    "error": f"Invalid Server Admin Passcode for {clean_branch}.",
                }
            return {"configured": True, "valid": True}

    configured_passcode, _ = _get_env_admin_passcode()
    db_row = db.execute(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
    ).fetchone()

    if db_row and db_row["setting_value"]:
        if not isinstance(passcode, str) or not verify_password(passcode.strip(), db_row["setting_value"]):
            return {"configured": True, "valid": False, "error": "Invalid Server Admin Passcode."}
        return {"configured": True, "valid": True}

    if configured_passcode:
        if not isinstance(passcode, str):
            return {"configured": True, "valid": False, "error": "Server Admin Passcode is required."}
        a = passcode.strip().encode("utf-8")
        b = configured_passcode.encode("utf-8")
        if len(a) != len(b) or not hmac.compare_digest(a, b):
            return {"configured": True, "valid": False, "error": "Invalid Server Admin Passcode."}
        return {"configured": True, "valid": True}

    return {"configured": False, "valid": False}


def _require_auth(ctx: RequestContext) -> HttpResult | None:
    header = ctx.headers.get("authorization") or ""
    if not header.startswith("Bearer "):
        return HttpResult(401, {"error": "Authentication required. Sign in to continue."})
    raw_token = header[len("Bearer ") :].strip()
    if not raw_token:
        return HttpResult(401, {"error": "Invalid authorization token."})

    token_hash = sha256_hex(raw_token)
    with db_write_lock() as db:
        row = db.execute(
            """
            SELECT s.id as session_id, s.expires_at, s.revoked_at,
                   u.id as user_id, u.email, u.full_name, u.is_active,
                   r.name as role_name
            FROM user_sessions s
            INNER JOIN users u ON u.id = s.user_id
            INNER JOIN roles r ON r.id = u.role_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()

        if not row:
            return HttpResult(401, {"error": "Session not recognized. Please sign in again."})
        if row["revoked_at"]:
            return HttpResult(401, {"error": "Session has been revoked. Please sign in again."})
        if _parse_iso_dt(row["expires_at"]) <= datetime.now(timezone.utc):
            db.execute("UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?", (row["session_id"],))
            return HttpResult(401, {"error": "Session expired. Please sign in again."})
        if not row["is_active"]:
            return HttpResult(403, {"error": "Account has been deactivated by an administrator."})

        ctx.auth = {
            "id": row["user_id"],
            "email": row["email"],
            "fullName": row["full_name"],
            "role": row["role_name"],
            "sessionId": row["session_id"],
        }
    return None


def _require_admin(ctx: RequestContext) -> HttpResult | None:
    err = _require_auth(ctx)
    if err:
        return err
    if not ctx.auth or ctx.auth["role"] != "Admin":
        return HttpResult(403, {"error": "Administrator privileges required for this action."})
    return None


def _password_strength_error(pw: Any, label: str = "Password") -> str | None:
    if not isinstance(pw, str) or len(pw) < 8:
        return f"{label} must be at least 8 characters long."
    if not re.search(r"[A-Z]", pw) or not re.search(r"[a-z]", pw) or not re.search(r"[0-9]", pw):
        return f"{label} must contain uppercase, lowercase, and numeric characters."
    return None


def _decode_b64_utf8(value: str) -> str:
    return base64.b64decode(value, validate=True).decode("utf-8")


def _row_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(r) for r in rows]


def _resolve_public_base_url(ctx: RequestContext) -> str:
    env_url = (os.environ.get("APP_URL") or "").strip().rstrip("/")
    if env_url.startswith(("http://", "https://")) and "\r" not in env_url and "\n" not in env_url:
        return env_url
    origin = (ctx.headers.get("origin") or "").strip().rstrip("/")
    if origin.startswith(("http://", "https://")) and "\r" not in origin and "\n" not in origin:
        return origin
    host = (ctx.headers.get("x-forwarded-host") or ctx.headers.get("host") or "").strip()
    if host and "\r" not in host and "\n" not in host and "/" not in host:
        proto = (ctx.headers.get("x-forwarded-proto") or "http").split(",")[0].strip().lower()
        if proto not in ("http", "https"):
            proto = "http"
        return f"{proto}://{host}"
    return "http://127.0.0.1:3000"


def _issue_password_reset_and_send_email(
    db: sqlite3.Connection,
    user_row: sqlite3.Row,
    ctx: RequestContext,
    reason: str = "",
) -> dict[str, Any]:
    raw_token = generate_random_token(24)
    token_hash = sha256_hex(raw_token)
    expires_at = _iso_utc(datetime.now(timezone.utc) + timedelta(minutes=30))

    db.execute(
        "UPDATE password_resets SET used_at = datetime('now') WHERE user_id = ? AND used_at IS NULL",
        (user_row["id"],),
    )
    db.execute(
        "INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
        (user_row["id"], token_hash, expires_at),
    )

    base_url = _resolve_public_base_url(ctx)
    reset_link = (
        f"{base_url}/?resetToken={urllib.parse.quote(raw_token)}"
        f"&email={urllib.parse.quote(user_row['email'])}"
    )
    mail_res = send_password_reset_email(
        recipient_email=user_row["email"],
        recipient_name=user_row["full_name"] or "Analyst",
        reset_link=reset_link,
        reset_code=raw_token,
        branch=user_row["branch"] or "Headquarters",
        reason=reason,
    )
    dispatch_status = (
        "Sent"
        if mail_res["sent"]
        else ("NotConfigured" if not mail_res["configured"] else "Failed")
    )
    db.execute(
        """
        INSERT INTO email_dispatch_logs (user_id, recipient_email, subject, provider, status, error_detail)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            user_row["id"],
            user_row["email"],
            "Leak Lock — Password Reset Link & Verification Code",
            mail_res.get("provider") or "smtp",
            dispatch_status,
            mail_res.get("error"),
        ),
    )
    return {
        "mailResult": mail_res,
        "resetLink": reset_link,
        "resetToken": raw_token,
    }


def dispatch_api(ctx: RequestContext) -> HttpResult:
    path = ctx.path
    method = ctx.method.upper()
    body = ctx.body if isinstance(ctx.body, dict) else {}

    if method == "GET" and path == "/api/health":
        return HttpResult(200, {"status": "ok", "service": "Leak Lock", "runtime": "python"})

    # --- AUTH ROUTES ---
    if method == "GET" and path == "/api/auth/config":
        with db_write_lock() as db:
            admin_cnt = db.execute(
                """
                SELECT COUNT(*) as cnt FROM users u
                INNER JOIN roles r ON r.id = u.role_id
                WHERE r.name = 'Admin'
                """
            ).fetchone()["cnt"]
            client_id, invalid = _get_google_oauth_config()
            db_passcode = db.execute(
                "SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
            ).fetchone()
            env_passcode, env_passcode_invalid = _get_env_admin_passcode()
            branch_passcodes = _get_branch_passcodes_summary(db)
            global_configured = bool(
                (db_passcode and db_passcode["setting_value"])
                or env_passcode
            )
            return HttpResult(
                200,
                {
                    "googleClientId": client_id,
                    "googleClientIdInvalid": invalid,
                    "hasAdminAccount": admin_cnt > 0,
                    "adminPasscodeConfigured": global_configured
                    or any(item["configured"] for item in branch_passcodes),
                    "globalAdminPasscodeConfigured": global_configured,
                    "adminPasscodeInvalid": env_passcode_invalid,
                    "emailResetConfigured": get_smtp_status()["configured"],
                    "branches": [item["branch"] for item in branch_passcodes],
                    "branchPasscodesConfigured": {
                        item["branch"]: item["configured"] for item in branch_passcodes
                    },
                },
            )

    if method == "POST" and path == "/api/auth/register":
        full_name = body.get("fullName")
        email = body.get("email")
        password = body.get("password")
        accept_terms = body.get("acceptTerms")
        branch, branch_err = _parse_branch_input(body.get("branch"))

        if not isinstance(full_name, str) or len(full_name.strip()) < 2 or len(full_name.strip()) > 100:
            return HttpResult(400, {"error": "Full name must be between 2 and 100 characters."})
        if branch_err:
            return HttpResult(400, {"error": branch_err})
        if not isinstance(email, str) or not EMAIL_RE.match(email.strip().lower()):
            return HttpResult(400, {"error": "Enter a valid email address."})
        pw_err = _password_strength_error(password, "Password")
        if pw_err:
            return HttpResult(400, {"error": pw_err})
        if not accept_terms:
            return HttpResult(400, {"error": "You must accept the Privacy Policy and Terms of Use."})

        normalized_email = email.strip().lower()
        with db_write_lock() as db:
            if db.execute("SELECT id FROM users WHERE email = ?", (normalized_email,)).fetchone():
                return HttpResult(409, {"error": "An account with this email already exists."})

            user_role = db.execute("SELECT id FROM roles WHERE name = 'User'").fetchone()
            password_hash = hash_password(password)
            verification_token = generate_random_token(16)

            cur = db.execute(
                """
                INSERT INTO users (full_name, email, branch, password_hash, role_id, auth_provider, is_active, email_verified, verification_token)
                VALUES (?, ?, ?, ?, ?, 'local', 1, 0, ?)
                """,
                (full_name.strip(), normalized_email, branch, password_hash, user_role["id"], verification_token),
            )
            new_user_id = int(cur.lastrowid)
            db.execute(
                """
                INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
                VALUES (?, 5.0, 0.0, 1.0)
                """,
                (new_user_id,),
            )
            append_audit_log(
                db,
                user_id=new_user_id,
                action="USER_REGISTERED",
                details={"outcome": "Created", "email": normalized_email, "branch": branch, "role": "User", "ip": ctx.ip},
            )
            session = _create_session(db, new_user_id, False, ctx.ip, ctx.user_agent)
            return HttpResult(
                201,
                {
                    "message": "Account registered. Please verify your email using the verification code.",
                    "token": session["token"],
                    "expiresAt": session["expiresAt"],
                    "verificationToken": verification_token,
                    "user": _format_user_response(db, new_user_id),
                },
            )

    if method == "POST" and path == "/api/auth/verify-email":
        email = body.get("email")
        token = body.get("token")
        if not isinstance(email, str) or not isinstance(token, str) or not token.strip():
            return HttpResult(400, {"error": "Email and verification token are required."})
        with db_write_lock() as db:
            user = db.execute(
                "SELECT id, verification_token, email_verified FROM users WHERE email = ?",
                (email.strip().lower(),),
            ).fetchone()
            if not user:
                return HttpResult(404, {"error": "Account not found."})
            if user["email_verified"]:
                return HttpResult(200, {"message": "Email address is already verified.", "emailVerified": True})
            if not user["verification_token"] or user["verification_token"] != token.strip():
                return HttpResult(400, {"error": "Invalid email verification token."})

            db.execute(
                "UPDATE users SET email_verified = 1, verification_token = NULL, updated_at = datetime('now') WHERE id = ?",
                (user["id"],),
            )
            append_audit_log(
                db,
                user_id=user["id"],
                action="EMAIL_VERIFIED",
                details={"outcome": "Verified", "ip": ctx.ip},
            )
            return HttpResult(200, {"message": "Email address verified successfully.", "emailVerified": True})

    if method == "POST" and path == "/api/auth/login":
        email = body.get("email")
        password = body.get("password")
        remember_me = bool(body.get("rememberMe"))
        expected_role = body.get("expectedRole")
        raw_branch = body.get("branch")
        if not isinstance(email, str) or not isinstance(password, str):
            return HttpResult(400, {"error": "Email and password are required."})

        normalized_email = email.strip().lower()
        with db_write_lock() as db:
            user = db.execute(
                """
                SELECT u.id, u.password_hash, u.is_active, u.auth_provider, u.branch, r.name as role_name
                FROM users u
                INNER JOIN roles r ON r.id = u.role_id
                WHERE u.email = ?
                """,
                (normalized_email,),
            ).fetchone()
            if not user or not verify_password(password, user["password_hash"]):
                return HttpResult(401, {"error": "Invalid email address or password."})
            if not user["is_active"]:
                return HttpResult(403, {"error": "Your account has been deactivated. Contact an administrator."})
            if expected_role == "Admin" and user["role_name"] != "Admin":
                append_audit_log(
                    db,
                    user_id=user["id"],
                    action="ADMIN_LOGIN_DENIED",
                    details={"outcome": "Blocked", "reason": "Non-admin attempted Admin Sign In", "ip": ctx.ip},
                )
                return HttpResult(
                    403,
                    {"error": "This account does not have Administrator privileges. Use the Sign In tab instead."},
                )

            actual_branch = (user["branch"] or "Headquarters").strip()
            if isinstance(raw_branch, str) and raw_branch.strip():
                requested_branch = raw_branch.strip()
                if requested_branch.lower() != actual_branch.lower():
                    append_audit_log(
                        db,
                        user_id=user["id"],
                        action="LOGIN_BRANCH_MISMATCH",
                        details={
                            "outcome": "Blocked",
                            "requestedBranch": requested_branch,
                            "actualBranch": actual_branch,
                            "ip": ctx.ip,
                        },
                    )
                    return HttpResult(
                        403,
                        {
                            "error": f"This account is assigned to {actual_branch}, not {requested_branch}. Select {actual_branch} to sign in."
                        },
                    )

            session = _create_session(db, user["id"], remember_me, ctx.ip, ctx.user_agent)
            append_audit_log(
                db,
                user_id=user["id"],
                action="ADMIN_LOGIN" if user["role_name"] == "Admin" else "USER_LOGIN",
                details={
                    "outcome": "Success",
                    "provider": "local",
                    "role": user["role_name"],
                    "branch": actual_branch,
                    "ip": ctx.ip,
                },
            )
            return HttpResult(
                200,
                {
                    "token": session["token"],
                    "expiresAt": session["expiresAt"],
                    "user": _format_user_response(db, user["id"]),
                },
            )

    if method == "POST" and path in ("/api/auth/claim-admin", "/api/auth/bootstrap"):
        full_name = body.get("fullName")
        email = body.get("email")
        password = body.get("password")
        passcode = body.get("passcode")
        branch, branch_err = _parse_branch_input(body.get("branch"))

        with db_write_lock() as db:
            existing_admin = db.execute(
                """
                SELECT COUNT(*) as cnt FROM users u
                INNER JOIN roles r ON r.id = u.role_id
                WHERE r.name = 'Admin'
                """
            ).fetchone()["cnt"]

            if branch_err:
                return HttpResult(400, {"error": branch_err})

            passcode_check = _verify_server_admin_passcode(db, passcode, branch=branch)
            initial_branch_passcode: str | None = None
            if passcode_check["configured"]:
                if not passcode_check["valid"]:
                    return HttpResult(401, {"error": passcode_check.get("error") or "Invalid Server Admin Passcode."})
            elif existing_admin > 0:
                return HttpResult(
                    409,
                    {
                        "error": "An Administrator account is already claimed. Ask an existing Admin to assign your role or configure a Server Admin Passcode."
                    },
                )
            elif isinstance(passcode, str) and passcode.strip():
                clean_initial = passcode.strip()
                if len(clean_initial) < 8:
                    return HttpResult(400, {"error": "Server Admin Passcode must be at least 8 characters long."})
                other_rows = db.execute(
                    "SELECT branch, passcode_hash FROM branch_admin_passcodes WHERE branch != ?",
                    (branch,),
                ).fetchall()
                for other in other_rows:
                    if other["passcode_hash"] and verify_password(clean_initial, other["passcode_hash"]):
                        return HttpResult(
                            409,
                            {
                                "error": f"This passcode is already assigned to {other['branch']}. Every branch must have a unique Server Admin Passcode."
                            },
                        )
                initial_branch_passcode = clean_initial

            if not isinstance(full_name, str) or len(full_name.strip()) < 2:
                return HttpResult(400, {"error": "Administrator full name is required."})
            if branch_err:
                return HttpResult(400, {"error": branch_err})
            if not isinstance(email, str) or not EMAIL_RE.match(email.strip().lower()):
                return HttpResult(400, {"error": "Valid email address is required."})
            if not isinstance(password, str) or len(password) < 8:
                return HttpResult(400, {"error": "Password must be at least 8 characters."})

            normalized_email = email.strip().lower()
            admin_role = db.execute("SELECT id FROM roles WHERE name = 'Admin'").fetchone()
            password_hash = hash_password(password)
            existing_user = db.execute("SELECT id FROM users WHERE email = ?", (normalized_email,)).fetchone()

            if existing_user:
                db.execute(
                    """
                    UPDATE users
                    SET full_name = ?, branch = ?, password_hash = ?, role_id = ?, email_verified = 1, is_active = 1, updated_at = datetime('now')
                    WHERE id = ?
                    """,
                    (full_name.strip(), branch, password_hash, admin_role["id"], existing_user["id"]),
                )
                admin_user_id = int(existing_user["id"])
            else:
                cur = db.execute(
                    """
                    INSERT INTO users (full_name, email, branch, password_hash, role_id, auth_provider, is_active, email_verified)
                    VALUES (?, ?, ?, ?, ?, 'local', 1, 1)
                    """,
                    (full_name.strip(), normalized_email, branch, password_hash, admin_role["id"]),
                )
                admin_user_id = int(cur.lastrowid)
                db.execute(
                    """
                    INSERT OR IGNORE INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
                    VALUES (?, 5.0, 0.0, 1.0)
                    """,
                    (admin_user_id,),
                )

            if initial_branch_passcode:
                db.execute(
                    """
                    INSERT INTO branch_admin_passcodes (branch, passcode_hash, updated_by, updated_at)
                    VALUES (?, ?, ?, datetime('now'))
                    ON CONFLICT(branch) DO UPDATE SET
                      passcode_hash = excluded.passcode_hash,
                      updated_by = excluded.updated_by,
                      updated_at = datetime('now')
                    """,
                    (branch, hash_password(initial_branch_passcode), admin_user_id),
                )
                append_audit_log(
                    db,
                    user_id=admin_user_id,
                    action="BRANCH_ADMIN_PASSCODE_UPDATED",
                    details={"outcome": "Initialized", "branch": branch, "ip": ctx.ip},
                )

            append_audit_log(
                db,
                user_id=admin_user_id,
                action="ADMIN_BOOTSTRAP_CLAIMED",
                details={"outcome": "Success", "email": normalized_email, "branch": branch, "ip": ctx.ip},
            )
            session = _create_session(db, admin_user_id, False, ctx.ip, ctx.user_agent)
            return HttpResult(
                201,
                {
                    "token": session["token"],
                    "expiresAt": session["expiresAt"],
                    "user": _format_user_response(db, admin_user_id),
                },
            )

    if method == "POST" and path == "/api/auth/google":
        id_token = body.get("idToken")
        client_id, invalid = _get_google_oauth_config()
        if not client_id:
            return HttpResult(
                503,
                {
                    "error": (
                        "Configured GOOGLE_CLIENT_ID is invalid. Set GOOGLE_CLIENT_ID to a Web OAuth 2.0 Client ID ending in .apps.googleusercontent.com."
                        if invalid
                        else "Google OAuth 2.0 is not configured on this server (missing GOOGLE_CLIENT_ID)."
                    )
                },
            )
        if not isinstance(id_token, str) or not id_token.strip():
            return HttpResult(400, {"error": "Missing Google ID token."})

        try:
            url = f"https://oauth2.googleapis.com/tokeninfo?id_token={urllib.parse.quote(id_token.strip())}"
            with urllib.request.urlopen(url, timeout=10) as resp:
                if resp.status != 200:
                    return HttpResult(401, {"error": "Google ID token verification failed."})
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError:
            return HttpResult(401, {"error": "Google ID token verification failed."})
        except Exception:
            return HttpResult(502, {"error": "Unable to verify Google token with identity provider."})

        if (
            payload.get("aud") != client_id
            or not payload.get("sub")
            or not payload.get("email")
            or str(payload.get("email_verified")).lower() != "true"
        ):
            return HttpResult(401, {"error": "Google token audience or email verification failed."})

        normalized_email = str(payload["email"]).lower()
        sub = str(payload["sub"])
        with db_write_lock() as db:
            existing = db.execute(
                "SELECT id, is_active FROM users WHERE google_sub = ? OR email = ?",
                (sub, normalized_email),
            ).fetchone()
            if existing:
                if not existing["is_active"]:
                    return HttpResult(403, {"error": "Account deactivated by administrator."})
                db.execute(
                    "UPDATE users SET google_sub = ?, email_verified = 1, updated_at = datetime('now') WHERE id = ?",
                    (sub, existing["id"]),
                )
                user_id = int(existing["id"])
            else:
                user_role = db.execute("SELECT id FROM roles WHERE name = 'User'").fetchone()
                cur = db.execute(
                    """
                    INSERT INTO users (full_name, email, password_hash, role_id, auth_provider, google_sub, is_active, email_verified)
                    VALUES (?, ?, NULL, ?, 'google', ?, 1, 1)
                    """,
                    (payload.get("name") or normalized_email.split("@")[0], normalized_email, user_role["id"], sub),
                )
                user_id = int(cur.lastrowid)
                db.execute(
                    """
                    INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
                    VALUES (?, 5.0, 0.0, 1.0)
                    """,
                    (user_id,),
                )

            append_audit_log(
                db,
                user_id=user_id,
                action="GOOGLE_OAUTH_LOGIN",
                details={"outcome": "Success", "email": normalized_email, "ip": ctx.ip},
            )
            session = _create_session(db, user_id, False, ctx.ip, ctx.user_agent)
            return HttpResult(
                200,
                {
                    "token": session["token"],
                    "expiresAt": session["expiresAt"],
                    "user": _format_user_response(db, user_id),
                },
            )

    if method == "POST" and path in ("/api/auth/forgot-password", "/api/auth/request-passcode-reset"):
        email = body.get("email")
        reason = body.get("reason")
        if (
            not isinstance(email, str)
            or "\r" in email
            or "\n" in email
            or not EMAIL_RE.match(email.strip().lower())
        ):
            return HttpResult(400, {"error": "Enter a valid account email address."})

        normalized_email = email.strip().lower()
        clean_reason = reason.strip()[:200] if isinstance(reason, str) else ""
        smtp_cfg = get_smtp_status()
        email_sent = False
        delivery_error: str | None = None

        with db_write_lock() as db:
            user = db.execute(
                "SELECT id, full_name, email, branch, is_active FROM users WHERE email = ?",
                (normalized_email,),
            ).fetchone()
            if user and user["is_active"]:
                existing_pending = db.execute(
                    """
                    SELECT id FROM passcode_reset_requests
                    WHERE user_id = ? AND status = 'Pending' AND created_at >= datetime('now', '-10 minutes')
                    """,
                    (user["id"],),
                ).fetchone()
                if not existing_pending:
                    db.execute(
                        "INSERT INTO passcode_reset_requests (user_id, reason, status) VALUES (?, ?, 'Pending')",
                        (user["id"], clean_reason or None),
                    )
                dispatch = _issue_password_reset_and_send_email(db, user, ctx, reason=clean_reason)
                mail_res = dispatch["mailResult"]
                email_sent = bool(mail_res["sent"])
                delivery_error = mail_res.get("error")
                append_audit_log(
                    db,
                    user_id=user["id"],
                    action="PASSCODE_RESET_REQUESTED",
                    details={
                        "outcome": "EmailSent" if email_sent else "PendingAdminReview",
                        "email": normalized_email,
                        "emailProvider": mail_res.get("provider"),
                        "ip": ctx.ip,
                    },
                )

        if email_sent:
            msg = f"Password reset email sent to {normalized_email}. Check your inbox for the reset link and one-time code."
        elif smtp_cfg["configured"]:
            msg = (
                "Reset request saved for Administrator review, but SMTP email delivery failed"
                + (f" ({delivery_error})." if delivery_error else ".")
                + " Verify server SMTP settings or contact an Administrator."
            )
        else:
            msg = (
                "Reset request submitted. To deliver password reset emails directly to user inboxes, configure SMTP_HOST, SMTP_USER, SMTP_PASS, and SMTP_FROM in server secrets, or ask an Administrator to send a one-time reset link from the Admin Console."
            )

        return HttpResult(
            200,
            {
                "ok": True,
                "emailSent": email_sent,
                "emailConfigured": bool(smtp_cfg["configured"]),
                "message": msg,
            },
        )

    if method == "POST" and path == "/api/auth/reset-password":
        email = body.get("email")
        token = body.get("token")
        new_password = body.get("newPassword")

        if (
            not isinstance(email, str)
            or "\r" in email
            or "\n" in email
            or not EMAIL_RE.match(email.strip().lower())
        ):
            return HttpResult(400, {"error": "Enter a valid account email address."})
        if not isinstance(token, str) or not token.strip():
            return HttpResult(400, {"error": "A valid password reset code is required."})
        pw_err = _password_strength_error(new_password, "New passcode")
        if pw_err:
            return HttpResult(400, {"error": pw_err})

        normalized_email = email.strip().lower()
        token_hash = sha256_hex(token.strip())
        with db_write_lock() as db:
            user = db.execute(
                """
                SELECT u.id, u.is_active, r.name as role
                FROM users u
                INNER JOIN roles r ON r.id = u.role_id
                WHERE u.email = ?
                """,
                (normalized_email,),
            ).fetchone()
            if not user or not user["is_active"]:
                return HttpResult(400, {"error": "Invalid or expired password reset code."})

            reset_row = db.execute(
                """
                SELECT id, expires_at, used_at
                FROM password_resets
                WHERE user_id = ? AND token_hash = ? AND used_at IS NULL
                ORDER BY id DESC LIMIT 1
                """,
                (user["id"], token_hash),
            ).fetchone()
            if not reset_row:
                return HttpResult(400, {"error": "Invalid or expired password reset code."})

            try:
                expires_dt = _parse_iso_dt(reset_row["expires_at"])
            except Exception:
                return HttpResult(400, {"error": "Invalid or expired password reset code."})

            if expires_dt <= datetime.now(timezone.utc):
                db.execute(
                    "UPDATE password_resets SET used_at = datetime('now') WHERE id = ?",
                    (reset_row["id"],),
                )
                return HttpResult(400, {"error": "Password reset code has expired. Request a new email reset link."})

            next_hash = hash_password(new_password)
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
                    (next_hash, user["id"]),
                )
                db.execute(
                    "UPDATE password_resets SET used_at = datetime('now') WHERE user_id = ? AND used_at IS NULL",
                    (user["id"],),
                )
                db.execute(
                    "UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL",
                    (user["id"],),
                )
                db.execute(
                    """
                    UPDATE passcode_reset_requests
                    SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
                    WHERE user_id = ? AND status = 'Pending'
                    """,
                    (user["id"], user["id"]),
                )
                append_audit_log(
                    db,
                    user_id=user["id"],
                    action="PASSWORD_RESET_COMPLETED",
                    details={"outcome": "Success", "email": normalized_email, "role": user["role"], "ip": ctx.ip},
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

        return HttpResult(
            200,
            {
                "ok": True,
                "message": "Account passcode updated successfully. Sign in with your new passcode.",
            },
        )

    if method == "POST" and path == "/api/auth/admin-recover-passcode":
        email = body.get("email")
        passcode = body.get("passcode")
        new_password = body.get("newPassword")

        if not isinstance(email, str) or not EMAIL_RE.match(email.strip().lower()):
            return HttpResult(400, {"error": "Enter a valid account email address."})
        pw_err = _password_strength_error(new_password, "New passcode")
        if pw_err:
            return HttpResult(400, {"error": pw_err})

        with db_write_lock() as db:
            normalized_email = email.strip().lower()
            target_user = db.execute(
                """
                SELECT u.id, u.is_active, u.branch, r.name as role
                FROM users u
                INNER JOIN roles r ON r.id = u.role_id
                WHERE u.email = ?
                """,
                (normalized_email,),
            ).fetchone()
            target_branch = target_user["branch"] if target_user else (
                body.get("branch").strip() if isinstance(body.get("branch"), str) and body.get("branch").strip() else None
            )
            passcode_check = _verify_server_admin_passcode(db, passcode, branch=target_branch)
            if not passcode_check["configured"] or not passcode_check["valid"]:
                return HttpResult(
                    401,
                    {
                        "error": (
                            passcode_check.get("error") or "Invalid Server Admin Passcode."
                            if passcode_check["configured"]
                            else "Server Admin Passcode is not configured on this server."
                        )
                    },
                )

            if not target_user or not target_user["is_active"]:
                return HttpResult(404, {"error": "No active account found for that email address."})

            next_hash = hash_password(new_password)
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
                    (next_hash, target_user["id"]),
                )
                db.execute(
                    "UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL",
                    (target_user["id"],),
                )
                db.execute(
                    """
                    UPDATE passcode_reset_requests
                    SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
                    WHERE user_id = ? AND status = 'Pending'
                    """,
                    (target_user["id"], target_user["id"]),
                )
                append_audit_log(
                    db,
                    user_id=target_user["id"],
                    action=(
                        "ADMIN_PASSCODE_RECOVERED"
                        if target_user["role"] == "Admin"
                        else "USER_PASSCODE_RESET_WITH_ADMIN_PASSCODE"
                    ),
                    details={
                        "outcome": "Success",
                        "email": normalized_email,
                        "role": target_user["role"],
                        "ip": ctx.ip,
                    },
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

            role_label = "Administrator" if target_user["role"] == "Admin" else "User"
            return HttpResult(
                200,
                {
                    "ok": True,
                    "role": target_user["role"],
                    "message": f"{role_label} passcode updated. Sign in with your new passcode.",
                },
            )

    if method == "GET" and path == "/api/auth/me":
        err = _require_auth(ctx)
        if err:
            return err
        db = get_db()
        user = _format_user_response(db, ctx.auth["id"])
        sessions = _row_dicts(
            db.execute(
                """
                SELECT id, remember_me, ip_address, user_agent, expires_at, created_at
                FROM user_sessions
                WHERE user_id = ? AND revoked_at IS NULL
                ORDER BY id DESC LIMIT 10
                """,
                (ctx.auth["id"],),
            ).fetchall()
        )
        return HttpResult(200, {"user": user, "activeSessions": sessions})

    if method == "POST" and path == "/api/auth/change-password":
        err = _require_auth(ctx)
        if err:
            return err
        with db_write_lock() as db:
            if ctx.auth["role"] != "Admin":
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="UNAUTHORIZED_PASSCODE_CHANGE_ATTEMPT",
                    details={"outcome": "Blocked", "ip": ctx.ip},
                )
                return HttpResult(403, {"error": "Only an Administrator can change account passcodes."})

            current_password = body.get("currentPassword")
            new_password = body.get("newPassword")
            pw_err = _password_strength_error(new_password, "New passcode")
            if pw_err:
                return HttpResult(400, {"error": pw_err})

            user = db.execute("SELECT id, password_hash FROM users WHERE id = ?", (ctx.auth["id"],)).fetchone()
            if user["password_hash"] and not verify_password(str(current_password or ""), user["password_hash"]):
                return HttpResult(401, {"error": "Current passcode is incorrect."})

            new_hash = hash_password(new_password)
            db.execute(
                "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
                (new_hash, ctx.auth["id"]),
            )
            append_audit_log(
                db,
                user_id=ctx.auth["id"],
                action="ADMIN_PASSCODE_CHANGED",
                details={"outcome": "Success", "ip": ctx.ip},
            )
            return HttpResult(200, {"message": "Administrator passcode updated successfully."})

    if method == "PATCH" and path == "/api/auth/profile":
        err = _require_auth(ctx)
        if err:
            return err
        full_name = body.get("fullName")
        avatar_url = body.get("avatarUrl")
        has_full_name = "fullName" in body and body.get("fullName") is not None
        has_avatar = "avatarUrl" in body

        with db_write_lock() as db:
            current = db.execute(
                "SELECT full_name, avatar_url FROM users WHERE id = ?", (ctx.auth["id"],)
            ).fetchone()
            next_name = current["full_name"]
            if has_full_name:
                if not isinstance(full_name, str) or len(full_name.strip()) < 2 or len(full_name.strip()) > 100:
                    return HttpResult(400, {"error": "Full name must be between 2 and 100 characters."})
                next_name = full_name.strip()

            next_avatar = current["avatar_url"]
            if has_avatar:
                if avatar_url is None or avatar_url == "":
                    next_avatar = ""
                elif isinstance(avatar_url, str):
                    trimmed = avatar_url.strip()
                    if trimmed == "":
                        next_avatar = ""
                    elif SAFE_DATA_IMAGE_RE.match(trimmed) and len(trimmed) <= 600_000:
                        next_avatar = trimmed
                    else:
                        return HttpResult(400, {"error": "Profile photo must be a PNG, JPEG, or WebP image under 450 KB."})
                else:
                    return HttpResult(400, {"error": "Invalid avatar format."})

            db.execute(
                "UPDATE users SET full_name = ?, avatar_url = ?, updated_at = datetime('now') WHERE id = ?",
                (next_name, next_avatar, ctx.auth["id"]),
            )
            append_audit_log(
                db,
                user_id=ctx.auth["id"],
                action="PROFILE_UPDATED",
                details={"outcome": "Updated", "avatarChanged": has_avatar, "ip": ctx.ip},
            )
            return HttpResult(200, {"user": _format_user_response(db, ctx.auth["id"])})

    if method == "POST" and path == "/api/auth/logout":
        err = _require_auth(ctx)
        if err:
            return err
        with db_write_lock() as db:
            db.execute("UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?", (ctx.auth["sessionId"],))
            append_audit_log(
                db,
                user_id=ctx.auth["id"],
                action="USER_LOGOUT",
                details={"outcome": "Success", "ip": ctx.ip},
            )
            return HttpResult(200, {"message": "Signed out cleanly."})

    # --- DATASET CONNECTOR ROUTES ---
    if method == "GET" and path == "/api/datasets":
        err = _require_auth(ctx)
        if err:
            return err
        db = get_db()
        rows = db.execute(
            "SELECT * FROM external_datasets ORDER BY created_at DESC, id DESC"
        ).fetchall()
        return HttpResult(200, {"datasets": [_format_external_dataset(r) for r in rows]})

    if method == "POST" and path == "/api/datasets/connect":
        err = _require_auth(ctx)
        if err:
            return err
        user_id = ctx.auth["id"]
        raw_name = body.get("name")
        source_type = str(body.get("sourceType") or "website").strip().lower()
        raw_url = body.get("url")
        raw_data = body.get("rawData")
        format_hint = str(body.get("format") or "auto").strip().lower()

        if not isinstance(raw_name, str) or not (2 <= len(raw_name.strip()) <= 80):
            return HttpResult(400, {"error": "Dataset name must be between 2 and 80 characters."})
        display_name = raw_name.strip()

        if source_type == "website":
            try:
                fetched = fetch_and_profile_website(str(raw_url or ""), format_hint=format_hint)
            except WebsiteFetchError as exc:
                return HttpResult(400, {"error": str(exc)})
            source_url: str | None = fetched["url"]
            fmt = fetched["format"]
            records = fetched["records"]
            schema = fetched["schema"]
        elif source_type == "paste":
            if not isinstance(raw_data, str) or not raw_data.strip():
                return HttpResult(400, {"error": "Paste JSON, CSV, or HTML table content to import."})
            raw_bytes = raw_data.encode("utf-8", errors="replace")
            if len(raw_bytes) > 2 * 1024 * 1024:
                return HttpResult(400, {"error": "Pasted dataset exceeds the 2 MB size limit."})
            try:
                fmt, parsed_recs = parse_structured_records(raw_bytes, format_hint=format_hint)
                profiled = profile_records(parsed_recs)
            except WebsiteFetchError as exc:
                return HttpResult(400, {"error": str(exc)})
            source_url = None
            records = profiled["records"]
            schema = profiled["schema"]
        else:
            return HttpResult(400, {"error": 'Unsupported sourceType. Use "website" or "paste".'})

        with db_write_lock() as db:
            existing = None
            if source_url:
                existing = db.execute(
                    "SELECT * FROM external_datasets WHERE source_url = ? LIMIT 1",
                    (source_url,),
                ).fetchone()
            saved = _upsert_external_dataset(
                db,
                display_name=display_name,
                source_type=source_type,
                source_url=source_url,
                fmt=fmt,
                records=records,
                schema=schema,
                user_id=user_id,
                existing_row=existing,
            )
            formatted = _format_external_dataset(saved)
            append_audit_log(
                db,
                user_id=user_id,
                action="DATASET_CONNECTED",
                details={
                    "outcome": "Connected",
                    "datasetId": formatted["id"],
                    "tableName": formatted["tableName"],
                    "sourceType": source_type,
                    "format": fmt,
                    "rowCount": formatted["rowCount"],
                    "ip": ctx.ip,
                },
            )
            return HttpResult(
                200 if existing else 201,
                {
                    "ok": True,
                    "dataset": formatted,
                    "message": f'Connected "{formatted["displayName"]}" as {formatted["tableName"]} ({formatted["rowCount"]} rows, {len(formatted["attributes"])} numeric attributes).',
                },
            )

    m_ds_sync = re.fullmatch(r"/api/datasets/(\d+)/sync", path)
    if method == "POST" and m_ds_sync:
        err = _require_auth(ctx)
        if err:
            return err
        ds_id = int(m_ds_sync.group(1))
        db = get_db()
        row = db.execute("SELECT * FROM external_datasets WHERE id = ?", (ds_id,)).fetchone()
        if not row:
            return HttpResult(404, {"error": "External dataset not found."})
        if row["source_type"] != "website" or not row["source_url"]:
            return HttpResult(400, {"error": "Only website URL datasets can be re-synced."})
        try:
            fetched = fetch_and_profile_website(row["source_url"], format_hint=row["format"] or "auto")
        except WebsiteFetchError as exc:
            return HttpResult(400, {"error": str(exc)})

        with db_write_lock() as wdb:
            current = wdb.execute("SELECT * FROM external_datasets WHERE id = ?", (ds_id,)).fetchone()
            if not current:
                return HttpResult(404, {"error": "External dataset not found."})
            saved = _upsert_external_dataset(
                wdb,
                display_name=current["display_name"],
                source_type="website",
                source_url=fetched["url"],
                fmt=fetched["format"],
                records=fetched["records"],
                schema=fetched["schema"],
                user_id=ctx.auth["id"],
                existing_row=current,
            )
            formatted = _format_external_dataset(saved)
            append_audit_log(
                wdb,
                user_id=ctx.auth["id"],
                action="DATASET_SYNCED",
                details={
                    "outcome": "Synced",
                    "datasetId": formatted["id"],
                    "tableName": formatted["tableName"],
                    "rowCount": formatted["rowCount"],
                    "ip": ctx.ip,
                },
            )
            return HttpResult(200, {"ok": True, "dataset": formatted})

    m_ds_del = re.fullmatch(r"/api/datasets/(\d+)", path)
    if method == "DELETE" and m_ds_del:
        err = _require_auth(ctx)
        if err:
            return err
        ds_id = int(m_ds_del.group(1))
        with db_write_lock() as db:
            row = db.execute("SELECT * FROM external_datasets WHERE id = ?", (ds_id,)).fetchone()
            if not row:
                return HttpResult(404, {"error": "External dataset not found."})
            if row["created_by"] != ctx.auth["id"] and ctx.auth["role"] != "Admin":
                return HttpResult(403, {"error": "Only the dataset creator or an Admin can delete this dataset."})
            db.execute("DELETE FROM external_datasets WHERE id = ?", (ds_id,))
            append_audit_log(
                db,
                user_id=ctx.auth["id"],
                action="DATASET_DELETED",
                details={
                    "outcome": "Deleted",
                    "datasetId": ds_id,
                    "tableName": row["table_name"],
                    "ip": ctx.ip,
                },
            )
            return HttpResult(200, {"ok": True})

    # --- QUERY ROUTES ---
    if method == "GET" and path == "/api/queries/schema-info":
        err = _require_auth(ctx)
        if err:
            return err
        db = get_db()
        builtin = _built_in_employees_schema()
        ext_rows = db.execute("SELECT * FROM external_datasets ORDER BY id ASC").fetchall()
        datasets = [builtin] + [_format_external_dataset(r) for r in ext_rows]
        return HttpResult(
            200,
            {
                "approvedTable": "employees",
                "operations": ["AVG", "COUNT", "SUM", "MIN", "MAX"],
                "attributes": builtin["attributes"],
                "filters": builtin["filters"],
                "presets": builtin["presets"],
                "datasets": datasets,
            },
        )

    if method == "POST" and path == "/api/queries/submit":
        err = _require_auth(ctx)
        if err:
            return err
        started_at = time.monotonic()
        user_id = ctx.auth["id"]
        query_text = body.get("queryText")
        encoded_query = body.get("encodedQuery")
        epsilon_cost_raw = body.get("epsilonCost")

        resolved_query = query_text
        if isinstance(encoded_query, str) and encoded_query.strip():
            try:
                resolved_query = _decode_b64_utf8(encoded_query.strip())
            except Exception:
                return HttpResult(400, {"error": "Invalid encoded query payload."})

        try:
            parsed_epsilon = float(0.5 if epsilon_cost_raw is None else epsilon_cost_raw)
        except (TypeError, ValueError):
            parsed_epsilon = float("nan")
        if not (0.1 <= parsed_epsilon <= 2.0):
            return HttpResult(400, {"error": "Epsilon cost per query must be between 0.1 and 2.0."})

        with db_write_lock() as db:
            budget_row = db.execute(
                "SELECT total_epsilon, used_epsilon, max_query_epsilon FROM privacy_budgets WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if not budget_row:
                return HttpResult(404, {"error": "Privacy budget record not found."})

            remaining_epsilon = round(max(0.0, float(budget_row["total_epsilon"]) - float(budget_row["used_epsilon"])), 4)
            dataset_schemas = _load_external_dataset_schemas(db)
            parse_res = parse_and_validate_analytical_query(resolved_query, dataset_schemas=dataset_schemas)

            if not parse_res["ok"]:
                raw_str = resolved_query.strip()[:400] if isinstance(resolved_query, str) else ""
                cur = db.execute(
                    """
                    INSERT INTO queries
                    (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
                     filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
                     epsilon_cost, noisy_result_json, recommended_action)
                    VALUES (?, 'employees', ?, 'BLOCKED_INVALID_SYNTAX', 'INVALID', 'none', '{}', 0, 'Blocked', ?, 0, 95, 'Critical', 0, NULL, ?)
                    """,
                    (
                        user_id,
                        raw_str or "<empty>",
                        parse_res["reason"],
                        "Rewrite using approved single-aggregate SELECT syntax on employees or a connected dataset.",
                    ),
                )
                query_id = int(cur.lastrowid)
                db.execute(
                    """
                    INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action)
                    VALUES (?, ?, 'SQL_FIREWALL_BLOCK', 'Critical', ?, ?)
                    """,
                    (user_id, query_id, parse_res["reason"], "Use only approved single-aggregate queries on connected datasets."),
                )
                exec_ms = max(1, int((time.monotonic() - started_at) * 1000))
                db.execute(
                    """
                    INSERT INTO query_history (query_id, user_id, event_type, execution_ms, details)
                    VALUES (?, ?, 'QUERY_BLOCKED_FIREWALL', ?, ?)
                    """,
                    (query_id, user_id, exec_ms, parse_res["reason"]),
                )
                append_audit_log(
                    db,
                    user_id=user_id,
                    query_id=query_id,
                    action="QUERY_BLOCKED_SQL_FIREWALL",
                    details={"outcome": "Blocked", "reason": parse_res["reason"], "ip": ctx.ip},
                )
                return HttpResult(
                    400,
                    {
                        "queryId": query_id,
                        "status": "Blocked",
                        "blockReason": parse_res["reason"],
                        "riskScore": 95,
                        "riskLevel": "Critical",
                        "similarityScore": 0,
                        "epsilonCost": 0,
                        "recommendedAction": "Rewrite using approved single-aggregate SELECT syntax on employees or a connected dataset.",
                        "relatedQueries": [],
                        "dpResult": None,
                        "budget": {
                            "totalEpsilon": budget_row["total_epsilon"],
                            "usedEpsilon": budget_row["used_epsilon"],
                            "remainingEpsilon": remaining_epsilon,
                        },
                        "executionMs": exec_ms,
                    },
                )

            parsed = parse_res["parsed"]
            evaluated = evaluate_cohort_and_values(db, parsed, dataset_schemas=dataset_schemas)
            similarity = analyze_query_similarity(db, user_id, parsed, evaluated["rowIds"], dataset_schemas=dataset_schemas)
            assessment = assess_leakage_risk(
                parsed=parsed,
                cohort_size=evaluated["cohortSize"],
                epsilon_cost=parsed_epsilon,
                remaining_epsilon=remaining_epsilon,
                similarity=similarity,
            )

            final_status = "Allowed" if assessment["allowed"] else "Blocked"
            block_reason = assessment["blockReason"]
            charged_epsilon = 0.0
            noisy_result = None

            q_cur = db.execute(
                """
                INSERT INTO queries
                (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
                 filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
                 epsilon_cost, noisy_result_json, recommended_action)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    user_id,
                    parsed.dataset,
                    parsed.raw_text,
                    parsed.normalized_signature,
                    parsed.operation,
                    parsed.attribute,
                    json.dumps(parsed.filters),
                    evaluated["cohortSize"],
                    final_status,
                    block_reason,
                    assessment["similarityScore"],
                    assessment["riskScore"],
                    assessment["riskLevel"],
                    0,
                    assessment["recommendedAction"],
                ),
            )
            query_id = int(q_cur.lastrowid)

            for rel in assessment["relatedQueries"]:
                db.execute(
                    """
                    INSERT INTO query_similarity
                    (query_id, compared_query_id, lexical_similarity, structural_similarity, subset_overlap_score, composite_similarity, differencing_attack_flag)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        query_id,
                        rel["comparedQueryId"],
                        rel["lexicalSimilarity"],
                        rel["structuralSimilarity"],
                        rel["subsetOverlapScore"],
                        rel["compositeSimilarity"],
                        1 if rel["differencingFlag"] else 0,
                    ),
                )

            if final_status == "Allowed":
                budget_deduct = deduct_privacy_budget_atomic(
                    db,
                    user_id,
                    query_id,
                    parsed_epsilon,
                    f"{parsed.operation}({parsed.attribute}) on {parsed.dataset}",
                )
                if not budget_deduct["ok"]:
                    final_status = "Blocked"
                    block_reason = budget_deduct["error"]
                    db.execute(
                        "UPDATE queries SET status = 'Blocked', block_reason = ?, epsilon_cost = 0 WHERE id = ?",
                        (block_reason, query_id),
                    )
                else:
                    charged_epsilon = parsed_epsilon
                    bounds_override = None
                    unit_override = None
                    if parsed.dataset != "employees" and parsed.attribute != "*":
                        ds_meta = dataset_schemas.get(parsed.dataset) or {}
                        attr_meta = next(
                            (a for a in ds_meta.get("attributes", []) if a.get("name") == parsed.attribute),
                            None,
                        )
                        if attr_meta and isinstance(attr_meta.get("bounds"), (list, tuple)) and len(attr_meta["bounds"]) == 2:
                            bounds_override = (float(attr_meta["bounds"][0]), float(attr_meta["bounds"][1]))
                        if attr_meta:
                            unit_override = str(attr_meta.get("unit") or "")
                    noisy_result = compute_differentially_private_result(
                        parsed.operation,
                        parsed.attribute,
                        evaluated["values"],
                        parsed_epsilon,
                        bounds_override=bounds_override,
                        unit_override=unit_override,
                    )
                    db.execute(
                        "UPDATE queries SET epsilon_cost = ?, noisy_result_json = ? WHERE id = ?",
                        (charged_epsilon, json.dumps(noisy_result), query_id),
                    )

            if assessment["alert"]:
                alert = assessment["alert"]
                db.execute(
                    """
                    INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        query_id,
                        alert["alertType"],
                        alert["severity"],
                        alert["description"],
                        alert["recommendedAction"],
                    ),
                )

            exec_ms = max(1, int((time.monotonic() - started_at) * 1000))
            db.execute(
                """
                INSERT INTO query_history (query_id, user_id, event_type, execution_ms, details)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    query_id,
                    user_id,
                    "DP_QUERY_EXECUTED" if final_status == "Allowed" else "QUERY_BLOCKED",
                    exec_ms,
                    block_reason or "Differentially private result returned",
                ),
            )
            append_audit_log(
                db,
                user_id=user_id,
                query_id=query_id,
                action="QUERY_ALLOWED_DP_EXECUTED" if final_status == "Allowed" else "QUERY_BLOCKED_LEAKAGE_POLICY",
                details={
                    "outcome": final_status,
                    "dataset": parsed.dataset,
                    "riskLevel": assessment["riskLevel"],
                    "riskScore": assessment["riskScore"],
                    "similarityScore": assessment["similarityScore"],
                    "epsilonCost": charged_epsilon,
                    "targetAttribute": parsed.attribute,
                    "ip": ctx.ip,
                },
            )
            updated_budget = db.execute(
                "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            return HttpResult(
                200,
                {
                    "queryId": query_id,
                    "dataset": parsed.dataset,
                    "status": final_status,
                    "operation": parsed.operation,
                    "attribute": parsed.attribute,
                    "filters": parsed.filters,
                    "similarityScore": assessment["similarityScore"],
                    "riskScore": assessment["riskScore"],
                    "riskLevel": assessment["riskLevel"],
                    "epsilonCost": charged_epsilon,
                    "blockReason": block_reason,
                    "recommendedAction": assessment["recommendedAction"],
                    "relatedQueries": assessment["relatedQueries"],
                    "dpResult": noisy_result,
                    "budget": {
                        "totalEpsilon": updated_budget["total_epsilon"],
                        "usedEpsilon": updated_budget["used_epsilon"],
                        "remainingEpsilon": round(
                            max(0.0, float(updated_budget["total_epsilon"]) - float(updated_budget["used_epsilon"])), 4
                        ),
                    },
                    "executionMs": exec_ms,
                },
            )

    if method == "GET" and path == "/api/queries/history":
        err = _require_auth(ctx)
        if err:
            return err
        db = get_db()
        user_id = ctx.auth["id"]
        search = _get_query_param(ctx, "search", "").strip()
        encoded_search = _get_query_param(ctx, "encodedSearch", "").strip()
        if encoded_search and len(encoded_search) <= 2048:
            try:
                search = _decode_b64_utf8(encoded_search).strip()
            except Exception:
                pass
        status = _get_query_param(ctx, "status", "ALL").strip()
        risk = _get_query_param(ctx, "risk", "ALL").strip()
        date_from = _get_query_param(ctx, "dateFrom", "").strip()
        date_to = _get_query_param(ctx, "dateTo", "").strip()
        try:
            page = max(1, int(_get_query_param(ctx, "page", "1")))
        except ValueError:
            page = 1
        try:
            page_size = min(50, max(5, int(_get_query_param(ctx, "pageSize", "10"))))
        except ValueError:
            page_size = 10
        offset = (page - 1) * page_size

        where_parts = ["q.user_id = ?", "q.deleted_at IS NULL"]
        params: list[Any] = [user_id]
        if search:
            where_parts.append("(q.query_text LIKE ? OR q.target_attribute LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%"])
        if status in ("Allowed", "Blocked"):
            where_parts.append("q.status = ?")
            params.append(status)
        if risk in ("Low", "Medium", "High", "Critical"):
            where_parts.append("q.risk_level = ?")
            params.append(risk)
        if date_from:
            where_parts.append("date(q.created_at) >= date(?)")
            params.append(date_from)
        if date_to:
            where_parts.append("date(q.created_at) <= date(?)")
            params.append(date_to)

        where_sql = " AND ".join(where_parts)
        total = db.execute(f"SELECT COUNT(*) as total FROM queries q WHERE {where_sql}", params).fetchone()["total"]
        rows = db.execute(
            f"""
            SELECT q.id, q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
                   q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
                   q.noisy_result_json, q.recommended_action, q.created_at
            FROM queries q
            WHERE {where_sql}
            ORDER BY q.id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, page_size, offset],
        ).fetchall()

        return HttpResult(
            200,
            {
                "total": total,
                "page": page,
                "pageSize": page_size,
                "totalPages": max(1, (total + page_size - 1) // page_size),
                "items": [
                    {
                        "id": r["id"],
                        "datasetName": r["dataset_name"],
                        "queryText": r["query_text"],
                        "operationType": r["operation_type"],
                        "targetAttribute": r["target_attribute"],
                        "filters": json.loads(r["filter_predicate"] or "{}"),
                        "status": r["status"],
                        "blockReason": r["block_reason"],
                        "similarityScore": r["similarity_score"],
                        "riskScore": r["risk_score"],
                        "riskLevel": r["risk_level"],
                        "epsilonCost": r["epsilon_cost"],
                        "dpResult": json.loads(r["noisy_result_json"]) if r["noisy_result_json"] else None,
                        "recommendedAction": r["recommended_action"],
                        "createdAt": r["created_at"],
                    }
                    for r in rows
                ],
            },
        )

    m_query_detail = re.fullmatch(r"/api/queries/(\d+)", path)
    if method == "GET" and m_query_detail:
        err = _require_auth(ctx)
        if err:
            return err
        query_id = int(m_query_detail.group(1))
        if query_id <= 0:
            return HttpResult(400, {"error": "Invalid query ID."})
        db = get_db()
        row = db.execute(
            """
            SELECT id, dataset_name, query_text, operation_type, target_attribute, filter_predicate,
                   status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost,
                   noisy_result_json, recommended_action, created_at
            FROM queries
            WHERE id = ? AND user_id = ? AND deleted_at IS NULL
            """,
            (query_id, ctx.auth["id"]),
        ).fetchone()
        if not row:
            return HttpResult(404, {"error": "Query not found."})

        similarities = _row_dicts(
            db.execute(
                """
                SELECT qs.compared_query_id,
                       CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE '[Deleted from history by administrator]' END as query_text,
                       q.status, qs.lexical_similarity, qs.structural_similarity,
                       qs.subset_overlap_score, qs.composite_similarity, qs.differencing_attack_flag
                FROM query_similarity qs
                INNER JOIN queries q ON q.id = qs.compared_query_id
                WHERE qs.query_id = ?
                ORDER BY qs.composite_similarity DESC
                """,
                (query_id,),
            ).fetchall()
        )
        return HttpResult(
            200,
            {
                "query": {
                    "id": row["id"],
                    "datasetName": row["dataset_name"],
                    "queryText": row["query_text"],
                    "operationType": row["operation_type"],
                    "targetAttribute": row["target_attribute"],
                    "filters": json.loads(row["filter_predicate"] or "{}"),
                    "status": row["status"],
                    "blockReason": row["block_reason"],
                    "similarityScore": row["similarity_score"],
                    "riskScore": row["risk_score"],
                    "riskLevel": row["risk_level"],
                    "epsilonCost": row["epsilon_cost"],
                    "dpResult": json.loads(row["noisy_result_json"]) if row["noisy_result_json"] else None,
                    "recommendedAction": row["recommended_action"],
                    "createdAt": row["created_at"],
                },
                "similarities": similarities,
            },
        )

    # --- DASHBOARD ---
    if method == "GET" and path == "/api/dashboard/summary":
        err = _require_auth(ctx)
        if err:
            return err
        db = get_db()
        user_id = ctx.auth["id"]
        stats = db.execute(
            """
            SELECT COUNT(*) as totalQueries,
                   COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowedQueries,
                   COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blockedQueries,
                   COALESCE(ROUND(AVG(risk_score), 1), 0) as avgRiskScore,
                   COALESCE(MAX(risk_score), 0) as peakRiskScore
            FROM queries
            WHERE user_id = ? AND deleted_at IS NULL
            """,
            (user_id,),
        ).fetchone()
        budget = db.execute(
            "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?", (user_id,)
        ).fetchone()
        total_eps = float(budget["total_epsilon"]) if budget else 5.0
        used_eps = float(budget["used_epsilon"]) if budget else 0.0
        remaining_eps = round(max(0.0, total_eps - used_eps), 4)
        consumption_pct = round((used_eps / total_eps) * 100, 1) if total_eps > 0 else 0.0

        unread_alerts = db.execute(
            "SELECT COUNT(*) as cnt FROM leakage_alerts WHERE user_id = ? AND is_read = 0", (user_id,)
        ).fetchone()["cnt"]

        daily_activity = _row_dicts(
            db.execute(
                """
                SELECT date(created_at) as day,
                       COUNT(*) as total,
                       COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowed,
                       COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blocked,
                       COALESCE(ROUND(AVG(risk_score), 1), 0) as avgRisk
                FROM queries
                WHERE user_id = ? AND deleted_at IS NULL
                GROUP BY date(created_at)
                ORDER BY day ASC
                LIMIT 14
                """,
                (user_id,),
            ).fetchall()
        )
        risk_trends = _row_dicts(
            db.execute(
                """
                SELECT id, risk_score as riskScore, similarity_score as similarityScore, status, created_at as createdAt
                FROM queries
                WHERE user_id = ? AND deleted_at IS NULL
                ORDER BY id DESC
                LIMIT 16
                """,
                (user_id,),
            ).fetchall()
        )
        risk_trends.reverse()

        recent_queries = _row_dicts(
            db.execute(
                """
                SELECT id, query_text as queryText, status, risk_level as riskLevel, risk_score as riskScore,
                       similarity_score as similarityScore, epsilon_cost as epsilonCost, created_at as createdAt
                FROM queries
                WHERE user_id = ? AND deleted_at IS NULL
                ORDER BY id DESC
                LIMIT 8
                """,
                (user_id,),
            ).fetchall()
        )
        recent_alerts = _row_dicts(
            db.execute(
                """
                SELECT id, query_id as queryId, alert_type as alertType, severity, description,
                       recommended_action as recommendedAction, is_read as isRead, created_at as createdAt
                FROM leakage_alerts
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 5
                """,
                (user_id,),
            ).fetchall()
        )
        return HttpResult(
            200,
            {
                "kpis": {
                    "totalQueries": stats["totalQueries"],
                    "allowedQueries": stats["allowedQueries"],
                    "blockedQueries": stats["blockedQueries"],
                    "avgRiskScore": stats["avgRiskScore"],
                    "peakRiskScore": stats["peakRiskScore"],
                    "totalEpsilon": total_eps,
                    "usedEpsilon": used_eps,
                    "remainingEpsilon": remaining_eps,
                    "consumptionPct": consumption_pct,
                    "unreadAlertCount": unread_alerts,
                },
                "charts": {"dailyActivity": daily_activity, "riskTrends": risk_trends},
                "recentQueries": recent_queries,
                "recentAlerts": recent_alerts,
            },
        )

    # --- PRIVACY BUDGET ---
    if method == "GET" and path == "/api/privacy/budget":
        err = _require_auth(ctx)
        if err:
            return err
        db = get_db()
        user_id = ctx.auth["id"]
        budget = db.execute(
            "SELECT total_epsilon, used_epsilon, max_query_epsilon, updated_at FROM privacy_budgets WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if not budget:
            return HttpResult(404, {"error": "Privacy budget record not found."})

        total_eps = float(budget["total_epsilon"])
        used_eps = float(budget["used_epsilon"])
        remaining = round(max(0.0, total_eps - used_eps), 4)
        consumption_pct = round((used_eps / total_eps) * 100, 1) if total_eps > 0 else 0.0

        transactions = _row_dicts(
            db.execute(
                """
                SELECT t.id, t.query_id as queryId, t.epsilon_delta as epsilonDelta,
                       t.balance_before as balanceBefore, t.balance_after as balanceAfter,
                       t.reason, t.created_at as createdAt,
                       CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE NULL END as queryText
                FROM privacy_budget_transactions t
                LEFT JOIN queries q ON q.id = t.query_id
                WHERE t.user_id = ?
                ORDER BY t.id DESC
                LIMIT 50
                """,
                (user_id,),
            ).fetchall()
        )
        return HttpResult(
            200,
            {
                "budget": {
                    "totalEpsilon": total_eps,
                    "usedEpsilon": used_eps,
                    "remainingEpsilon": remaining,
                    "consumptionPct": consumption_pct,
                    "maxQueryEpsilon": budget["max_query_epsilon"],
                    "updatedAt": budget["updated_at"],
                },
                "transactions": transactions,
            },
        )

    # --- ALERTS ---
    if method == "GET" and path == "/api/alerts":
        err = _require_auth(ctx)
        if err:
            return err
        db = get_db()
        alerts = _row_dicts(
            db.execute(
                """
                SELECT id, query_id as queryId, alert_type as alertType, severity, description,
                       recommended_action as recommendedAction, is_read as isRead, created_at as createdAt
                FROM leakage_alerts
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 60
                """,
                (ctx.auth["id"],),
            ).fetchall()
        )
        return HttpResult(200, {"alerts": alerts})

    if method == "POST" and path == "/api/alerts/read-all":
        err = _require_auth(ctx)
        if err:
            return err
        with db_write_lock() as db:
            db.execute("UPDATE leakage_alerts SET is_read = 1 WHERE user_id = ? AND is_read = 0", (ctx.auth["id"],))
        return HttpResult(200, {"ok": True})

    m_alert_read = re.fullmatch(r"/api/alerts/(\d+)/read", path)
    if method in ("PATCH", "POST") and m_alert_read:
        err = _require_auth(ctx)
        if err:
            return err
        alert_id = int(m_alert_read.group(1))
        if alert_id <= 0:
            return HttpResult(400, {"error": "Invalid alert ID."})
        with db_write_lock() as db:
            cur = db.execute(
                "UPDATE leakage_alerts SET is_read = 1 WHERE id = ? AND user_id = ?",
                (alert_id, ctx.auth["id"]),
            )
            if cur.rowcount == 0:
                return HttpResult(404, {"error": "Alert not found."})
        return HttpResult(200, {"ok": True})

    # --- ADMIN ROUTES ---
    if path.startswith("/api/admin/"):
        err = _require_admin(ctx)
        if err:
            return err

        if method == "GET" and path == "/api/admin/overview":
            db = get_db()
            user_stats = db.execute(
                """
                SELECT COUNT(*) as totalUsers,
                       COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) as activeUsers
                FROM users
                """
            ).fetchone()
            query_stats = db.execute(
                """
                SELECT COUNT(*) as totalQueries,
                       COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowedQueries,
                       COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blockedQueries
                FROM queries
                WHERE deleted_at IS NULL
                """
            ).fetchone()
            alert_cnt = db.execute("SELECT COUNT(*) as alertCount FROM leakage_alerts").fetchone()["alertCount"]
            budget_stats = db.execute(
                """
                SELECT COALESCE(SUM(total_epsilon), 0) as totalAllocated,
                       COALESCE(SUM(used_epsilon), 0) as totalConsumed
                FROM privacy_budgets
                """
            ).fetchone()
            users = _row_dicts(
                db.execute(
                    """
                    SELECT u.id, u.full_name as fullName, u.email, u.branch as branch, r.name as role, u.auth_provider as authProvider,
                           u.is_active as isActive, u.email_verified as emailVerified, u.created_at as createdAt,
                           pb.total_epsilon as totalEpsilon, pb.used_epsilon as usedEpsilon,
                           (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.deleted_at IS NULL) as queryCount,
                           (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.status = 'Blocked' AND q.deleted_at IS NULL) as blockedCount
                    FROM users u
                    INNER JOIN roles r ON r.id = u.role_id
                    LEFT JOIN privacy_budgets pb ON pb.user_id = u.id
                    ORDER BY u.id ASC
                    """
                ).fetchall()
            )
            recent_activity = _row_dicts(
                db.execute(
                    """
                    SELECT q.id, u.email as userEmail, u.branch as userBranch, q.dataset_name as datasetName, q.operation_type as operationType,
                           q.target_attribute as targetAttribute, q.status, q.similarity_score as similarityScore,
                           q.risk_score as riskScore, q.risk_level as riskLevel, q.epsilon_cost as epsilonCost,
                           q.block_reason as blockReason, q.created_at as createdAt
                    FROM queries q
                    INNER JOIN users u ON u.id = q.user_id
                    WHERE q.deleted_at IS NULL
                    ORDER BY q.id DESC
                    LIMIT 40
                    """
                ).fetchall()
            )
            recent_alerts = _row_dicts(
                db.execute(
                    """
                    SELECT a.id, u.email as userEmail, a.query_id as queryId, a.alert_type as alertType,
                           a.severity, a.description, a.recommended_action as recommendedAction, a.created_at as createdAt
                    FROM leakage_alerts a
                    INNER JOIN users u ON u.id = a.user_id
                    ORDER BY a.id DESC
                    LIMIT 30
                    """
                ).fetchall()
            )
            passcode_requests = _row_dicts(
                db.execute(
                    """
                    SELECT pr.id, pr.user_id as userId, u.email as userEmail, u.full_name as userName, r.name as role,
                           pr.reason, pr.created_at as createdAt
                    FROM passcode_reset_requests pr
                    INNER JOIN users u ON u.id = pr.user_id
                    INNER JOIN roles r ON r.id = u.role_id
                    WHERE pr.status = 'Pending'
                    ORDER BY pr.id DESC
                    LIMIT 30
                    """
                ).fetchall()
            )
            email_dispatch_logs = _row_dicts(
                db.execute(
                    """
                    SELECT id, recipient_email as recipientEmail, subject, provider, status,
                           error_detail as errorDetail, created_at as createdAt
                    FROM email_dispatch_logs
                    ORDER BY id DESC
                    LIMIT 15
                    """
                ).fetchall()
            )
            return HttpResult(
                200,
                {
                    "kpis": {
                        "totalUsers": user_stats["totalUsers"],
                        "activeUsers": user_stats["activeUsers"],
                        "totalQueries": query_stats["totalQueries"],
                        "allowedQueries": query_stats["allowedQueries"],
                        "blockedQueries": query_stats["blockedQueries"],
                        "detectedLeakageAttempts": query_stats["blockedQueries"],
                        "totalEpsilonAllocated": round(float(budget_stats["totalAllocated"]), 2),
                        "totalEpsilonConsumed": round(float(budget_stats["totalConsumed"]), 4),
                        "securityAlertCount": alert_cnt,
                    },
                    "branches": _get_all_branches(db),
                    "smtpStatus": get_smtp_status(),
                    "emailDispatchLogs": email_dispatch_logs,
                    "users": users,
                    "recentActivity": recent_activity,
                    "recentAlerts": recent_alerts,
                    "passcodeRequests": passcode_requests,
                },
            )

        m_user_detail = re.fullmatch(r"/api/admin/users/(\d+)", path)
        if method == "GET" and m_user_detail:
            target_id = int(m_user_detail.group(1))
            if target_id <= 0:
                return HttpResult(400, {"error": "Invalid user ID."})
            db = get_db()
            u_row = db.execute(
                """
                SELECT u.id, u.full_name, u.email, u.branch, r.name as role, u.auth_provider,
                       u.is_active, u.email_verified, u.avatar_url, u.created_at, u.updated_at
                FROM users u
                INNER JOIN roles r ON r.id = u.role_id
                WHERE u.id = ?
                """,
                (target_id,),
            ).fetchone()
            if not u_row:
                return HttpResult(404, {"error": "User not found."})

            sess_row = db.execute(
                """
                SELECT COUNT(*) as active_sessions,
                       MAX(created_at) as last_active_at
                FROM user_sessions
                WHERE user_id = ? AND revoked_at IS NULL AND expires_at > datetime('now')
                """,
                (target_id,),
            ).fetchone()
            latest_sess = db.execute(
                """
                SELECT ip_address, created_at
                FROM user_sessions
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (target_id,),
            ).fetchone()

            budget_row = db.execute(
                "SELECT total_epsilon, used_epsilon, max_query_epsilon, updated_at FROM privacy_budgets WHERE user_id = ?",
                (target_id,),
            ).fetchone()
            total_eps = float(budget_row["total_epsilon"]) if budget_row else 5.0
            used_eps = float(budget_row["used_epsilon"]) if budget_row else 0.0
            remaining_eps = round(max(0.0, total_eps - used_eps), 4)
            consumption_pct = round((used_eps / total_eps) * 100, 1) if total_eps > 0 else 0.0

            q_stats = db.execute(
                """
                SELECT COUNT(*) as totalQueries,
                       COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowedQueries,
                       COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blockedQueries,
                       COALESCE(ROUND(AVG(risk_score), 1), 0) as avgRiskScore,
                       COALESCE(MAX(risk_score), 0) as peakRiskScore
                FROM queries
                WHERE user_id = ? AND deleted_at IS NULL
                """,
                (target_id,),
            ).fetchone()

            q_rows = db.execute(
                """
                SELECT id, dataset_name, query_text, operation_type, target_attribute, filter_predicate,
                       cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
                       epsilon_cost, noisy_result_json, recommended_action, created_at
                FROM queries
                WHERE user_id = ? AND deleted_at IS NULL
                ORDER BY id DESC
                LIMIT 100
                """,
                (target_id,),
            ).fetchall()
            user_queries = [
                {
                    "id": r["id"],
                    "userId": target_id,
                    "userEmail": u_row["email"],
                    "userName": u_row["full_name"],
                    "userBranch": u_row["branch"] or "Headquarters",
                    "datasetName": r["dataset_name"],
                    "queryText": r["query_text"],
                    "operationType": r["operation_type"],
                    "targetAttribute": r["target_attribute"],
                    "filters": json.loads(r["filter_predicate"] or "{}"),
                    "cohortSize": r["cohort_size"],
                    "status": r["status"],
                    "blockReason": r["block_reason"],
                    "similarityScore": r["similarity_score"],
                    "riskScore": r["risk_score"],
                    "riskLevel": r["risk_level"],
                    "epsilonCost": r["epsilon_cost"],
                    "dpResult": json.loads(r["noisy_result_json"]) if r["noisy_result_json"] else None,
                    "sensitiveResultRedacted": False,
                    "recommendedAction": r["recommended_action"],
                    "createdAt": r["created_at"],
                }
                for r in q_rows
            ]

            budget_txs = _row_dicts(
                db.execute(
                    """
                    SELECT t.id, t.query_id as queryId, t.epsilon_delta as epsilonDelta,
                           t.balance_before as balanceBefore, t.balance_after as balanceAfter,
                           t.reason, t.created_at as createdAt,
                           CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE NULL END as queryText
                    FROM privacy_budget_transactions t
                    LEFT JOIN queries q ON q.id = t.query_id
                    WHERE t.user_id = ?
                    ORDER BY t.id DESC
                    LIMIT 60
                    """,
                    (target_id,),
                ).fetchall()
            )

            alerts = _row_dicts(
                db.execute(
                    """
                    SELECT id, query_id as queryId, alert_type as alertType, severity, description,
                           recommended_action as recommendedAction, is_read as isRead, created_at as createdAt
                    FROM leakage_alerts
                    WHERE user_id = ?
                    ORDER BY id DESC
                    LIMIT 60
                    """,
                    (target_id,),
                ).fetchall()
            )
            unread_alerts = sum(1 for a in alerts if int(a.get("isRead") or 0) == 0)

            datasets = _row_dicts(
                db.execute(
                    """
                    SELECT id, table_name as tableName, display_name as displayName, source_type as sourceType,
                           source_url as sourceUrl, format, row_count as rowCount,
                           last_synced_at as lastSyncedAt, created_at as createdAt
                    FROM external_datasets
                    WHERE created_by = ?
                    ORDER BY id DESC
                    """,
                    (target_id,),
                ).fetchall()
            )

            audit_logs = get_sanitized_audit_logs(db, limit=60, user_id=target_id)

            return HttpResult(
                200,
                {
                    "user": {
                        "id": u_row["id"],
                        "fullName": u_row["full_name"],
                        "email": u_row["email"],
                        "branch": u_row["branch"] or "Headquarters",
                        "role": u_row["role"],
                        "authProvider": u_row["auth_provider"],
                        "isActive": bool(u_row["is_active"]),
                        "emailVerified": bool(u_row["email_verified"]),
                        "avatarUrl": u_row["avatar_url"] or "",
                        "createdAt": u_row["created_at"],
                        "updatedAt": u_row["updated_at"],
                        "activeSessions": int(sess_row["active_sessions"]) if sess_row else 0,
                        "lastActiveAt": latest_sess["created_at"] if latest_sess else u_row["created_at"],
                        "lastIp": latest_sess["ip_address"] if latest_sess else None,
                    },
                    "kpis": {
                        "totalQueries": q_stats["totalQueries"],
                        "allowedQueries": q_stats["allowedQueries"],
                        "blockedQueries": q_stats["blockedQueries"],
                        "avgRiskScore": q_stats["avgRiskScore"],
                        "peakRiskScore": q_stats["peakRiskScore"],
                        "unreadAlertCount": unread_alerts,
                        "totalAlertCount": len(alerts),
                        "datasetCount": len(datasets),
                    },
                    "budget": {
                        "totalEpsilon": total_eps,
                        "usedEpsilon": used_eps,
                        "remainingEpsilon": remaining_eps,
                        "consumptionPct": consumption_pct,
                        "maxQueryEpsilon": float(budget_row["max_query_epsilon"]) if budget_row else 2.0,
                        "updatedAt": budget_row["updated_at"] if budget_row else u_row["created_at"],
                    },
                    "budgetTransactions": budget_txs,
                    "queries": user_queries,
                    "alerts": alerts,
                    "datasets": datasets,
                    "auditLogs": audit_logs,
                },
            )

        m_user_status = re.fullmatch(r"/api/admin/users/(\d+)/status", path)
        if method == "PATCH" and m_user_status:
            target_id = int(m_user_status.group(1))
            is_active = body.get("isActive")
            if target_id <= 0 or not isinstance(is_active, bool):
                return HttpResult(400, {"error": "Valid user ID and boolean isActive are required."})
            if target_id == ctx.auth["id"] and not is_active:
                return HttpResult(400, {"error": "Administrators cannot deactivate their own active session account."})
            with db_write_lock() as db:
                cur = db.execute(
                    "UPDATE users SET is_active = ?, updated_at = datetime('now') WHERE id = ?",
                    (1 if is_active else 0, target_id),
                )
                if cur.rowcount == 0:
                    return HttpResult(404, {"error": "User not found."})
                if not is_active:
                    db.execute(
                        "UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL",
                        (target_id,),
                    )
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_USER_ACTIVATED" if is_active else "ADMIN_USER_DEACTIVATED",
                    details={"outcome": "Updated", "targetUserId": target_id, "ip": ctx.ip},
                )
            return HttpResult(200, {"ok": True})

        m_user_role = re.fullmatch(r"/api/admin/users/(\d+)/role", path)
        if method == "PATCH" and m_user_role:
            target_id = int(m_user_role.group(1))
            role = body.get("role")
            if target_id <= 0 or role not in ("Admin", "User"):
                return HttpResult(400, {"error": 'Valid user ID and role ("Admin" or "User") are required.'})
            if target_id == ctx.auth["id"] and role != "Admin":
                return HttpResult(400, {"error": "Administrators cannot demote themselves while signed in."})
            with db_write_lock() as db:
                role_row = db.execute("SELECT id FROM roles WHERE name = ?", (role,)).fetchone()
                if not role_row:
                    return HttpResult(400, {"error": "Role not found."})
                cur = db.execute(
                    "UPDATE users SET role_id = ?, updated_at = datetime('now') WHERE id = ?",
                    (role_row["id"], target_id),
                )
                if cur.rowcount == 0:
                    return HttpResult(404, {"error": "User not found."})
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_ROLE_ASSIGNED",
                    details={"outcome": "Updated", "targetUserId": target_id, "newRole": role, "ip": ctx.ip},
                )
            return HttpResult(200, {"ok": True})

        m_user_branch = re.fullmatch(r"/api/admin/users/(\d+)/branch", path)
        if method == "PATCH" and m_user_branch:
            target_id = int(m_user_branch.group(1))
            raw_branch = body.get("branch")
            if target_id <= 0 or not isinstance(raw_branch, str) or not (2 <= len(raw_branch.strip()) <= 60):
                return HttpResult(400, {"error": "Valid user ID and branch name (2-60 characters) are required."})
            clean_branch = raw_branch.strip()
            with db_write_lock() as db:
                cur = db.execute(
                    "UPDATE users SET branch = ?, updated_at = datetime('now') WHERE id = ?",
                    (clean_branch, target_id),
                )
                if cur.rowcount == 0:
                    return HttpResult(404, {"error": "User not found."})
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_USER_BRANCH_UPDATED",
                    details={"outcome": "Updated", "targetUserId": target_id, "branch": clean_branch, "ip": ctx.ip},
                )
            return HttpResult(200, {"ok": True, "branch": clean_branch})

        m_user_budget = re.fullmatch(r"/api/admin/users/(\d+)/budget", path)
        if method == "PATCH" and m_user_budget:
            target_id = int(m_user_budget.group(1))
            try:
                val = float(body.get("totalEpsilon"))
            except (TypeError, ValueError):
                val = float("nan")
            if target_id <= 0 or not (1.0 <= val <= 50.0):
                return HttpResult(400, {"error": "Total epsilon budget must be between 1.0 and 50.0."})
            with db_write_lock() as db:
                current = db.execute(
                    "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
                    (target_id,),
                ).fetchone()
                if not current:
                    return HttpResult(404, {"error": "Privacy budget record not found."})
                if val < float(current["used_epsilon"]):
                    return HttpResult(
                        400,
                        {"error": f"Total budget cannot be less than already consumed epsilon ({current['used_epsilon']})."},
                    )
                db.execute(
                    "UPDATE privacy_budgets SET total_epsilon = ?, updated_at = datetime('now') WHERE user_id = ?",
                    (val, target_id),
                )
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_PRIVACY_BUDGET_ADJUSTED",
                    details={"outcome": "Updated", "targetUserId": target_id, "newTotalEpsilon": val, "ip": ctx.ip},
                )
            return HttpResult(200, {"ok": True})

        m_user_passcode = re.fullmatch(r"/api/admin/users/(\d+)/passcode", path)
        if method == "POST" and m_user_passcode:
            target_id = int(m_user_passcode.group(1))
            new_passcode = body.get("newPasscode")
            if target_id <= 0:
                return HttpResult(400, {"error": "Valid user ID is required."})
            pw_err = _password_strength_error(new_passcode, "Passcode")
            if pw_err:
                return HttpResult(400, {"error": pw_err})

            with db_write_lock() as db:
                target = db.execute("SELECT id, email FROM users WHERE id = ?", (target_id,)).fetchone()
                if not target:
                    return HttpResult(404, {"error": "User not found."})
                next_hash = hash_password(new_passcode)
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
                        (next_hash, target_id),
                    )
                    if target_id != ctx.auth["id"]:
                        db.execute(
                            "UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL",
                            (target_id,),
                        )
                    db.execute(
                        """
                        UPDATE passcode_reset_requests
                        SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
                        WHERE user_id = ? AND status = 'Pending'
                        """,
                        (ctx.auth["id"], target_id),
                    )
                    append_audit_log(
                        db,
                        user_id=ctx.auth["id"],
                        action="ADMIN_USER_PASSCODE_CHANGED",
                        details={"outcome": "Updated", "targetUserId": target_id, "targetEmail": target["email"], "ip": ctx.ip},
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
                return HttpResult(200, {"ok": True, "message": f"Passcode updated for {target['email']}."})

        m_send_reset_email = re.fullmatch(r"/api/admin/passcode-requests/(\d+)/send-reset-email", path)
        if method == "POST" and m_send_reset_email:
            req_id = int(m_send_reset_email.group(1))
            if req_id <= 0:
                return HttpResult(400, {"error": "Valid request ID is required."})
            with db_write_lock() as db:
                row = db.execute(
                    """
                    SELECT pr.id as req_id, pr.reason, u.id, u.full_name, u.email, u.branch, u.is_active
                    FROM passcode_reset_requests pr
                    INNER JOIN users u ON u.id = pr.user_id
                    WHERE pr.id = ? AND pr.status = 'Pending'
                    """,
                    (req_id,),
                ).fetchone()
                if not row:
                    return HttpResult(404, {"error": "Pending passcode reset request not found."})
                if not row["is_active"]:
                    return HttpResult(400, {"error": "Cannot send reset email to a deactivated user."})

                dispatch = _issue_password_reset_and_send_email(
                    db, row, ctx, reason=row["reason"] or ""
                )
                mail_res = dispatch["mailResult"]
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_RESET_EMAIL_DISPATCHED",
                    details={
                        "outcome": "Sent" if mail_res["sent"] else "LinkIssued",
                        "targetUserId": row["id"],
                        "targetEmail": row["email"],
                        "provider": mail_res.get("provider"),
                        "ip": ctx.ip,
                    },
                )
                email_sent = bool(mail_res["sent"])
                email_configured = bool(mail_res["configured"])
                return HttpResult(
                    200,
                    {
                        "ok": True,
                        "emailSent": email_sent,
                        "emailConfigured": email_configured,
                        "recipientEmail": row["email"],
                        "resetLink": dispatch["resetLink"],
                        "message": (
                            f"Password reset email sent to {row['email']}."
                            if email_sent
                            else (
                                f"SMTP delivery failed ({mail_res.get('error')}). One-time reset link generated below for manual delivery to {row['email']}."
                                if email_configured
                                else f"SMTP is not configured on this server. One-time reset link generated below so you can email it directly to {row['email']}."
                            )
                        ),
                    },
                )

        m_dismiss = re.fullmatch(r"/api/admin/passcode-requests/(\d+)/dismiss", path)
        if method == "POST" and m_dismiss:
            req_id = int(m_dismiss.group(1))
            if req_id <= 0:
                return HttpResult(400, {"error": "Valid request ID is required."})
            with db_write_lock() as db:
                cur = db.execute(
                    """
                    UPDATE passcode_reset_requests
                    SET status = 'Dismissed', resolved_by = ?, resolved_at = datetime('now')
                    WHERE id = ? AND status = 'Pending'
                    """,
                    (ctx.auth["id"], req_id),
                )
                if cur.rowcount == 0:
                    return HttpResult(404, {"error": "Pending passcode reset request not found."})
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_PASSCODE_REQUEST_DISMISSED",
                    details={"outcome": "Dismissed", "requestId": req_id, "ip": ctx.ip},
                )
            return HttpResult(200, {"ok": True})

        if method == "GET" and path == "/api/admin/settings/admin-passcode":
            db = get_db()
            row = db.execute(
                "SELECT updated_at FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
            ).fetchone()
            env_passcode, env_invalid = _get_env_admin_passcode()
            return HttpResult(
                200,
                {
                    "envPasscodeActive": bool(env_passcode),
                    "envPasscodeInvalid": env_invalid,
                    "dbPasscodeSet": bool(row),
                    "updatedAt": row["updated_at"] if row else None,
                    "branchPasscodes": _get_branch_passcodes_summary(db),
                },
            )

        if method == "POST" and path == "/api/admin/settings/admin-passcode":
            new_passcode = body.get("newPasscode")
            raw_branch = body.get("branch")
            if not isinstance(new_passcode, str) or len(new_passcode.strip()) < 8:
                return HttpResult(400, {"error": "Server Admin Passcode must be at least 8 characters long."})
            clean_passcode = new_passcode.strip()

            with db_write_lock() as db:
                if isinstance(raw_branch, str) and raw_branch.strip():
                    target_branch, branch_err = _parse_branch_input(raw_branch)
                    if branch_err:
                        return HttpResult(400, {"error": branch_err})

                    # Enforce strict uniqueness across all branches
                    other_rows = db.execute(
                        "SELECT branch, passcode_hash FROM branch_admin_passcodes WHERE branch != ?",
                        (target_branch,),
                    ).fetchall()
                    for other in other_rows:
                        if other["passcode_hash"] and verify_password(clean_passcode, other["passcode_hash"]):
                            return HttpResult(
                                409,
                                {
                                    "error": f"This passcode is already assigned to {other['branch']}. Every branch must have a unique Server Admin Passcode."
                                },
                            )

                    passcode_hash = hash_password(clean_passcode)
                    db.execute(
                        """
                        INSERT INTO branch_admin_passcodes (branch, passcode_hash, updated_by, updated_at)
                        VALUES (?, ?, ?, datetime('now'))
                        ON CONFLICT(branch) DO UPDATE SET
                          passcode_hash = excluded.passcode_hash,
                          updated_by = excluded.updated_by,
                          updated_at = datetime('now')
                        """,
                        (target_branch, passcode_hash, ctx.auth["id"]),
                    )
                    append_audit_log(
                        db,
                        user_id=ctx.auth["id"],
                        action="BRANCH_ADMIN_PASSCODE_UPDATED",
                        details={"outcome": "Updated", "branch": target_branch, "ip": ctx.ip},
                    )
                    return HttpResult(
                        200,
                        {
                            "ok": True,
                            "branch": target_branch,
                            "branchPasscodes": _get_branch_passcodes_summary(db),
                            "message": f"Unique Server Admin Passcode saved for {target_branch}.",
                        },
                    )

                passcode_hash = hash_password(clean_passcode)
                db.execute(
                    """
                    INSERT INTO system_settings (setting_key, setting_value, updated_at)
                    VALUES ('admin_setup_passcode_hash', ?, datetime('now'))
                    ON CONFLICT(setting_key) DO UPDATE SET
                      setting_value = excluded.setting_value,
                      updated_at = datetime('now')
                    """,
                    (passcode_hash,),
                )
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_SETUP_PASSCODE_UPDATED",
                    details={"outcome": "Updated", "ip": ctx.ip},
                )
            env_passcode, env_invalid = _get_env_admin_passcode()
            return HttpResult(
                200,
                {
                    "ok": True,
                    "envPasscodeActive": bool(env_passcode),
                    "envPasscodeInvalid": env_invalid,
                    "dbPasscodeSet": True,
                    "branchPasscodes": _get_branch_passcodes_summary(get_db()),
                    "message": "Server Admin Passcode updated. The new passcode is now active.",
                },
            )

        if method == "GET" and path == "/api/admin/audit-logs":
            db = get_db()
            logs = get_sanitized_audit_logs(db, 100)
            verification = verify_audit_hash_chain(db)
            return HttpResult(200, {"logs": logs, "verification": verification})

        if method == "POST" and path == "/api/admin/audit-logs/verify":
            with db_write_lock() as db:
                verification = verify_audit_hash_chain(db)
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="AUDIT_INTEGRITY_VERIFICATION",
                    details={
                        "outcome": "Verified" if verification["valid"] else "TamperDetected",
                        "verifiedRecords": verification["verifiedRecords"],
                        "ip": ctx.ip,
                    },
                )
            return HttpResult(200, {"verification": verification})

        if method == "GET" and path == "/api/admin/report":
            with db_write_lock() as db:
                verification = verify_audit_hash_chain(db)
                overview = dict(
                    db.execute(
                        """
                        SELECT COUNT(*) as totalQueries,
                               COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowedQueries,
                               COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blockedQueries,
                               COALESCE(ROUND(AVG(risk_score), 2), 0) as meanRiskScore
                        FROM queries
                        WHERE deleted_at IS NULL
                        """
                    ).fetchone()
                )
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_REPORT_EXPORTED",
                    details={"outcome": "Exported", "ip": ctx.ip},
                )
            return HttpResult(
                200,
                {
                    "generatedAt": _iso_utc(datetime.now(timezone.utc)),
                    "system": "Leak Lock — Differential Privacy & Leakage Detection",
                    "auditIntegrity": verification,
                    "metrics": overview,
                },
            )

        if method == "GET" and path == "/api/admin/queries/history":
            db = get_db()
            search = _get_query_param(ctx, "search", "").strip()
            encoded_search = _get_query_param(ctx, "encodedSearch", "").strip()
            if encoded_search and len(encoded_search) <= 2048:
                try:
                    search = _decode_b64_utf8(encoded_search).strip()
                except Exception:
                    pass
            status = _get_query_param(ctx, "status", "ALL").strip()
            risk = _get_query_param(ctx, "risk", "ALL").strip()
            branch = _get_query_param(ctx, "branch", "ALL").strip()
            user_id_raw = _get_query_param(ctx, "userId", "ALL").strip()
            date_from = _get_query_param(ctx, "dateFrom", "").strip()
            date_to = _get_query_param(ctx, "dateTo", "").strip()
            try:
                page = max(1, int(_get_query_param(ctx, "page", "1")))
            except ValueError:
                page = 1
            try:
                page_size = min(50, max(5, int(_get_query_param(ctx, "pageSize", "10"))))
            except ValueError:
                page_size = 10
            offset = (page - 1) * page_size

            where_parts = ["q.deleted_at IS NULL"]
            params: list[Any] = []
            target_user_filter: int | None = None
            if user_id_raw and user_id_raw != "ALL":
                try:
                    parsed_uid = int(user_id_raw)
                except ValueError:
                    return HttpResult(400, {"error": "Invalid userId filter."})
                if parsed_uid <= 0:
                    return HttpResult(400, {"error": "Invalid userId filter."})
                target_user_filter = parsed_uid
                where_parts.append("q.user_id = ?")
                params.append(parsed_uid)
            if search:
                where_parts.append(
                    "(q.query_text LIKE ? OR q.target_attribute LIKE ? OR u.email LIKE ? OR u.full_name LIKE ? OR u.branch LIKE ?)"
                )
                params.extend([f"%{search}%", f"%{search}%", f"%{search}%", f"%{search}%", f"%{search}%"])
            if status in ("Allowed", "Blocked"):
                where_parts.append("q.status = ?")
                params.append(status)
            if risk in ("Low", "Medium", "High", "Critical"):
                where_parts.append("q.risk_level = ?")
                params.append(risk)
            if branch and branch != "ALL":
                where_parts.append("u.branch = ?")
                params.append(branch)
            if date_from:
                where_parts.append("date(q.created_at) >= date(?)")
                params.append(date_from)
            if date_to:
                where_parts.append("date(q.created_at) <= date(?)")
                params.append(date_to)

            where_sql = " AND ".join(where_parts)
            total = db.execute(
                f"""
                SELECT COUNT(*) as total
                FROM queries q
                INNER JOIN users u ON u.id = q.user_id
                WHERE {where_sql}
                """,
                params,
            ).fetchone()["total"]

            rows = db.execute(
                f"""
                SELECT q.id, q.user_id, u.email as user_email, u.full_name as user_name, u.branch as user_branch,
                       q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
                       q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
                       q.noisy_result_json, q.recommended_action, q.created_at
                FROM queries q
                INNER JOIN users u ON u.id = q.user_id
                WHERE {where_sql}
                ORDER BY q.id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, page_size, offset],
            ).fetchall()

            user_directory = _row_dicts(
                db.execute(
                    """
                    SELECT u.id, u.full_name as fullName, u.email, COALESCE(u.branch, 'Headquarters') as branch, r.name as role
                    FROM users u
                    INNER JOIN roles r ON r.id = u.role_id
                    ORDER BY u.full_name ASC, u.id ASC
                    """
                ).fetchall()
            )

            items = []
            for r in rows:
                is_own = int(r["user_id"]) == ctx.auth["id"]
                show_dp = is_own or (target_user_filter is not None)
                items.append(
                    {
                        "id": r["id"],
                        "userId": r["user_id"],
                        "userEmail": r["user_email"],
                        "userName": r["user_name"],
                        "userBranch": r["user_branch"] or "Headquarters",
                        "datasetName": r["dataset_name"],
                        "queryText": r["query_text"],
                        "operationType": r["operation_type"],
                        "targetAttribute": r["target_attribute"],
                        "filters": json.loads(r["filter_predicate"] or "{}"),
                        "status": r["status"],
                        "blockReason": r["block_reason"],
                        "similarityScore": r["similarity_score"],
                        "riskScore": r["risk_score"],
                        "riskLevel": r["risk_level"],
                        "epsilonCost": r["epsilon_cost"],
                        "dpResult": json.loads(r["noisy_result_json"]) if show_dp and r["noisy_result_json"] else None,
                        "sensitiveResultRedacted": (not show_dp) and bool(r["noisy_result_json"]),
                        "recommendedAction": r["recommended_action"],
                        "createdAt": r["created_at"],
                    }
                )
            return HttpResult(
                200,
                {
                    "total": total,
                    "page": page,
                    "pageSize": page_size,
                    "totalPages": max(1, (total + page_size - 1) // page_size),
                    "branches": _get_all_branches(db),
                    "users": user_directory,
                    "items": items,
                },
            )

        if method == "POST" and path == "/api/admin/queries/delete-batch":
            ids = body.get("ids")
            if not isinstance(ids, list) or len(ids) == 0 or len(ids) > 100:
                return HttpResult(400, {"error": "Provide between 1 and 100 query IDs to delete."})
            normalized_ids: list[int] = []
            seen: set[int] = set()
            for val in ids:
                if isinstance(val, bool) or not isinstance(val, (int, float)) or int(val) != val or int(val) <= 0:
                    return HttpResult(400, {"error": "All query IDs must be valid positive integers."})
                iv = int(val)
                if iv not in seen:
                    seen.add(iv)
                    normalized_ids.append(iv)

            with db_write_lock() as db:
                placeholders = ", ".join("?" for _ in normalized_ids)
                existing = db.execute(
                    f"SELECT id FROM queries WHERE id IN ({placeholders}) AND deleted_at IS NULL",
                    normalized_ids,
                ).fetchall()
                if not existing:
                    return HttpResult(404, {"error": "No matching active query history records found."})
                active_ids = [int(r["id"]) for r in existing]
                active_ph = ", ".join("?" for _ in active_ids)

                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        f"""
                        UPDATE queries
                        SET deleted_at = datetime('now'), deleted_by = ?, noisy_result_json = NULL
                        WHERE id IN ({active_ph})
                        """,
                        [ctx.auth["id"], *active_ids],
                    )
                    db.execute(f"DELETE FROM query_history WHERE query_id IN ({active_ph})", active_ids)
                    append_audit_log(
                        db,
                        user_id=ctx.auth["id"],
                        action="ADMIN_QUERY_HISTORY_BATCH_DELETED",
                        details={
                            "outcome": "Deleted",
                            "deletedCount": len(active_ids),
                            "deletedQueryIds": active_ids,
                            "ip": ctx.ip,
                        },
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
                return HttpResult(200, {"ok": True, "deletedCount": len(active_ids), "deletedIds": active_ids})

        m_admin_q_del = re.fullmatch(r"/api/admin/queries/(\d+)(?:/delete)?", path)
        if m_admin_q_del and (
            (method == "DELETE" and not path.endswith("/delete"))
            or (method == "POST" and path.endswith("/delete"))
        ):
            query_id = int(m_admin_q_del.group(1))
            if query_id <= 0:
                return HttpResult(400, {"error": "Invalid query ID."})
            with db_write_lock() as db:
                row = db.execute(
                    "SELECT id, user_id, status FROM queries WHERE id = ? AND deleted_at IS NULL",
                    (query_id,),
                ).fetchone()
                if not row:
                    return HttpResult(404, {"error": "Query history record not found."})
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        """
                        UPDATE queries
                        SET deleted_at = datetime('now'), deleted_by = ?, noisy_result_json = NULL
                        WHERE id = ? AND deleted_at IS NULL
                        """,
                        (ctx.auth["id"], query_id),
                    )
                    db.execute("DELETE FROM query_history WHERE query_id = ?", (query_id,))
                    append_audit_log(
                        db,
                        user_id=ctx.auth["id"],
                        query_id=query_id,
                        action="ADMIN_QUERY_HISTORY_DELETED",
                        details={
                            "outcome": "Deleted",
                            "targetUserId": row["user_id"],
                            "previousStatus": row["status"],
                            "ip": ctx.ip,
                        },
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
                return HttpResult(200, {"ok": True, "deletedId": query_id})

        m_admin_q_detail = re.fullmatch(r"/api/admin/queries/(\d+)", path)
        if method == "GET" and m_admin_q_detail:
            query_id = int(m_admin_q_detail.group(1))
            if query_id <= 0:
                return HttpResult(400, {"error": "Invalid query ID."})
            db = get_db()
            row = db.execute(
                """
                SELECT q.id, q.user_id, u.email as user_email, u.full_name as user_name, u.branch as user_branch,
                       q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
                       q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
                       q.noisy_result_json, q.recommended_action, q.created_at
                FROM queries q
                INNER JOIN users u ON u.id = q.user_id
                WHERE q.id = ? AND q.deleted_at IS NULL
                """,
                (query_id,),
            ).fetchone()
            if not row:
                return HttpResult(404, {"error": "Query not found."})

            is_own = int(row["user_id"]) == ctx.auth["id"]
            include_user_results = _get_query_param(ctx, "includeUserResults", "") == "1"
            show_dp = is_own or include_user_results
            similarities = _row_dicts(
                db.execute(
                    """
                    SELECT qs.compared_query_id,
                           CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE '[Deleted from history by administrator]' END as query_text,
                           q.status, qs.lexical_similarity, qs.structural_similarity,
                           qs.subset_overlap_score, qs.composite_similarity, qs.differencing_attack_flag
                    FROM query_similarity qs
                    INNER JOIN queries q ON q.id = qs.compared_query_id
                    WHERE qs.query_id = ?
                    ORDER BY qs.composite_similarity DESC
                    """,
                    (query_id,),
                ).fetchall()
            )
            return HttpResult(
                200,
                {
                    "query": {
                        "id": row["id"],
                        "userId": row["user_id"],
                        "userEmail": row["user_email"],
                        "userName": row["user_name"],
                        "userBranch": row["user_branch"] or "Headquarters",
                        "datasetName": row["dataset_name"],
                        "queryText": row["query_text"],
                        "operationType": row["operation_type"],
                        "targetAttribute": row["target_attribute"],
                        "filters": json.loads(row["filter_predicate"] or "{}"),
                        "status": row["status"],
                        "blockReason": row["block_reason"],
                        "similarityScore": row["similarity_score"],
                        "riskScore": row["risk_score"],
                        "riskLevel": row["risk_level"],
                        "epsilonCost": row["epsilon_cost"],
                        "dpResult": json.loads(row["noisy_result_json"]) if show_dp and row["noisy_result_json"] else None,
                        "sensitiveResultRedacted": (not show_dp) and bool(row["noisy_result_json"]),
                        "recommendedAction": row["recommended_action"],
                        "createdAt": row["created_at"],
                    },
                    "similarities": similarities,
                },
            )

        if method == "GET" and path == "/api/admin/database-connections":
            db = get_db()
            rows = db.execute(
                """
                SELECT id, name, engine, connection_target, branch, status, is_active,
                       last_latency_ms, last_tested_at, created_at, updated_at
                FROM database_connections
                ORDER BY is_active DESC, id ASC
                """
            ).fetchall()
            connections = [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "engine": r["engine"],
                    "connectionTarget": r["connection_target"],
                    "branch": r["branch"],
                    "status": r["status"],
                    "isActive": bool(r["is_active"]),
                    "lastLatencyMs": r["last_latency_ms"],
                    "lastTestedAt": r["last_tested_at"],
                    "createdAt": r["created_at"],
                    "updatedAt": r["updated_at"],
                }
                for r in rows
            ]
            return HttpResult(
                200,
                {
                    "active": _get_active_db_diagnostics(db),
                    "connections": connections,
                    "branches": _get_all_branches(db),
                },
            )

        if method == "POST" and path == "/api/admin/database-connections/test":
            conn_id = body.get("id")
            if conn_id is not None:
                try:
                    cid = int(conn_id)
                except (TypeError, ValueError):
                    return HttpResult(400, {"error": "Invalid connection ID."})
                with db_write_lock() as db:
                    row = db.execute(
                        "SELECT id, engine, connection_target, is_active FROM database_connections WHERE id = ?",
                        (cid,),
                    ).fetchone()
                    if not row:
                        return HttpResult(404, {"error": "Database connection not found."})
                    result = _test_database_target(row["engine"], row["connection_target"])
                    next_status = "Connected" if row["is_active"] else ("Reachable" if result["ok"] else "Error")
                    db.execute(
                        """
                        UPDATE database_connections
                        SET status = ?, last_latency_ms = ?, last_tested_at = datetime('now'), updated_at = datetime('now')
                        WHERE id = ?
                        """,
                        (next_status, result.get("latencyMs"), cid),
                    )
                    if not result["ok"]:
                        return HttpResult(400, result)
                    return HttpResult(200, result)

            engine = str(body.get("engine") or "sqlite").strip()
            target = body.get("connectionTarget")
            result = _test_database_target(engine, target)
            if not result["ok"]:
                return HttpResult(400, result)
            return HttpResult(200, result)

        if method == "POST" and path == "/api/admin/database-connections":
            name = body.get("name")
            engine = str(body.get("engine") or "sqlite").strip()
            raw_target = body.get("connectionTarget")
            raw_branch = body.get("branch")

            if not isinstance(name, str) or not (2 <= len(name.strip()) <= 80):
                return HttpResult(400, {"error": "Connection name must be between 2 and 80 characters."})
            if engine not in ("sqlite", "sqlite-memory", "tcp", "website"):
                return HttpResult(400, {"error": 'Engine must be "sqlite", "sqlite-memory", "tcp", or "website".'})

            branch_label = "All Branches"
            if isinstance(raw_branch, str) and raw_branch.strip() and raw_branch.strip() != "All Branches":
                branch_label, b_err = _parse_branch_input(raw_branch)
                if b_err:
                    return HttpResult(400, {"error": b_err})

            if engine == "sqlite-memory":
                normalized_target = ":memory:"
            elif engine == "sqlite":
                normalized_target, t_err = _validate_sqlite_target(raw_target)
                if t_err or not normalized_target:
                    return HttpResult(400, {"error": t_err or "Invalid SQLite database path."})
            elif engine == "website":
                try:
                    normalized_target = validate_public_website_url(raw_target, resolve_dns=False)
                except WebsiteFetchError as exc:
                    return HttpResult(400, {"error": str(exc)})
            else:
                host, port, t_err = _parse_tcp_target(raw_target)
                if t_err or not host or not port:
                    return HttpResult(400, {"error": t_err or "Invalid host:port."})
                normalized_target = f"{host}:{port}"

            test_res = _test_database_target(engine, normalized_target)
            with db_write_lock() as db:
                dup = db.execute(
                    "SELECT id FROM database_connections WHERE connection_target = ? AND engine = ?",
                    (normalized_target, engine),
                ).fetchone()
                if dup:
                    return HttpResult(409, {"error": "A database connection profile for this target already exists."})
                status_label = "Reachable" if test_res.get("ok") else "Saved"
                cur = db.execute(
                    """
                    INSERT INTO database_connections
                    (name, engine, connection_target, branch, status, is_active, last_latency_ms, last_tested_at, created_by)
                    VALUES (?, ?, ?, ?, ?, 0, ?, datetime('now'), ?)
                    """,
                    (
                        name.strip(),
                        engine,
                        normalized_target,
                        branch_label,
                        status_label,
                        test_res.get("latencyMs"),
                        ctx.auth["id"],
                    ),
                )
                new_id = int(cur.lastrowid)
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_DATABASE_CONNECTION_CREATED",
                    details={
                        "outcome": "Created",
                        "connectionId": new_id,
                        "name": name.strip(),
                        "engine": engine,
                        "target": normalized_target,
                        "branch": branch_label,
                        "ip": ctx.ip,
                    },
                )
                return HttpResult(
                    201,
                    {
                        "ok": True,
                        "id": new_id,
                        "test": test_res,
                        "message": f"Database connection \"{name.strip()}\" saved.",
                    },
                )

        m_db_activate = re.fullmatch(r"/api/admin/database-connections/(\d+)/activate", path)
        if method == "POST" and m_db_activate:
            conn_id = int(m_db_activate.group(1))
            if conn_id <= 0:
                return HttpResult(400, {"error": "Invalid connection ID."})
            with db_write_lock() as db:
                row = db.execute(
                    "SELECT id, name, engine, connection_target FROM database_connections WHERE id = ?",
                    (conn_id,),
                ).fetchone()
                if not row:
                    return HttpResult(404, {"error": "Database connection not found."})
                if row["engine"] not in ("sqlite", "sqlite-memory"):
                    return HttpResult(
                        400,
                        {
                            "error": "Only SQLite file or In-Memory connections can be activated as live storage; TCP endpoints are reachability profiles."
                        },
                    )
                target_path = row["connection_target"]
                if row["engine"] == "sqlite":
                    validated, t_err = _validate_sqlite_target(target_path)
                    if t_err or not validated:
                        return HttpResult(400, {"error": t_err or "Invalid SQLite path."})
                    target_path = validated
                conn_name = row["name"]
                new_db = switch_database_connection(
                    target_path,
                    preserve_user_id=ctx.auth["id"],
                    preserve_session_id=ctx.auth["sessionId"],
                )
                append_audit_log(
                    new_db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_DATABASE_CONNECTION_ACTIVATED",
                    details={
                        "outcome": "Connected",
                        "name": conn_name,
                        "target": target_path,
                        "ip": ctx.ip,
                    },
                )
                active_row = new_db.execute(
                    "SELECT id FROM database_connections WHERE is_active = 1 LIMIT 1"
                ).fetchone()
                return HttpResult(
                    200,
                    {
                        "ok": True,
                        "activeConnectionId": active_row["id"] if active_row else None,
                        "active": _get_active_db_diagnostics(new_db),
                        "message": f'Switched active Leak Lock database to "{conn_name}" ({target_path}).',
                    },
                )

        m_db_del = re.fullmatch(r"/api/admin/database-connections/(\d+)", path)
        if method == "DELETE" and m_db_del:
            conn_id = int(m_db_del.group(1))
            if conn_id <= 0:
                return HttpResult(400, {"error": "Invalid connection ID."})
            with db_write_lock() as db:
                row = db.execute(
                    "SELECT id, name, is_active FROM database_connections WHERE id = ?",
                    (conn_id,),
                ).fetchone()
                if not row:
                    return HttpResult(404, {"error": "Database connection not found."})
                if row["is_active"]:
                    return HttpResult(400, {"error": "Cannot delete the currently active database connection."})
                db.execute("DELETE FROM database_connections WHERE id = ?", (conn_id,))
                append_audit_log(
                    db,
                    user_id=ctx.auth["id"],
                    action="ADMIN_DATABASE_CONNECTION_DELETED",
                    details={"outcome": "Deleted", "connectionId": conn_id, "name": row["name"], "ip": ctx.ip},
                )
                return HttpResult(200, {"ok": True})

    return HttpResult(404, {"error": "API endpoint not found."})
