from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any

from .crypto import decrypt_audit_payload, encrypt_audit_payload, sha256_hex

GENESIS_HASH = "0" * 64
_SENSITIVE_KEY_RE = re.compile(r"pass|secret|token|result|noisy", re.IGNORECASE)


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def compute_record_hash(
    previous_hash: str,
    user_id: int | None,
    query_id: int | None,
    action: str,
    encrypted_payload: str,
    timestamp: str,
) -> str:
    canonical = json.dumps(
        [previous_hash, user_id, query_id, action, encrypted_payload, timestamp],
        separators=(",", ":"),
    )
    return sha256_hex(canonical)


def append_audit_log(
    db: sqlite3.Connection,
    user_id: int | None,
    action: str,
    details: dict[str, Any],
    query_id: int | None = None,
) -> dict[str, Any]:
    latest = db.execute("SELECT current_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    previous_hash = latest["current_hash"] if latest else GENESIS_HASH
    timestamp = _iso_now()
    encrypted_payload = encrypt_audit_payload(details)
    current_hash = compute_record_hash(
        previous_hash=previous_hash,
        user_id=user_id,
        query_id=query_id,
        action=action,
        encrypted_payload=encrypted_payload,
        timestamp=timestamp,
    )
    cur = db.execute(
        """
        INSERT INTO audit_logs (user_id, query_id, action, encrypted_payload, timestamp, previous_hash, current_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, query_id, action, encrypted_payload, timestamp, previous_hash, current_hash),
    )
    return {
        "id": int(cur.lastrowid),
        "previousHash": previous_hash,
        "currentHash": current_hash,
        "timestamp": timestamp,
    }


def verify_audit_hash_chain(db: sqlite3.Connection) -> dict[str, Any]:
    rows = db.execute(
        """
        SELECT id, user_id, query_id, action, encrypted_payload, timestamp, previous_hash, current_hash
        FROM audit_logs
        ORDER BY id ASC
        """
    ).fetchall()

    expected_prev = GENESIS_HASH
    verified_records = 0

    for row in rows:
        if row["previous_hash"] != expected_prev:
            return {
                "valid": False,
                "totalRecords": len(rows),
                "verifiedRecords": verified_records,
                "brokenLogId": row["id"],
                "failureReason": f"Previous hash mismatch at audit record #{row['id']}.",
                "checkedAt": _iso_now(),
            }

        expected_current = compute_record_hash(
            previous_hash=row["previous_hash"],
            user_id=row["user_id"],
            query_id=row["query_id"],
            action=row["action"],
            encrypted_payload=row["encrypted_payload"],
            timestamp=row["timestamp"],
        )
        if row["current_hash"] != expected_current:
            return {
                "valid": False,
                "totalRecords": len(rows),
                "verifiedRecords": verified_records,
                "brokenLogId": row["id"],
                "failureReason": f"SHA-256 digest mismatch detected at audit record #{row['id']}.",
                "checkedAt": _iso_now(),
            }

        expected_prev = row["current_hash"]
        verified_records += 1

    return {
        "valid": True,
        "totalRecords": len(rows),
        "verifiedRecords": verified_records,
        "brokenLogId": None,
        "failureReason": None,
        "checkedAt": _iso_now(),
    }


def get_sanitized_audit_logs(
    db: sqlite3.Connection, limit: int = 100, user_id: int | None = None
) -> list[dict[str, Any]]:
    if user_id is not None:
        rows = db.execute(
            """
            SELECT a.id, a.user_id, u.email as user_email, u.full_name as user_name,
                   a.query_id, a.action, a.encrypted_payload, a.timestamp, a.previous_hash, a.current_hash
            FROM audit_logs a
            LEFT JOIN users u ON u.id = a.user_id
            WHERE a.user_id = ?
            ORDER BY a.id DESC
            LIMIT ?
            """,
            (user_id, limit),
        ).fetchall()
    else:
        rows = db.execute(
            """
            SELECT a.id, a.user_id, u.email as user_email, u.full_name as user_name,
                   a.query_id, a.action, a.encrypted_payload, a.timestamp, a.previous_hash, a.current_hash
            FROM audit_logs a
            LEFT JOIN users u ON u.id = a.user_id
            ORDER BY a.id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    result: list[dict[str, Any]] = []
    for row in rows:
        decrypted = decrypt_audit_payload(row["encrypted_payload"])
        parts = row["encrypted_payload"].split("$")
        preview = (
            f"aes256gcm:{parts[1][:10]}…:{parts[3][:12]}…"
            if len(parts) == 4
            else "encrypted-envelope"
        )
        safe_summary: dict[str, Any] = {}
        if decrypted:
            for k, v in decrypted.items():
                if not _SENSITIVE_KEY_RE.search(k):
                    safe_summary[k] = v

        result.append(
            {
                "id": row["id"],
                "userId": row["user_id"],
                "userEmail": row["user_email"],
                "userName": row["user_name"],
                "queryId": row["query_id"],
                "action": row["action"],
                "timestamp": row["timestamp"],
                "previousHash": row["previous_hash"],
                "currentHash": row["current_hash"],
                "encryptedEnvelopePreview": preview,
                "summary": safe_summary,
            }
        )
    return result
