from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

_db_lock = threading.RLock()
_active_db: sqlite3.Connection | None = None
_active_db_path: str | None = None
_initialized = False


def get_active_db_path() -> str:
    if _active_db_path:
        return _active_db_path
    return os.environ.get("LEAKLOCK_DB_PATH") or str(Path.cwd() / "data" / "leaklock.db")


def _configure_connection(conn: sqlite3.Connection) -> sqlite3.Connection:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db(override_path: str | None = None) -> sqlite3.Connection:
    global _active_db, _active_db_path, _initialized
    with _db_lock:
        if override_path:
            if _active_db is not None:
                try:
                    _active_db.close()
                except Exception:
                    pass
            if override_path != ":memory:":
                Path(override_path).parent.mkdir(parents=True, exist_ok=True)
            _active_db = _configure_connection(
                sqlite3.connect(override_path, check_same_thread=False, isolation_level=None)
            )
            _active_db_path = override_path
            _initialized = False
            _init_schema(_active_db)
            _seed_reference_data(_active_db)
            _initialized = True
            return _active_db

        if _active_db is None:
            db_path = os.environ.get("LEAKLOCK_DB_PATH") or str(Path.cwd() / "data" / "leaklock.db")
            if db_path != ":memory:":
                Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            _active_db = _configure_connection(
                sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
            )
            _active_db_path = db_path

        if not _initialized:
            _init_schema(_active_db)
            _seed_reference_data(_active_db)
            _initialized = True

        return _active_db


def reset_db_for_tests(test_db: sqlite3.Connection | None = None) -> sqlite3.Connection:
    global _active_db, _active_db_path, _initialized
    with _db_lock:
        if _active_db is not None and _active_db is not test_db:
            try:
                _active_db.close()
            except Exception:
                pass
        if test_db is None:
            test_db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        _active_db = _configure_connection(test_db)
        _active_db_path = ":memory:"
        _initialized = False
        _init_schema(_active_db)
        _seed_reference_data(_active_db)
        _initialized = True
        return _active_db


def switch_database_connection(
    target_path: str,
    preserve_user_id: int | None = None,
    preserve_session_id: int | None = None,
) -> sqlite3.Connection:
    global _active_db, _active_db_path, _initialized
    with _db_lock:
        prev_db = get_db()
        admin_user_row = None
        admin_budget_row = None
        session_row = None
        saved_connections: list[dict[str, object]] = []
        saved_passcodes: list[dict[str, object]] = []

        if preserve_user_id:
            admin_user_row = prev_db.execute(
                "SELECT full_name, email, password_hash, auth_provider, google_sub, is_active, email_verified, avatar_url, branch FROM users WHERE id = ?",
                (preserve_user_id,),
            ).fetchone()
            admin_budget_row = prev_db.execute(
                "SELECT total_epsilon, used_epsilon, max_query_epsilon FROM privacy_budgets WHERE user_id = ?",
                (preserve_user_id,),
            ).fetchone()
        if preserve_session_id:
            session_row = prev_db.execute(
                "SELECT token_hash, remember_me, ip_address, user_agent, expires_at FROM user_sessions WHERE id = ? AND revoked_at IS NULL",
                (preserve_session_id,),
            ).fetchone()

        saved_connections = [
            dict(r)
            for r in prev_db.execute(
                "SELECT name, engine, connection_target, branch, status, last_latency_ms, last_tested_at FROM database_connections ORDER BY id ASC"
            ).fetchall()
        ]
        saved_passcodes = [
            dict(r)
            for r in prev_db.execute(
                "SELECT branch, passcode_hash, updated_at FROM branch_admin_passcodes"
            ).fetchall()
        ]

        new_db = get_db(override_path=target_path)

        if admin_user_row:
            admin_role = new_db.execute("SELECT id FROM roles WHERE name = 'Admin'").fetchone()
            existing_target = new_db.execute(
                "SELECT id FROM users WHERE email = ?", (admin_user_row["email"],)
            ).fetchone()
            if existing_target:
                new_user_id = int(existing_target["id"])
                new_db.execute(
                    """
                    UPDATE users
                    SET full_name = ?, password_hash = ?, role_id = ?, is_active = 1, email_verified = 1,
                        avatar_url = ?, branch = ?, updated_at = datetime('now')
                    WHERE id = ?
                    """,
                    (
                        admin_user_row["full_name"],
                        admin_user_row["password_hash"],
                        admin_role["id"],
                        admin_user_row["avatar_url"],
                        admin_user_row["branch"],
                        new_user_id,
                    ),
                )
            else:
                cur = new_db.execute(
                    """
                    INSERT INTO users (full_name, email, password_hash, role_id, auth_provider, google_sub, is_active, email_verified, avatar_url, branch)
                    VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?)
                    """,
                    (
                        admin_user_row["full_name"],
                        admin_user_row["email"],
                        admin_user_row["password_hash"],
                        admin_role["id"],
                        admin_user_row["auth_provider"],
                        admin_user_row["google_sub"],
                        admin_user_row["avatar_url"],
                        admin_user_row["branch"],
                    ),
                )
                new_user_id = int(cur.lastrowid)

            if admin_budget_row:
                new_db.execute(
                    """
                    INSERT OR IGNORE INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        new_user_id,
                        admin_budget_row["total_epsilon"],
                        admin_budget_row["used_epsilon"],
                        admin_budget_row["max_query_epsilon"],
                    ),
                )
            if session_row:
                new_db.execute(
                    """
                    INSERT OR IGNORE INTO user_sessions (user_id, token_hash, remember_me, ip_address, user_agent, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_user_id,
                        session_row["token_hash"],
                        session_row["remember_me"],
                        session_row["ip_address"],
                        session_row["user_agent"],
                        session_row["expires_at"],
                    ),
                )

        for pc in saved_passcodes:
            new_db.execute(
                """
                INSERT OR IGNORE INTO branch_admin_passcodes (branch, passcode_hash, updated_at)
                VALUES (?, ?, ?)
                """,
                (pc["branch"], pc["passcode_hash"], pc["updated_at"]),
            )

        for conn in saved_connections:
            exists = new_db.execute(
                "SELECT id FROM database_connections WHERE connection_target = ?",
                (conn["connection_target"],),
            ).fetchone()
            if not exists:
                new_db.execute(
                    """
                    INSERT INTO database_connections (name, engine, connection_target, branch, status, is_active, last_latency_ms, last_tested_at)
                    VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        conn["name"],
                        conn["engine"],
                        conn["connection_target"],
                        conn["branch"],
                        conn["status"],
                        conn["last_latency_ms"],
                        conn["last_tested_at"],
                    ),
                )

        new_db.execute("UPDATE database_connections SET is_active = 0")
        new_db.execute(
            """
            UPDATE database_connections
            SET is_active = 1, status = 'Connected', last_tested_at = datetime('now'), updated_at = datetime('now')
            WHERE connection_target = ?
            """,
            (target_path,),
        )
        return new_db


@contextmanager
def db_write_lock() -> Iterator[sqlite3.Connection]:
    with _db_lock:
        yield get_db()


def _init_schema(db: sqlite3.Connection) -> None:
    db.executescript(
        """
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS roles (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL UNIQUE,
          description TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          full_name TEXT NOT NULL,
          email TEXT NOT NULL UNIQUE,
          password_hash TEXT,
          role_id INTEGER NOT NULL,
          auth_provider TEXT NOT NULL DEFAULT 'local',
          google_sub TEXT UNIQUE,
          is_active INTEGER NOT NULL DEFAULT 1,
          email_verified INTEGER NOT NULL DEFAULT 0,
          verification_token TEXT,
          avatar_url TEXT NOT NULL DEFAULT '',
          branch TEXT NOT NULL DEFAULT 'Headquarters',
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE RESTRICT
        );
        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
        CREATE INDEX IF NOT EXISTS idx_users_role_id ON users(role_id);

        CREATE TABLE IF NOT EXISTS user_sessions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          remember_me INTEGER NOT NULL DEFAULT 0,
          ip_address TEXT,
          user_agent TEXT,
          expires_at TEXT NOT NULL,
          revoked_at TEXT,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON user_sessions(token_hash);

        CREATE TABLE IF NOT EXISTS password_resets (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          expires_at TEXT NOT NULL,
          used_at TEXT,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS privacy_budgets (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL UNIQUE,
          total_epsilon REAL NOT NULL DEFAULT 5.0,
          used_epsilon REAL NOT NULL DEFAULT 0.0,
          max_query_epsilon REAL NOT NULL DEFAULT 1.0,
          updated_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_privacy_budgets_user ON privacy_budgets(user_id);

        CREATE TABLE IF NOT EXISTS queries (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          dataset_name TEXT NOT NULL,
          query_text TEXT NOT NULL,
          normalized_signature TEXT NOT NULL,
          operation_type TEXT NOT NULL,
          target_attribute TEXT NOT NULL,
          filter_predicate TEXT NOT NULL,
          cohort_size INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL,
          block_reason TEXT,
          similarity_score REAL NOT NULL DEFAULT 0.0,
          risk_score REAL NOT NULL DEFAULT 0.0,
          risk_level TEXT NOT NULL DEFAULT 'Low',
          epsilon_cost REAL NOT NULL DEFAULT 0.0,
          noisy_result_json TEXT,
          recommended_action TEXT,
          deleted_at TEXT,
          deleted_by INTEGER,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY (deleted_by) REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_queries_user_created ON queries(user_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_queries_status ON queries(status);
        CREATE INDEX IF NOT EXISTS idx_queries_risk ON queries(risk_level);

        CREATE TABLE IF NOT EXISTS privacy_budget_transactions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          query_id INTEGER,
          epsilon_delta REAL NOT NULL,
          balance_before REAL NOT NULL,
          balance_after REAL NOT NULL,
          reason TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pbt_user_created ON privacy_budget_transactions(user_id, created_at);

        CREATE TABLE IF NOT EXISTS query_history (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          query_id INTEGER NOT NULL,
          user_id INTEGER NOT NULL,
          event_type TEXT NOT NULL,
          execution_ms INTEGER NOT NULL DEFAULT 0,
          details TEXT,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE CASCADE,
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_qh_user ON query_history(user_id, created_at);

        CREATE TABLE IF NOT EXISTS query_similarity (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          query_id INTEGER NOT NULL,
          compared_query_id INTEGER NOT NULL,
          lexical_similarity REAL NOT NULL,
          structural_similarity REAL NOT NULL,
          subset_overlap_score REAL NOT NULL,
          composite_similarity REAL NOT NULL,
          differencing_attack_flag INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE CASCADE,
          FOREIGN KEY (compared_query_id) REFERENCES queries(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_qs_query_id ON query_similarity(query_id);

        CREATE TABLE IF NOT EXISTS leakage_alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          query_id INTEGER,
          alert_type TEXT NOT NULL,
          severity TEXT NOT NULL,
          description TEXT NOT NULL,
          recommended_action TEXT NOT NULL,
          is_read INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_user_read ON leakage_alerts(user_id, is_read);

        CREATE TABLE IF NOT EXISTS audit_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER,
          query_id INTEGER,
          action TEXT NOT NULL,
          encrypted_payload TEXT NOT NULL,
          timestamp TEXT NOT NULL,
          previous_hash TEXT NOT NULL,
          current_hash TEXT NOT NULL,
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
          FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);

        CREATE TABLE IF NOT EXISTS protected_employees (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          department TEXT NOT NULL,
          gender TEXT NOT NULL,
          role_level TEXT NOT NULL,
          age_bracket TEXT NOT NULL,
          tenure_years INTEGER NOT NULL,
          salary REAL NOT NULL,
          bonus REAL NOT NULL,
          performance_score REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_emp_dept_gender ON protected_employees(department, gender);

        CREATE TABLE IF NOT EXISTS system_settings (
          setting_key TEXT PRIMARY KEY,
          setting_value TEXT NOT NULL,
          updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS passcode_reset_requests (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          reason TEXT,
          status TEXT NOT NULL DEFAULT 'Pending',
          resolved_by INTEGER,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          resolved_at TEXT,
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY (resolved_by) REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_passcode_req_status ON passcode_reset_requests(status, created_at);

        CREATE TABLE IF NOT EXISTS branch_admin_passcodes (
          branch TEXT PRIMARY KEY,
          passcode_hash TEXT NOT NULL,
          updated_by INTEGER,
          updated_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS database_connections (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          engine TEXT NOT NULL DEFAULT 'sqlite',
          connection_target TEXT NOT NULL,
          branch TEXT NOT NULL DEFAULT 'All Branches',
          status TEXT NOT NULL DEFAULT 'Saved',
          is_active INTEGER NOT NULL DEFAULT 0,
          last_latency_ms REAL,
          last_tested_at TEXT,
          created_by INTEGER,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS email_dispatch_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER,
          recipient_email TEXT NOT NULL,
          subject TEXT NOT NULL,
          provider TEXT NOT NULL DEFAULT 'smtp',
          status TEXT NOT NULL,
          error_detail TEXT,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_email_dispatch_created ON email_dispatch_logs(created_at);

        CREATE TABLE IF NOT EXISTS external_datasets (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          table_name TEXT NOT NULL UNIQUE,
          display_name TEXT NOT NULL,
          source_type TEXT NOT NULL DEFAULT 'website',
          source_url TEXT,
          format TEXT NOT NULL DEFAULT 'json',
          row_count INTEGER NOT NULL DEFAULT 0,
          schema_json TEXT NOT NULL,
          created_by INTEGER,
          last_synced_at TEXT NOT NULL DEFAULT (datetime('now')),
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS external_dataset_rows (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          dataset_id INTEGER NOT NULL,
          row_index INTEGER NOT NULL,
          row_json TEXT NOT NULL,
          FOREIGN KEY (dataset_id) REFERENCES external_datasets(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_ext_rows_dataset ON external_dataset_rows(dataset_id, row_index);
        """
    )

    user_cols = {row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()}
    if "branch" not in user_cols:
        db.execute("ALTER TABLE users ADD COLUMN branch TEXT NOT NULL DEFAULT 'Headquarters'")

    cols = {row["name"] for row in db.execute("PRAGMA table_info(queries)").fetchall()}
    if "deleted_at" not in cols:
        db.execute("ALTER TABLE queries ADD COLUMN deleted_at TEXT")
    if "deleted_by" not in cols:
        db.execute("ALTER TABLE queries ADD COLUMN deleted_by INTEGER REFERENCES users(id) ON DELETE SET NULL")
    db.execute("CREATE INDEX IF NOT EXISTS idx_queries_deleted_at ON queries(deleted_at)")


def _seed_reference_data(db: sqlite3.Connection) -> None:
    db.execute(
        "INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)",
        ("Admin", "System administrator managing users, privacy policies, and tamper-evident audit logs."),
    )
    db.execute(
        "INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)",
        ("User", "Authorized analyst executing privacy-preserving aggregate queries within an epsilon budget."),
    )
    db.execute(
        "UPDATE users SET avatar_url = '' WHERE avatar_url = ?",
        ("/src/assets/images/analyst_avatar_1797061080018.jpg",),
    )

    active_path = get_active_db_path()
    existing_conn = db.execute(
        "SELECT id FROM database_connections WHERE connection_target = ?", (active_path,)
    ).fetchone()
    if not existing_conn:
        engine_type = "sqlite-memory" if active_path == ":memory:" else "sqlite"
        db.execute("UPDATE database_connections SET is_active = 0")
        db.execute(
            """
            INSERT INTO database_connections (name, engine, connection_target, branch, status, is_active, last_tested_at)
            VALUES (?, ?, ?, 'All Branches', 'Connected', 1, datetime('now'))
            """,
            ("Primary Leak Lock Database", engine_type, active_path),
        )
    else:
        db.execute("UPDATE database_connections SET is_active = 0 WHERE connection_target != ?", (active_path,))
        db.execute(
            "UPDATE database_connections SET is_active = 1, status = 'Connected' WHERE id = ?",
            (existing_conn["id"],),
        )

    emp_count = db.execute("SELECT COUNT(*) as cnt FROM protected_employees").fetchone()["cnt"]
    if emp_count == 0:
        departments = ["Department A", "Department B", "Department C", "Department D"]
        age_brackets = ["25-34", "35-44", "45-54", "55+"]
        db.execute("BEGIN")
        try:
            for d_idx, dept in enumerate(departments):
                base_salary = 82000 + d_idx * 9500
                for i in range(30):
                    gender = "Female" if i % 2 == 0 else "Male"
                    if i < 12:
                        role_level = "Associate"
                    elif i < 24:
                        role_level = "Senior"
                    elif i < 29:
                        role_level = "Manager"
                    else:
                        role_level = "Director"
                    if dept == "Department A" and i == 29:
                        gender = "Female"
                        role_level = "Director"
                    age_bracket = age_brackets[(i + d_idx) % len(age_brackets)]
                    tenure_years = 1 + ((i * 3 + d_idx) % 14)
                    role_multiplier = (
                        0.85
                        if role_level == "Associate"
                        else 1.12
                        if role_level == "Senior"
                        else 1.38
                        if role_level == "Manager"
                        else 1.95
                    )
                    salary = round(base_salary * role_multiplier + ((i * 1373) % 9000))
                    bonus = round(salary * (0.06 + ((i + d_idx) % 5) * 0.02))
                    perf = round(3.2 + (((i * 7 + d_idx * 3) % 18) / 10), 2)
                    db.execute(
                        """
                        INSERT INTO protected_employees
                        (department, gender, role_level, age_bracket, tenure_years, salary, bonus, performance_score)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (dept, gender, role_level, age_bracket, tenure_years, salary, bonus, perf),
                    )
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
