"""SQLite database schema and persistence layer for TechNova Security Framework."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import config


DEFAULT_ROLE_PERMISSIONS: dict[str, list[str]] = {
    "Employee": [
        "view_public_docs",
        "view_own_salary",
        "view_own_attendance",
        "use_ai_assistant",
    ],
    "Senior Employee": [
        "view_public_docs",
        "view_own_salary",
        "view_own_attendance",
        "view_department_docs",
        "view_assigned_projects",
        "use_ai_assistant",
    ],
    "HR": [
        "view_public_docs",
        "view_own_salary",
        "view_own_attendance",
        "view_hr_docs",
        "view_employee_records",
        "view_all_salaries",
        "view_all_attendance",
        "download_authorized_docs",
        "use_ai_assistant",
    ],
    "Manager": [
        "view_public_docs",
        "view_own_salary",
        "view_own_attendance",
        "view_department_docs",
        "view_assigned_projects",
        "view_team_reports",
        "view_authorized_business_reports",
        "download_authorized_docs",
        "use_ai_assistant",
    ],
    "CEO": [
        "view_public_docs",
        "view_own_salary",
        "view_own_attendance",
        "view_department_docs",
        "view_assigned_projects",
        "view_hr_docs",
        "view_team_reports",
        "view_authorized_business_reports",
        "view_financial_reports",
        "view_strategic_docs",
        "view_company_wide_reports",
        "download_authorized_docs",
        "use_ai_assistant",
        "admin_access",
        "approve_requests",
        "manage_users",
        "manage_permissions",
        "view_security_dashboard",
    ],
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _resolve_db_path(db_path: Path | str | None = None) -> Path:
    if db_path is None:
        config.ensure_directories()
        return config.DATABASE_PATH
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def get_connection(db_path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection with automatic commit/rollback."""
    path = _resolve_db_path(db_path)
    conn = sqlite3.connect(str(path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str | None = None) -> None:
    """Initialize all database tables and default configuration values."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT NOT NULL,
                assigned_projects TEXT NOT NULL DEFAULT '[]',
                is_active INTEGER NOT NULL DEFAULT 1,
                is_admin INTEGER NOT NULL DEFAULT 0,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                mfa_secret TEXT NOT NULL DEFAULT '',
                failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT DEFAULT NULL,
                last_login_ip TEXT DEFAULT NULL,
                last_login_at TEXT DEFAULT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                session_token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
                user_agent TEXT NOT NULL DEFAULT 'Streamlit-Client',
                mfa_verified INTEGER NOT NULL DEFAULT 1,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT UNIQUE NOT NULL,
                filepath TEXT NOT NULL,
                title TEXT NOT NULL,
                department TEXT NOT NULL,
                sensitivity TEXT NOT NULL,
                file_type TEXT NOT NULL,
                allowed_roles TEXT NOT NULL,
                allowed_departments TEXT NOT NULL DEFAULT '[]',
                project_code TEXT DEFAULT NULL,
                description TEXT NOT NULL DEFAULT '',
                uploaded_by TEXT NOT NULL DEFAULT 'system',
                processing_status TEXT NOT NULL DEFAULT 'SUCCESS',
                processing_error TEXT NOT NULL DEFAULT '',
                ocr_used INTEGER NOT NULL DEFAULT 0,
                page_count INTEGER NOT NULL DEFAULT 0,
                chunk_count INTEGER NOT NULL DEFAULT 0,
                file_size_bytes INTEGER NOT NULL DEFAULT 0,
                extracted_summary TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS role_permissions (
                role TEXT NOT NULL,
                permission_key TEXT NOT NULL,
                allowed INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (role, permission_key)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user_id INTEGER,
                employee_id TEXT NOT NULL DEFAULT '',
                user_email TEXT NOT NULL DEFAULT '',
                user_role TEXT NOT NULL DEFAULT 'Unauthenticated',
                request_text TEXT NOT NULL,
                requested_document TEXT NOT NULL DEFAULT '',
                action_attempted TEXT NOT NULL DEFAULT 'query',
                document_classification TEXT NOT NULL DEFAULT 'N/A',
                risk_score REAL NOT NULL DEFAULT 0.0,
                risk_level TEXT NOT NULL DEFAULT 'LOW',
                security_checks TEXT NOT NULL DEFAULT '{}',
                final_decision TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                approval_status TEXT NOT NULL DEFAULT 'N/A',
                ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
                prev_hash TEXT NOT NULL DEFAULT '',
                record_hash TEXT NOT NULL DEFAULT '',
                dlp_categories TEXT NOT NULL DEFAULT '[]',
                bulk_extraction INTEGER NOT NULL DEFAULT 0,
                external_sharing INTEGER NOT NULL DEFAULT 0,
                dlp_risk_score REAL NOT NULL DEFAULT 0.0,
                dlp_decision TEXT NOT NULL DEFAULT 'ALLOW',
                output_masking_status TEXT NOT NULL DEFAULT 'NONE'
            );

            CREATE TABLE IF NOT EXISTS approval_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                employee_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                user_role TEXT NOT NULL,
                request_text TEXT NOT NULL,
                requested_documents TEXT NOT NULL DEFAULT '[]',
                action_attempted TEXT NOT NULL DEFAULT 'query',
                risk_score REAL NOT NULL,
                risk_factors TEXT NOT NULL DEFAULT '[]',
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                reviewed_by TEXT DEFAULT NULL,
                reviewed_at TEXT DEFAULT NULL,
                review_notes TEXT DEFAULT NULL,
                fulfilled_response TEXT DEFAULT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                user_id INTEGER,
                user_email TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'OPEN',
                resolved_by TEXT DEFAULT NULL,
                resolved_at TEXT DEFAULT NULL
            );

            CREATE TABLE IF NOT EXISTS system_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'system'
            );
            """
        )

        # Safe schema migration for existing documents table
        existing_doc_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(documents)").fetchall()
        }
        doc_migrations = [
            ("uploaded_by", "TEXT NOT NULL DEFAULT 'system'"),
            ("processing_status", "TEXT NOT NULL DEFAULT 'SUCCESS'"),
            ("processing_error", "TEXT NOT NULL DEFAULT ''"),
            ("ocr_used", "INTEGER NOT NULL DEFAULT 0"),
            ("page_count", "INTEGER NOT NULL DEFAULT 0"),
            ("chunk_count", "INTEGER NOT NULL DEFAULT 0"),
            ("file_size_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("extracted_summary", "TEXT NOT NULL DEFAULT ''"),
        ]
        for col_name, col_def in doc_migrations:
            if col_name not in existing_doc_cols:
                conn.execute(f"ALTER TABLE documents ADD COLUMN {col_name} {col_def}")

        # Safe schema migration for existing audit_logs databases
        existing_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(audit_logs)").fetchall()
        }
        dlp_migrations = [
            ("dlp_categories", "TEXT NOT NULL DEFAULT '[]'"),
            ("bulk_extraction", "INTEGER NOT NULL DEFAULT 0"),
            ("external_sharing", "INTEGER NOT NULL DEFAULT 0"),
            ("dlp_risk_score", "REAL NOT NULL DEFAULT 0.0"),
            ("dlp_decision", "TEXT NOT NULL DEFAULT 'ALLOW'"),
            ("output_masking_status", "TEXT NOT NULL DEFAULT 'NONE'"),
        ]
        for col_name, col_def in dlp_migrations:
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE audit_logs ADD COLUMN {col_name} {col_def}")

        now = utc_now_iso()
        defaults = {
            "risk_low_max": str(config.DEFAULT_RISK_THRESHOLDS["low_max"]),
            "risk_medium_max": str(config.DEFAULT_RISK_THRESHOLDS["medium_max"]),
            "dlp_low_max": "39.0",
            "dlp_medium_max": "74.0",
            "business_hour_start": str(config.BUSINESS_HOUR_START),
            "business_hour_end": str(config.BUSINESS_HOUR_END),
            "insider_daily_multiplier": str(config.INSIDER_DAILY_ALERT_MULTIPLIER),
            "insider_burst_threshold": str(config.INSIDER_BURST_THRESHOLD),
        }
        for key, value in defaults.items():
            conn.execute(
                """
                INSERT OR IGNORE INTO system_config (key, value, updated_at, updated_by)
                VALUES (?, ?, ?, 'system')
                """,
                (key, value, now),
            )

        for role, perms in DEFAULT_ROLE_PERMISSIONS.items():
            for perm in perms:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO role_permissions (role, permission_key, allowed)
                    VALUES (?, ?, 1)
                    """,
                    (role, perm),
                )


def get_system_config(db_path: Path | str | None = None) -> dict[str, str]:
    """Return all system configuration settings as a dictionary."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT key, value FROM system_config").fetchall()
        return {row["key"]: row["value"] for row in rows}


def set_system_config(
    key: str,
    value: str,
    updated_by: str = "admin",
    db_path: Path | str | None = None,
) -> None:
    """Update or insert a persistent system configuration key."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO system_config (key, value, updated_at, updated_by)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at,
                updated_by = excluded.updated_by
            """,
            (key, str(value), utc_now_iso(), updated_by),
        )


def get_risk_thresholds(db_path: Path | str | None = None) -> dict[str, float]:
    """Return current low_max and medium_max risk thresholds."""
    cfg = get_system_config(db_path)
    return {
        "low_max": float(cfg.get("risk_low_max", config.DEFAULT_RISK_THRESHOLDS["low_max"])),
        "medium_max": float(cfg.get("risk_medium_max", config.DEFAULT_RISK_THRESHOLDS["medium_max"])),
    }


def create_security_alert(
    alert_type: str,
    severity: str,
    description: str,
    user_id: int | None = None,
    user_email: str = "",
    details: dict[str, Any] | None = None,
    db_path: Path | str | None = None,
) -> int:
    """Persist a security alert for dashboard & admin review."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO security_alerts
                (timestamp, alert_type, severity, user_id, user_email, description, details, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN')
            """,
            (
                utc_now_iso(),
                alert_type,
                severity.upper(),
                user_id,
                user_email,
                description,
                json.dumps(details or {}),
            ),
        )
        return int(cur.lastrowid)


def get_security_alerts(
    status: str | None = None,
    alert_type: str | None = None,
    limit: int = 200,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Fetch security alerts ordered newest first."""
    query = "SELECT * FROM security_alerts WHERE 1=1"
    params: list[Any] = []
    if status:
        query += " AND status = ?"
        params.append(status)
    if alert_type:
        query += " AND alert_type = ?"
        params.append(alert_type)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item["details"])
            except Exception:
                item["details"] = {}
            results.append(item)
        return results


def resolve_security_alert(
    alert_id: int,
    resolved_by: str,
    status: str = "RESOLVED",
    db_path: Path | str | None = None,
) -> bool:
    """Mark a security alert as resolved or dismissed."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE security_alerts
            SET status = ?, resolved_by = ?, resolved_at = ?
            WHERE id = ?
            """,
            (status, resolved_by, utc_now_iso(), alert_id),
        )
        return cur.rowcount > 0
